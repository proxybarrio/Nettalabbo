"""Network tools of the Android app, without any user interface.

Every tool is a generator of text lines, so the app can show results as
they arrive and stop them at any time. The protocol work reuses the
desktop modules (trace_probe, port_scan, dns_wire, nntp_client), which the
build copies next to this package.
"""

import ipaddress
import socket
import struct
import time

import dns_wire
import port_scan
import service_catalog
import trace_probe

COMMON_PORTS = sorted(set(p for p in port_scan.SERVICE_PORTS.values() if p) | set(port_scan.KNOWN_PORTS))
MAX_PORTS = port_scan.MAX_SCAN_PORTS
DNS_TYPES = ('A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'CAA', 'SRV', 'PTR')


# errno values meaning "ping sockets are not allowed here": EPERM, EACCES,
# EPROTONOSUPPORT.
NO_PING_SOCKET = (1, 13, 93)


class ToolError(Exception):
    """A problem to show to the user in plain words."""


def _stopped(stop):
    return stop is not None and stop.is_set()


def check_host(text):
    host = (text or '').strip()
    if not host or not trace_probe.is_valid_target(host):
        raise ToolError('Enter a host name or an IP address.')
    return host


# -- ping -----------------------------------------------------------------
def icmp_echo(address, family, sequence, timeout, size):
    """One ICMP echo through an unprivileged ping socket.

    Returns the round trip in ms, or None on timeout. Raises PermissionError
    when the system does not allow ping sockets to apps.
    """
    v6 = family == socket.AF_INET6
    sock = socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
    try:
        sock.settimeout(timeout)
        header = struct.pack('!BBHHH', 128 if v6 else 8, 0, 0, 0, sequence & 0xFFFF)
        payload = (b'NETTALABBO' * (size // 10 + 1))[:size]
        started = time.monotonic()
        sock.sendto(header + payload, (address, 0))
        deadline = started + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                data, _source = sock.recvfrom(2048)
            except socket.timeout:
                return None
            if len(data) >= 8:
                kind, _code, _sum, _ident, seq = struct.unpack('!BBHHH', data[:8])
                if kind == (129 if v6 else 0) and seq == sequence & 0xFFFF:
                    return (time.monotonic() - started) * 1000
    finally:
        sock.close()


def tcp_echo(address, family, timeout, ports=(443, 80)):
    """Round trip of a TCP connection (accepted or refused): a ping without ICMP."""
    for port in ports:
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            return None, None          # e.g. no IPv6 on this network
        sock.settimeout(timeout)
        started = time.monotonic()
        try:
            sock.connect((address, port))
            return (time.monotonic() - started) * 1000, port
        except ConnectionRefusedError:
            return (time.monotonic() - started) * 1000, port
        except OSError:
            continue
        finally:
            sock.close()
    return None, None


def ping(host, count=4, timeout=2.0, size=56, interval=1.0, stop=None, echo=icmp_echo, sleep=time.sleep):
    host = check_host(host)
    try:
        family, address = trace_probe.resolve(host)
    except trace_probe.TraceError as exc:
        raise ToolError(str(exc))
    yield 'PING {} ({}): {} data bytes'.format(host, address, size)
    sent, received, times, method = 0, 0, [], 'ICMP'
    for sequence in range(1, count + 1):
        if _stopped(stop):
            break
        sent += 1
        rtt = None
        if method == 'ICMP':
            try:
                rtt = echo(address, family, sequence, timeout, size)
            except OSError as exc:
                if getattr(exc, 'errno', None) == 97 and family == socket.AF_INET6:
                    raise ToolError('This network has no IPv6: try the IPv4 address.')
                if getattr(exc, 'errno', None) not in NO_PING_SOCKET:
                    raise ToolError('Ping failed: {}'.format(exc.strerror or exc))
                method = 'TCP'
                yield 'This phone does not let apps send ICMP; measuring with TCP connections instead.'
        if method == 'TCP':
            rtt, port = tcp_echo(address, family, timeout)
            if rtt is not None:
                received += 1
                times.append(rtt)
                yield 'TCP port {} of {}: seq={} time={:.1f} ms'.format(port, address, sequence, rtt)
            else:
                yield 'No answer from {}: seq={}'.format(address, sequence)
        elif rtt is None:
            yield 'Request timed out: seq={}'.format(sequence)
        else:
            received += 1
            times.append(rtt)
            yield 'Reply from {}: seq={} time={:.1f} ms'.format(address, sequence, rtt)
        if sequence < count and not _stopped(stop):
            sleep(interval)
    if sent:
        loss = 100 * (sent - received) // sent
        yield ''
        yield '{} sent, {} received, {}% lost'.format(sent, received, loss)
        if times:
            yield 'Round trip min/avg/max: {:.1f}/{:.1f}/{:.1f} ms'.format(
                min(times), sum(times) / len(times), max(times))


# -- trace ----------------------------------------------------------------
def trace(host, max_hops=30, timeout=2.0, resolve_names=True, stop=None, tracer_class=None):
    host = check_host(host)
    try:
        tracer = (tracer_class or trace_probe.Tracer)(host, method='Auto', max_hops=max_hops,
                                                       timeout=timeout, tries=2, parallel=4, stop=stop)
    except trace_probe.TraceError as exc:
        raise ToolError(str(exc))
    yield 'Route to {} ({}), at most {} hops'.format(host, tracer.address, max_hops)
    reached = False
    for hop, address, rtt, done, flag in tracer.trace():
        if address is None:
            yield '{:>2}  *'.format(hop)
            continue
        name = trace_probe.reverse_name(address) if resolve_names else ''
        label = '{} ({})'.format(name, address) if name and name != address else address
        yield '{:>2}  {}  {:.1f} ms{}'.format(hop, label, rtt, '  ' + flag if flag else '')
        reached = reached or done
    if getattr(tracer, 'stopped_silent', False):
        yield 'Stopped: several routers in a row did not answer.'
    elif not reached and not _stopped(stop):
        yield 'The destination did not answer within {} hops.'.format(max_hops)


# -- port scan ------------------------------------------------------------
def parse_ports(text):
    text = (text or '').strip().lower()
    if text in ('', 'common'):
        return list(COMMON_PORTS)
    ports = set()
    for part in text.replace(' ', '').split(','):
        if not part:
            continue
        first, _, last = part.partition('-')
        try:
            a, b = int(first), int(last or first)
        except ValueError:
            raise ToolError('Ports: use numbers, ranges like 1-1024, or "common".')
        if not (1 <= a <= b <= 65535):
            raise ToolError('Ports go from 1 to 65535.')
        ports.update(range(a, b + 1))
        if len(ports) > MAX_PORTS:
            raise ToolError('At most {} ports at a time.'.format(MAX_PORTS))
    return sorted(ports)


def scan(host, ports_text='common', timeout=1.0, stop=None):
    host = check_host(host)
    ports = parse_ports(ports_text)
    yield 'Scanning {} ports on {}...'.format(len(ports), host)
    found = port_scan.open_tcp_ports(host, ports, timeout, stop)
    if _stopped(stop):
        yield 'Stopped.'
        return
    for port in sorted(found):
        name, details = port_scan.KNOWN_PORTS.get(port, ('', ''))
        yield '{:>5}/tcp  open  {}{}'.format(port, name or '?', '  ' + details if details else '')
    yield ''
    yield '{} open, {} closed or not answering.'.format(len(found), len(ports) - len(found))


# -- DNS ------------------------------------------------------------------
def android_dns_servers():
    """DNS servers of the active network, read through Android's Java API."""
    try:
        from java import jclass  # Chaquopy, present only inside the Android app
        context = jclass('org.beeware.android.MainActivity').singletonThis
        manager = context.getSystemService(jclass('android.content.Context').CONNECTIVITY_SERVICE)
        link = manager.getLinkProperties(manager.getActiveNetwork())
        return [str(server.getHostAddress()).split('%')[0] for server in link.getDnsServers().toArray()]
    except Exception:  # noqa: BLE001 - any failure means "unknown", never a crash
        return []


def dns(name, rtype='A', server='', timeout=3, servers_lookup=android_dns_servers):
    name = (name or '').strip()
    rtype = (rtype or 'A').upper()
    if rtype not in DNS_TYPES:
        raise ToolError('Record type not supported.')
    if not name:
        raise ToolError('Enter a domain name or, for PTR, an IP address.')
    if rtype == 'PTR':
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    chosen = (server or '').strip() or None
    note = ''
    if not chosen:
        phone = servers_lookup()
        if phone:
            chosen = phone[0]
            note = ' (this network)'
        else:
            chosen = dns_wire.FALLBACK_SERVERS[0]
            note = ' (public: the network DNS is not available to apps)'
    try:
        result = dns_wire.lookup(name, rtype, chosen, timeout, 1)
    except dns_wire.DnsError as exc:
        raise ToolError('DNS query failed: {}'.format(exc))
    yield '{} {} via {}{}: {}'.format(name, rtype, result['server'], note, result['status'])
    if not result['answers']:
        yield 'No {} records.'.format(rtype)
    for answer in result['answers']:
        yield '{}  {}  {}  {}'.format(answer['name'], answer['ttl'], answer['type'], answer['data'])


# -- WhoIs ----------------------------------------------------------------
def tcp_text(host, port, request, timeout=8, stop=None, limit=1024 * 1024):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request.encode('utf-8', 'replace'))
        chunks, size = [], 0
        while not _stopped(stop):
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                break
    return b''.join(chunks).decode('utf-8', 'replace')


def whois(query, server='whois.iana.org', stop=None, fetch=tcp_text):
    query = (query or '').strip()
    if not query or any(c in query for c in '\r\n'):
        raise ToolError('Enter a domain, an IP address or a network.')
    server = (server or 'whois.iana.org').strip().lower()
    try:
        text = fetch(server, 43, query + '\r\n', stop=stop)
    except OSError as exc:
        raise ToolError('Cannot reach {}: {}'.format(server, exc.strerror or exc))
    yield '[{}]'.format(server)
    for line in text.splitlines():
        yield line
    referral = service_catalog.whois_referral(text) if server == 'whois.iana.org' else ''
    if referral and referral != server and not _stopped(stop):
        yield ''
        yield '[{}]'.format(referral)
        try:
            for line in fetch(referral, 43, query + '\r\n', stop=stop).splitlines():
                yield line
        except OSError as exc:
            yield 'Referral to {} failed: {}'.format(referral, exc.strerror or exc)
