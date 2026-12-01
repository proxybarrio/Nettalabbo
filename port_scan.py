"""TCP port scanning and plain-language port names, without any user interface.

Shared by the desktop app (nettalabbo.py) and the Android app.
"""

import errno
import selectors
import socket
import time


MAX_SCAN_PORTS = 1024


def open_tcp_ports(host, ports, timeout, stop=None, batch=32):
    """Return the ports of host that accept a TCP connection.

    Connections are attempted concurrently in batches with non-blocking
    sockets, so a silent host costs about one timeout per batch instead of
    one timeout per port. At most `batch` sockets are open per call.
    """
    try:
        family = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][0]
    except OSError:
        return []
    found = []
    ports = list(ports)
    for start in range(0, len(ports), batch):
        if stop is not None and stop.is_set():
            break
        selector = selectors.DefaultSelector()
        pending = {}
        try:
            for port in ports[start:start + batch]:
                sock = socket.socket(family, socket.SOCK_STREAM)
                sock.setblocking(False)
                code = sock.connect_ex((host, port))
                if code == 0:
                    found.append(port)
                    sock.close()
                elif code in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
                    selector.register(sock, selectors.EVENT_WRITE, port)
                    pending[sock] = port
                else:
                    sock.close()
            deadline = time.monotonic() + timeout
            while pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or (stop is not None and stop.is_set()):
                    break
                for key, _events in selector.select(min(remaining, 0.25)):
                    sock = key.fileobj
                    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                        found.append(key.data)
                    selector.unregister(sock)
                    sock.close()
                    del pending[sock]
        finally:
            for sock in pending:
                sock.close()
            selector.close()
    return sorted(found)


SERVICE_PORTS = {'Echo': None, 'Time': 37, 'FTP': 21, 'Telnet': 23, 'HTTP': 80,
                 'DNS': 53, 'SMTP': 25, 'POP3': 110, 'NNTP': 119}
# 'Echo' is the historical name of the ping check (ICMP echo), not the TCP Echo service on port 7.
SERVICE_LABELS = {'Echo': 'Ping (ICMP echo)'}
# Name and plain-language meaning of common TCP ports, for scan results.
KNOWN_PORTS = {
    7: ('Echo', 'Test service that repeats what it receives'),
    9: ('Discard', 'Test service that ignores what it receives'),
    13: ('Daytime', 'Tells the date and time as text'),
    19: ('Chargen', 'Old test service that sends characters'),
    21: ('FTP', 'File transfer'),
    22: ('SSH', 'Secure remote login'),
    23: ('Telnet', 'Remote login without encryption'),
    25: ('SMTP', 'Mail delivery between servers'),
    37: ('Time', 'Time service for clock synchronisation'),
    43: ('WhoIs', 'Domain and network registration lookups'),
    53: ('DNS', 'Name lookups'),
    70: ('Gopher', 'Gopher menus and documents'),
    79: ('Finger', 'Information about users'),
    80: ('HTTP', 'Web site'),
    88: ('Kerberos', 'Network login'),
    110: ('POP3', 'Mail download'),
    111: ('RPC', 'Unix remote procedure calls, often for NFS file sharing'),
    119: ('NNTP', 'Newsgroups'),
    123: ('NTP', 'Clock synchronisation'),
    135: ('Windows RPC', 'Windows remote management'),
    139: ('NetBIOS', 'Shared folders and printers (Samba / Windows)'),
    143: ('IMAP', 'Mail access'),
    389: ('LDAP', 'Directory of users and computers'),
    443: ('HTTPS', 'Secure web site'),
    445: ('SMB', 'Shared folders and printers (Samba / Windows)'),
    465: ('SMTPS', 'Mail sending over TLS'),
    515: ('LPD', 'Printing'),
    548: ('AFP', 'Apple file sharing'),
    554: ('RTSP', 'Video and audio streaming'),
    563: ('NNTPS', 'Newsgroups over TLS'),
    587: ('Submission', 'Mail sending from mail programs'),
    631: ('IPP / CUPS', 'Printing and printer sharing'),
    636: ('LDAPS', 'Directory over TLS'),
    873: ('rsync', 'File synchronisation'),
    993: ('IMAPS', 'Mail access over TLS'),
    995: ('POP3S', 'Mail download over TLS'),
}


def port_label(port):
    """'21 (FTP)' style label for a port."""
    name = KNOWN_PORTS.get(int(port), ('', ''))[0]
    return f'{int(port)} ({name})' if name else str(int(port))


def scan_report(ip, hostname, found, ping_checked, ports, service_ports, range_ports):
    """Rows for one scanned host: (host row values, [(child values, tag), ...]).

    Every row has the columns Address / port, Name, Status, Details.
    Open ports are listed one per row; closed ports are listed too when only
    the service checkboxes were used, and summarised when a range was scanned.
    """
    open_ports = sorted(int(p) for p in found if p != 'Echo')
    if not ping_checked:
        ping = 'Ping not checked'
    elif 'Echo' in found:
        ping = 'Answers ping'
    else:
        ping = 'No ping reply'
    if ports:
        summary = '{} open port{} of {} checked'.format(
            len(open_ports), '' if len(open_ports) == 1 else 's', len(ports))
    else:
        summary = 'No ports checked'
    host = (ip, hostname or '(no name)', ping, summary)
    children = []
    for port in open_ports:
        name, details = KNOWN_PORTS.get(port, ('', ''))
        children.append(((f'{port}/tcp', name or '?', 'Open', details or 'Unknown service'), 'open'))
    closed = [p for p in ports if p not in open_ports]
    if range_ports and len(closed) > len(service_ports):
        shown = [p for p in service_ports if p in closed]
        others = len(closed) - len(shown)
    else:
        shown, others = closed, 0
    for port in shown:
        name, details = KNOWN_PORTS.get(port, ('', ''))
        children.append(((f'{port}/tcp', name, 'Closed', details), 'closed'))
    if others:
        children.append((('other ports', '', 'Closed',
                          f'{others} more ports between {range_ports[0]} and {range_ports[-1]}'), 'closed'))
    return host, children
