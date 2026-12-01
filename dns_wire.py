"""Built-in DNS client used when the dig command is not installed (Windows).

It speaks the DNS wire protocol (RFC 1035) over UDP, retries over TCP when an
answer is truncated, and prints its results in the same text layout as
`dig +noall +answer +comments` and `dig +short`, so the code that reads dig
output works unchanged. `run_dig` takes the same argument list that would be
given to dig and returns an object shaped like subprocess.CompletedProcess.
"""

import ipaddress
import os
import random
import re
import socket
import struct
import sys
from types import SimpleNamespace

TYPES = {'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'PTR': 12, 'MX': 15, 'TXT': 16,
         'AAAA': 28, 'SRV': 33, 'OPT': 41, 'CAA': 257, 'ANY': 255}
TYPE_NAMES = {number: name for name, number in TYPES.items()}
RCODES = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}
FALLBACK_SERVERS = ['1.1.1.1', '8.8.8.8']
DNS_PORT = 53


class DnsError(Exception):
    pass


# -- encoding -------------------------------------------------------------
def encode_name(name):
    name = name.rstrip('.')
    out = b''
    if name:
        for label in name.split('.'):
            raw = label.encode('ascii')
            if not 0 < len(raw) < 64:
                raise DnsError('Invalid name: {}'.format(name))
            out += bytes([len(raw)]) + raw
    return out + b'\0'


def build_query(name, rtype, ident=None):
    ident = random.randint(0, 0xFFFF) if ident is None else ident
    header = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 1)   # RD set, one OPT record
    question = encode_name(name) + struct.pack('!HH', TYPES[rtype], 1)
    opt = b'\0' + struct.pack('!HHIH', TYPES['OPT'], 1232, 0, 0)  # EDNS0, 1232-byte UDP answers
    return ident, header + question + opt


def reverse_name(address):
    return ipaddress.ip_address(address).reverse_pointer


# -- decoding -------------------------------------------------------------
def read_name(message, offset, depth=0):
    """Return (dotted name with final dot, offset after the name)."""
    labels = []
    end = None
    jumps = 0
    while True:
        if offset >= len(message):
            raise DnsError('Malformed answer (name runs past the end).')
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise DnsError('Malformed answer (bad pointer).')
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 64 or pointer >= len(message):
                raise DnsError('Malformed answer (pointer loop).')
            offset = pointer
            continue
        if length & 0xC0:
            raise DnsError('Malformed answer (unknown label type).')
        offset += 1
        if length == 0:
            break
        labels.append(message[offset:offset + length].decode('ascii', 'replace'))
        offset += length
    name = '.'.join(labels) + '.'
    return name, end if end is not None else offset


def _character_strings(data):
    parts, i = [], 0
    while i < len(data):
        size = data[i]
        chunk = data[i + 1:i + 1 + size]
        text = ''
        for byte in chunk:
            char = chr(byte)
            if char in '"\\':
                text += '\\' + char
            elif 32 <= byte < 127:
                text += char
            else:
                text += '\\{:03d}'.format(byte)
        parts.append('"{}"'.format(text))
        i += 1 + size
    return parts


def rdata_text(message, rtype, start, length):
    data = message[start:start + length]
    if rtype == TYPES['A'] and length == 4:
        return socket.inet_ntoa(data)
    if rtype == TYPES['AAAA'] and length == 16:
        return str(ipaddress.IPv6Address(data))
    if rtype in (TYPES['NS'], TYPES['CNAME'], TYPES['PTR']):
        return read_name(message, start)[0]
    if rtype == TYPES['MX']:
        preference = struct.unpack('!H', data[:2])[0]
        return '{} {}'.format(preference, read_name(message, start + 2)[0])
    if rtype == TYPES['TXT']:
        return ' '.join(_character_strings(data))
    if rtype == TYPES['SOA']:
        mname, offset = read_name(message, start)
        rname, offset = read_name(message, offset)
        numbers = struct.unpack('!IIIII', message[offset:offset + 20])
        return '{} {} {}'.format(mname, rname, ' '.join(str(n) for n in numbers))
    if rtype == TYPES['SRV']:
        priority, weight, port = struct.unpack('!HHH', data[:6])
        return '{} {} {} {}'.format(priority, weight, port, read_name(message, start + 6)[0])
    if rtype == TYPES['CAA'] and length >= 2:
        flags, tag_length = data[0], data[1]
        tag = data[2:2 + tag_length].decode('ascii', 'replace')
        value = data[2 + tag_length:].decode('utf-8', 'replace').replace('"', '\\"')
        return '{} {} "{}"'.format(flags, tag, value)
    return '\\# {} {}'.format(length, data.hex().upper())


def parse_response(message, ident=None):
    if len(message) < 12:
        raise DnsError('Answer too short.')
    rid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack('!HHHHHH', message[:12])
    if ident is not None and rid != ident:
        raise DnsError('Answer does not match the question.')
    offset = 12
    for _ in range(qdcount):
        _name, offset = read_name(message, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        owner, offset = read_name(message, offset)
        rtype, _klass, ttl, length = struct.unpack('!HHIH', message[offset:offset + 10])
        offset += 10
        if offset + length > len(message):
            raise DnsError('Malformed answer (record runs past the end).')
        answers.append({'name': owner, 'ttl': ttl, 'type': TYPE_NAMES.get(rtype, 'TYPE{}'.format(rtype)),
                        'data': rdata_text(message, rtype, offset, length)})
        offset += length
    return {'id': rid, 'status': RCODES.get(flags & 0xF, 'RCODE{}'.format(flags & 0xF)),
            'truncated': bool(flags & 0x0200), 'answers': answers}


# -- transport ------------------------------------------------------------
def _exchange_udp(server, payload, timeout):
    family = socket.AF_INET6 if ':' in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, DNS_PORT))
        sock.send(payload)
        return sock.recv(65535)


def _exchange_tcp(server, payload, timeout):
    family = socket.AF_INET6 if ':' in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, DNS_PORT))
        sock.sendall(struct.pack('!H', len(payload)) + payload)
        size = struct.unpack('!H', _recv_exact(sock, 2))[0]
        return _recv_exact(sock, size)


def _recv_exact(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise DnsError('Connection closed by the DNS server.')
        data += chunk
    return data


def system_servers():
    """DNS servers configured on this computer (best effort)."""
    servers = []
    if sys.platform == 'win32':
        servers = _windows_servers()
    else:
        try:
            with open('/etc/resolv.conf', encoding='utf-8', errors='replace') as stream:
                for line in stream:
                    match = re.match(r'\s*nameserver\s+(\S+)', line)
                    if match:
                        servers.append(match.group(1))
        except OSError:
            pass
    valid = []
    for server in servers:
        try:
            valid.append(str(ipaddress.ip_address(server.split('%')[0])))
        except ValueError:
            continue
    return valid


def _windows_servers():
    import ctypes

    class IPAddrString(ctypes.Structure):
        pass
    IPAddrString._fields_ = [('Next', ctypes.POINTER(IPAddrString)), ('IpAddress', ctypes.c_char * 16),
                             ('IpMask', ctypes.c_char * 16), ('Context', ctypes.c_ulong)]

    class FixedInfo(ctypes.Structure):
        _fields_ = [('HostName', ctypes.c_char * 132), ('DomainName', ctypes.c_char * 132),
                    ('CurrentDnsServer', ctypes.POINTER(IPAddrString)),
                    ('DnsServerList', IPAddrString), ('NodeType', ctypes.c_uint),
                    ('ScopeId', ctypes.c_char * 260), ('EnableRouting', ctypes.c_uint),
                    ('EnableProxy', ctypes.c_uint), ('EnableDns', ctypes.c_uint)]
    try:
        api = ctypes.WinDLL('iphlpapi.dll')
        size = ctypes.c_ulong(0)
        api.GetNetworkParams(None, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(max(size.value, ctypes.sizeof(FixedInfo)))
        if api.GetNetworkParams(buffer, ctypes.byref(size)) != 0:
            return []
        info = ctypes.cast(buffer, ctypes.POINTER(FixedInfo)).contents
        servers, node = [], ctypes.pointer(info.DnsServerList)
        while node:
            address = node.contents.IpAddress.decode('ascii', 'replace').strip('\0 ')
            if address:
                servers.append(address)
            node = node.contents.Next
        return servers
    except (OSError, AttributeError, ValueError):
        return []


def resolve_server(server):
    try:
        return str(ipaddress.ip_address(server))
    except ValueError:
        try:
            return socket.getaddrinfo(server, 53, type=socket.SOCK_DGRAM)[0][4][0]
        except OSError as exc:
            raise DnsError("couldn't get address for '{}': not found".format(server)) from exc


def lookup(name, rtype, server=None, timeout=3, tries=1):
    """Query one name and type; returns parse_response() output plus the server used."""
    servers = [resolve_server(server)] if server else (system_servers() or FALLBACK_SERVERS)
    last_error = None
    for _attempt in range(max(1, tries)):
        for address in servers:
            ident, payload = build_query(name, rtype)
            try:
                result = parse_response(_exchange_udp(address, payload, timeout), ident)
                if result['truncated']:
                    result = parse_response(_exchange_tcp(address, payload, timeout), ident)
                result['server'] = address
                return result
            except (OSError, DnsError) as exc:
                last_error = exc
    raise DnsError('connection timed out; no servers could be reached'
                   + ('' if last_error is None else ' ({})'.format(last_error)))


# -- dig compatibility ----------------------------------------------------
def run_dig(command, capture_output=True, text=True, timeout=None, check=False, **_ignored):
    """Run a dig-style argument list with the built-in client."""
    args = list(command[1:]) if command and os.path.basename(str(command[0])).startswith('dig') else list(command)
    wait, tries, short, server, reverse = 3, 1, False, None, None
    rest = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith('+time='):
            wait = max(1, int(arg.split('=', 1)[1]))
        elif arg.startswith('+tries='):
            tries = max(1, int(arg.split('=', 1)[1]))
        elif arg == '+short':
            short = True
        elif arg.startswith('+'):
            pass
        elif arg.startswith('@'):
            server = arg[1:]
        elif arg == '-x' and i + 1 < len(args):
            reverse = args[i + 1]
            i += 1
        else:
            rest.append(arg)
        i += 1
    if reverse is not None:
        name, rtype = reverse_name(reverse), 'PTR'
    else:
        types = [a for a in rest if a.upper() in TYPES]
        names = [a for a in rest if a.upper() not in TYPES]
        rtype = types[0].upper() if types else 'A'
        name = names[0] if names else '.'
    try:
        result = lookup(name, rtype, server, wait, tries)
    except DnsError as exc:
        return SimpleNamespace(returncode=9, stdout=';; {}\n'.format(exc), stderr='')
    if short:
        lines = [a['data'] for a in result['answers']]
    else:
        lines = [';; ->>HEADER<<- opcode: QUERY, status: {}, id: {}'.format(result['status'], result['id']),
                 ';; ANSWER SECTION:']
        lines += ['{}\t{}\tIN\t{}\t{}'.format(a['name'], a['ttl'], a['type'], a['data'])
                  for a in result['answers']]
        lines.append(';; SERVER: {}#53'.format(result['server']))
    return SimpleNamespace(returncode=0, stdout='\n'.join(lines) + '\n', stderr='')
