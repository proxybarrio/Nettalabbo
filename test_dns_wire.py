import socket
import socketserver
import struct
import threading
import unittest
from unittest.mock import patch

import dns_wire


def answer_packet(query, records, rcode=0, truncated=False):
    """Build a DNS answer to `query` holding (type, ttl, rdata bytes) records for the question name."""
    ident = query[:2]
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    question_end = 12
    while query[question_end] != 0:
        question_end += query[question_end] + 1
    question = query[12:question_end + 5]
    body = b''
    for rtype, ttl, rdata in records:
        body += b'\xc0\x0c' + struct.pack('!HHIH', rtype, 1, ttl, len(rdata)) + rdata
    return ident + struct.pack('!HHHHH', flags, 1, len(records), 0, 0) + question + body


class FakeDns:
    """UDP and TCP DNS server on localhost answering from a table."""

    def __init__(self, table, truncate_udp=False):
        self.table = table
        self.truncate_udp = truncate_udp
        owner = self

        class Udp(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                sock.sendto(owner.reply(data, udp=True), self.client_address)

        class Tcp(socketserver.BaseRequestHandler):
            def handle(self):
                size = struct.unpack('!H', self.request.recv(2))[0]
                data = b''
                while len(data) < size:
                    data += self.request.recv(size - len(data))
                reply = owner.reply(data, udp=False)
                self.request.sendall(struct.pack('!H', len(reply)) + reply)

        self.udp = socketserver.UDPServer(('127.0.0.1', 0), Udp)
        port = self.udp.server_address[1]
        socketserver.TCPServer.allow_reuse_address = True
        self.tcp = socketserver.TCPServer(('127.0.0.1', port), Tcp)
        self.port = port
        for server in (self.udp, self.tcp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def reply(self, query, udp):
        name, offset = dns_wire.read_name(query, 12)
        rtype = struct.unpack('!H', query[offset:offset + 2])[0]
        records, rcode = self.table.get((name, rtype), ([], 3))
        if udp and self.truncate_udp:
            return answer_packet(query, [], rcode, truncated=True)
        return answer_packet(query, records, rcode)

    def close(self):
        for server in (self.udp, self.tcp):
            server.shutdown()
            server.server_close()


def name_bytes(name):
    return dns_wire.encode_name(name)


class WireTest(unittest.TestCase):
    TABLE = {
        ('example.org.', 1): ([(1, 300, socket.inet_aton('192.0.2.10'))], 0),
        ('example.org.', 28): ([(28, 60, socket.inet_pton(socket.AF_INET6, '2001:db8::1'))], 0),
        ('example.org.', 15): ([(15, 3600, struct.pack('!H', 10) + name_bytes('mail.example.org'))], 0),
        ('example.org.', 16): ([(16, 120, b'\x0bv=spf1 -all' + b'\x05a"b\\c')], 0),
        ('example.org.', 6): ([(6, 900, name_bytes('ns1.example.org') + name_bytes('admin.example.org')
                                + struct.pack('!IIIII', 2026120101, 7200, 900, 1209600, 300))], 0),
        ('example.org.', 257): ([(257, 300, b'\x00\x05issueletsencrypt.org')], 0),
        ('_sip._tcp.example.org.', 33): ([(33, 300, struct.pack('!HHH', 10, 5, 5060)
                                           + name_bytes('sip.example.org'))], 0),
        ('10.2.0.192.in-addr.arpa.', 12): ([(12, 300, name_bytes('host.example.org'))], 0),
    }

    def setUp(self):
        self.server = FakeDns(self.TABLE)
        self.addCleanup(self.server.close)
        patcher = patch('dns_wire.DNS_PORT', self.server.port)
        patcher.start()
        self.addCleanup(patcher.stop)

    def dig(self, *args):
        return dns_wire.run_dig(['dig', '+time=2', '+tries=1', '@127.0.0.1'] + list(args)).stdout

    def test_record_types_in_dig_layout(self):
        self.assertIn('example.org.\t300\tIN\tA\t192.0.2.10', self.dig('+noall', '+answer', '+comments', 'A', 'example.org'))
        self.assertIn('\tAAAA\t2001:db8::1', self.dig('AAAA', 'example.org'))
        self.assertIn('\tMX\t10 mail.example.org.', self.dig('MX', 'example.org'))
        self.assertIn('\tTXT\t"v=spf1 -all" "a\\"b\\\\c"', self.dig('TXT', 'example.org'))
        self.assertIn('\tSOA\tns1.example.org. admin.example.org. 2026120101 7200 900 1209600 300',
                      self.dig('SOA', 'example.org'))
        self.assertIn('\tCAA\t0 issue "letsencrypt.org"', self.dig('CAA', 'example.org'))
        self.assertIn('\tSRV\t10 5 5060 sip.example.org.', self.dig('SRV', '_sip._tcp.example.org'))
        self.assertIn('\tPTR\thost.example.org.', self.dig('-x', '192.0.2.10'))
        self.assertIn('status: NOERROR', self.dig('A', 'example.org'))

    def test_nxdomain_and_short(self):
        self.assertIn('status: NXDOMAIN', self.dig('A', 'missing.example.org'))
        self.assertEqual(self.dig('+short', 'MX', 'example.org'), '10 mail.example.org.\n')

    def test_truncated_answer_retries_over_tcp(self):
        server = FakeDns(self.TABLE, truncate_udp=True)
        self.addCleanup(server.close)
        with patch('dns_wire.DNS_PORT', server.port):
            self.assertIn('192.0.2.10', self.dig('A', 'example.org'))

    def test_unreachable_server(self):
        with patch('dns_wire._exchange_udp', side_effect=socket.timeout('timed out')):
            result = dns_wire.run_dig(['dig', '@127.0.0.1', 'A', 'example.org'])
        self.assertEqual(result.returncode, 9)
        self.assertIn('no servers could be reached', result.stdout)


class ParserTest(unittest.TestCase):
    def test_pointer_loop_is_rejected(self):
        message = b'\0' * 12 + b'\xc0\x0c'
        with self.assertRaises(dns_wire.DnsError):
            dns_wire.read_name(message, 12)

    def test_wrong_id_is_rejected(self):
        ident, query = dns_wire.build_query('example.org', 'A', ident=7)
        reply = answer_packet(query, [])
        with self.assertRaises(dns_wire.DnsError):
            dns_wire.parse_response(reply, ident=8)

    def test_resolv_conf(self):
        from unittest.mock import mock_open
        content = 'search lan\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\nnameserver bogus\n'
        with patch('dns_wire.sys.platform', 'linux'), patch('builtins.open', mock_open(read_data=content)):
            self.assertEqual(dns_wire.system_servers(), ['127.0.0.53', 'fe80::1'])


if __name__ == '__main__':
    unittest.main()
