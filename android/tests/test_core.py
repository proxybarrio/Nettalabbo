"""Tests of the Android network tools; run from the repository root with
PYTHONPATH=.:android/src python -m unittest discover -s android/tests
"""
import socket
import threading
import unittest
from unittest.mock import patch

from nettalabbo_mobile import core


class PingTest(unittest.TestCase):
    def test_icmp_replies_and_summary(self):
        times = iter([12.0, None, 20.0])
        lines = list(core.ping('127.0.0.1', count=3, sleep=lambda s: None,
                               echo=lambda *a: next(times)))
        self.assertEqual(lines[1], 'Reply from 127.0.0.1: seq=1 time=12.0 ms')
        self.assertEqual(lines[2], 'Request timed out: seq=2')
        self.assertIn('3 sent, 2 received, 33% lost', lines)
        self.assertEqual(lines[-1], 'Round trip min/avg/max: 12.0/16.0/20.0 ms')

    def test_falls_back_to_tcp_when_icmp_is_not_allowed(self):
        def refuse(*args):
            raise PermissionError(13, 'Permission denied')
        with patch.object(core, 'tcp_echo', return_value=(1.5, 443)):
            lines = list(core.ping('127.0.0.1', count=2, sleep=lambda s: None, echo=refuse))
        self.assertIn('does not let apps send ICMP', lines[1])
        self.assertEqual(lines[2], 'TCP port 443 of 127.0.0.1: seq=1 time=1.5 ms')

    def test_tcp_echo_counts_refused_connections(self):
        free = socket.socket()
        free.bind(('127.0.0.1', 0))
        port = free.getsockname()[1]
        free.close()
        rtt, used = core.tcp_echo('127.0.0.1', socket.AF_INET, 1.0, (port,))
        self.assertEqual(used, port)
        self.assertIsNotNone(rtt)

    def test_other_errors_and_bad_input(self):
        def broken(*args):
            raise OSError(22, 'Invalid argument')
        with self.assertRaisesRegex(core.ToolError, 'Ping failed'):
            list(core.ping('127.0.0.1', count=1, echo=broken))
        with self.assertRaises(core.ToolError):
            list(core.ping('bad host name!', count=1))

    def test_stop(self):
        stop = threading.Event()
        stop.set()
        lines = list(core.ping('127.0.0.1', count=5, stop=stop, echo=lambda *a: 1.0))
        self.assertEqual(len(lines), 1)


class FakeTracer:
    def __init__(self, host, **kw):
        self.address = '203.0.113.9'
        self.stopped_silent = False

    def trace(self):
        yield 1, '192.168.1.1', 1.2, False, ''
        yield 2, None, None, False, ''
        yield 3, '203.0.113.9', 20.0, True, ''


class TraceTest(unittest.TestCase):
    def test_lines(self):
        lines = list(core.trace('example.org', resolve_names=False, tracer_class=FakeTracer))
        self.assertEqual(lines, ['Route to example.org (203.0.113.9), at most 30 hops',
                                 ' 1  192.168.1.1  1.2 ms', ' 2  *', ' 3  203.0.113.9  20.0 ms'])

    def test_real_loopback(self):
        lines = list(core.trace('127.0.0.1', max_hops=3, resolve_names=False))
        self.assertIn('127.0.0.1', lines[1])


class ScanTest(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(core.parse_ports('22, 80-82'), [22, 80, 81, 82])
        self.assertIn(631, core.parse_ports('common'))
        for bad in ('x', '0-5', '1-2000', '70000'):
            with self.assertRaises(core.ToolError):
                core.parse_ports(bad)

    def test_scan_names_open_ports(self):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(5)
        port = server.getsockname()[1]
        self.addCleanup(server.close)
        with patch.dict(core.port_scan.KNOWN_PORTS, {port: ('Test', 'Test service')}):
            lines = list(core.scan('127.0.0.1', str(port), 1.0))
        self.assertIn('{:>5}/tcp  open  Test  Test service'.format(port), lines)
        self.assertEqual(lines[-1], '1 open, 0 closed or not answering.')


class DnsTest(unittest.TestCase):
    ANSWER = {'id': 1, 'status': 'NOERROR', 'truncated': False, 'server': '192.0.2.53',
              'answers': [{'name': 'example.org.', 'ttl': 300, 'type': 'MX', 'data': '10 mail.example.org.'}]}

    def test_uses_network_servers_then_public(self):
        with patch('dns_wire.lookup', return_value=self.ANSWER) as lookup:
            lines = list(core.dns('example.org', 'mx', servers_lookup=lambda: ['192.0.2.53']))
            lookup.assert_called_with('example.org', 'MX', '192.0.2.53', 3, 1)
            self.assertIn('(this network)', lines[0])
            lines = list(core.dns('example.org', 'MX', servers_lookup=lambda: []))
            self.assertIn('(public', lines[0])
            self.assertEqual(lines[1], 'example.org.  300  MX  10 mail.example.org.')

    def test_ptr_from_address_and_errors(self):
        with patch('dns_wire.lookup', return_value=dict(self.ANSWER, answers=[])) as lookup:
            lines = list(core.dns('192.0.2.10', 'PTR', '1.1.1.1'))
        self.assertEqual(lookup.call_args[0][0], '10.2.0.192.in-addr.arpa')
        self.assertEqual(lines[-1], 'No PTR records.')
        with self.assertRaises(core.ToolError):
            list(core.dns('example.org', 'HINFO'))
        with patch('dns_wire.lookup', side_effect=core.dns_wire.DnsError('timed out')):
            with self.assertRaisesRegex(core.ToolError, 'timed out'):
                list(core.dns('example.org', 'A', '1.1.1.1'))

    def test_android_servers_without_java(self):
        self.assertEqual(core.android_dns_servers(), [])


class WhoisTest(unittest.TestCase):
    def test_follows_iana_referral(self):
        replies = {'whois.iana.org': 'domain: IT\nrefer: whois.nic.it\n', 'whois.nic.it': 'Domain: example.it\n'}
        asked = []

        def fetch(host, port, request, stop=None):
            asked.append((host, request))
            return replies[host]
        lines = list(core.whois('example.it', fetch=fetch))
        self.assertEqual(asked, [('whois.iana.org', 'example.it\r\n'), ('whois.nic.it', 'example.it\r\n')])
        self.assertIn('[whois.nic.it]', lines)
        self.assertEqual(lines[-1], 'Domain: example.it')

    def test_errors(self):
        def fail(*a, **k):
            raise OSError(111, 'Connection refused')
        with self.assertRaisesRegex(core.ToolError, 'Connection refused'):
            list(core.whois('example.org', fetch=fail))
        with self.assertRaises(core.ToolError):
            list(core.whois('a\r\nb'))


if __name__ == '__main__':
    unittest.main()
