import socket
import threading
import unittest
from unittest.mock import patch

import win_icmp
from win_icmp import Reply


def fake_network(routers, destination, silent=()):
    """A fake _send: hop n answers from routers[n-1]; the last hop is the destination."""
    calls = []

    def send(address, family, ttl, timeout_ms, size, dont_fragment):
        calls.append(ttl)
        if ttl in silent:
            return Reply(win_icmp.IP_REQ_TIMED_OUT)
        if ttl <= len(routers):
            return Reply(win_icmp.IP_TTL_EXPIRED_TRANSIT, routers[ttl - 1], 5.0 + ttl)
        return Reply(win_icmp.IP_SUCCESS, destination, 20.0, 57)
    return send, calls


class TracerTest(unittest.TestCase):
    def trace(self, send, **kw):
        with patch('win_icmp._send', send), \
                patch('win_icmp.resolve', return_value=(socket.AF_INET, '203.0.113.9')):
            tracer = win_icmp.Tracer('example.org', **kw)
            return tracer, list(tracer.trace())

    def test_route_to_destination(self):
        send, _calls = fake_network(['192.168.1.1', '10.0.0.1', '198.51.100.1'], '203.0.113.9')
        tracer, hops = self.trace(send, max_hops=30, parallel=4)
        self.assertEqual([h[:2] for h in hops], [(1, '192.168.1.1'), (2, '10.0.0.1'),
                                                 (3, '198.51.100.1'), (4, '203.0.113.9')])
        self.assertTrue(hops[-1][3])
        self.assertEqual(tracer.kinds, ['ICMP'])

    def test_silent_hops_and_retries(self):
        send, calls = fake_network(['192.168.1.1', '10.0.0.1'], '203.0.113.9', silent={2})
        _tracer, hops = self.trace(send, tries=2, parallel=1)
        self.assertEqual(hops[1], (2, None, None, False, ''))
        self.assertEqual(calls.count(2), 2)
        self.assertEqual(hops[-1][1], '203.0.113.9')

    def test_unreachable_stops_with_flag(self):
        def send(address, family, ttl, timeout_ms, size, dont_fragment):
            if ttl == 1:
                return Reply(win_icmp.IP_TTL_EXPIRED_TRANSIT, '192.168.1.1', 1.0)
            return Reply(win_icmp.IP_DEST_HOST_UNREACHABLE, '192.168.1.1', 2.0)
        _tracer, hops = self.trace(send, parallel=4)
        self.assertEqual(hops[-1], (2, '192.168.1.1', 2.0, False, '!H'))
        self.assertEqual(len(hops), 2)

    def test_stops_after_silent_limit(self):
        send, _ = fake_network(['192.168.1.1'], '203.0.113.9', silent=set(range(2, 65)))
        tracer, hops = self.trace(send, tries=1, parallel=4, silent_limit=8, max_hops=30)
        self.assertTrue(tracer.stopped_silent)
        self.assertEqual(len(hops), 9)

    def test_udp_is_refused_and_stop_works(self):
        with patch('win_icmp.resolve', return_value=(socket.AF_INET, '203.0.113.9')):
            with self.assertRaises(win_icmp.TraceError):
                win_icmp.Tracer('example.org', method='UDP')
        stop = threading.Event()
        stop.set()
        send, _ = fake_network(['192.168.1.1'], '203.0.113.9')
        _tracer, hops = self.trace(send, stop=stop)
        self.assertEqual(hops, [])


class ReplyTest(unittest.TestCase):
    def test_messages(self):
        self.assertTrue(Reply(0, '1.2.3.4', 3.0).ok)
        self.assertEqual(Reply(11010).message, 'Request timed out')
        self.assertEqual(Reply(99999).message, 'Error 99999')

    def test_not_available_off_windows(self):
        if win_icmp.WINDOWS:
            self.skipTest('Windows')
        self.assertFalse(win_icmp.available())
        with self.assertRaises(win_icmp.TraceError):
            win_icmp.ping('127.0.0.1')


@unittest.skipUnless(win_icmp.WINDOWS, 'needs Windows')
class RealWindowsTest(unittest.TestCase):
    def test_ping_loopback(self):
        reply = win_icmp.ping('127.0.0.1', timeout=2)
        self.assertTrue(reply.ok, reply)
        self.assertEqual(reply.address, '127.0.0.1')

    def test_trace_loopback(self):
        hops = list(win_icmp.Tracer('127.0.0.1', max_hops=3).trace())
        self.assertEqual(hops[0][1], '127.0.0.1')
        self.assertTrue(hops[0][3])

    def test_ping_ipv6_loopback(self):
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        except OSError:
            self.skipTest('no IPv6')
        reply = win_icmp.ping('::1', socket.AF_INET6, timeout=2)
        self.assertTrue(reply.ok, reply)

    def test_system_dns_servers(self):
        import dns_wire
        self.assertIsInstance(dns_wire.system_servers(), list)


if __name__ == '__main__':
    unittest.main()
