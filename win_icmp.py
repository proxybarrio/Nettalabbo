"""Ping and trace on Windows through the system ICMP API (iphlpapi.dll).

Windows lets ordinary users send ICMP echo requests through IcmpSendEcho
(IPv4) and Icmp6SendEcho2 (IPv6): no administrator rights and no external
ping.exe, whose output changes with the system language. Setting the TTL of
the request turns the same call into a trace, as tracert.exe does.

The module imports on every system; the functions work only on Windows.
Tests replace `_send` to exercise the logic elsewhere.
"""

import concurrent.futures
import ctypes
import socket
import sys
import time

from trace_probe import TraceError, resolve

WINDOWS = sys.platform == 'win32'

# Status codes from ipexport.h
IP_SUCCESS = 0
IP_BUF_TOO_SMALL = 11001
IP_DEST_NET_UNREACHABLE = 11002
IP_DEST_HOST_UNREACHABLE = 11003
IP_DEST_PROT_UNREACHABLE = 11004
IP_DEST_PORT_UNREACHABLE = 11005
IP_PACKET_TOO_BIG = 11009
IP_REQ_TIMED_OUT = 11010
IP_BAD_DESTINATION = 11018
IP_TTL_EXPIRED_TRANSIT = 11013
IP_TTL_EXPIRED_REASSEM = 11014
IP_DEST_PROHIBITED = 11021      # IPv6 "administratively prohibited"
IP_FLAG_DF = 0x2

MESSAGES = {
    IP_DEST_NET_UNREACHABLE: 'Destination network unreachable',
    IP_DEST_HOST_UNREACHABLE: 'Destination host unreachable',
    IP_DEST_PROT_UNREACHABLE: 'Destination protocol unreachable',
    IP_DEST_PORT_UNREACHABLE: 'Destination port unreachable',
    IP_PACKET_TOO_BIG: "Packet needs to be fragmented but Don't fragment is set",
    IP_REQ_TIMED_OUT: 'Request timed out',
    IP_BAD_DESTINATION: 'Bad destination',
    IP_TTL_EXPIRED_TRANSIT: 'TTL expired in transit',
    IP_TTL_EXPIRED_REASSEM: 'TTL expired during reassembly',
    IP_DEST_PROHIBITED: 'Communication administratively prohibited',
}

UNREACHABLE_FLAGS = {
    IP_DEST_NET_UNREACHABLE: '!N',
    IP_DEST_HOST_UNREACHABLE: '!H',
    IP_DEST_PROT_UNREACHABLE: '!P',
    IP_DEST_PROHIBITED: '!X',
}


class Reply:
    """One answer: status code, address that answered, round trip in ms, TTL."""

    def __init__(self, status, address=None, rtt=None, ttl=None):
        self.status = status
        self.address = address
        self.rtt = rtt
        self.ttl = ttl

    @property
    def ok(self):
        return self.status == IP_SUCCESS

    @property
    def message(self):
        return 'Reply' if self.ok else MESSAGES.get(self.status, 'Error {}'.format(self.status))

    def __repr__(self):
        return 'Reply({}, {}, {}, {})'.format(self.status, self.address, self.rtt, self.ttl)


# -- ctypes layer (Windows only) -------------------------------------------
class _IPOptions(ctypes.Structure):
    _fields_ = [('Ttl', ctypes.c_ubyte), ('Tos', ctypes.c_ubyte), ('Flags', ctypes.c_ubyte),
                ('OptionsSize', ctypes.c_ubyte), ('OptionsData', ctypes.c_void_p)]


class _EchoReply(ctypes.Structure):
    _fields_ = [('Address', ctypes.c_uint32), ('Status', ctypes.c_ulong),
                ('RoundTripTime', ctypes.c_ulong), ('DataSize', ctypes.c_ushort),
                ('Reserved', ctypes.c_ushort), ('Data', ctypes.c_void_p),
                ('Options', _IPOptions)]


class _IPv6AddressEx(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('sin6_port', ctypes.c_ushort), ('sin6_flowinfo', ctypes.c_ulong),
                ('sin6_addr', ctypes.c_ushort * 8), ('sin6_scope_id', ctypes.c_ulong)]


class _Echo6Reply(ctypes.Structure):
    _fields_ = [('Address', _IPv6AddressEx), ('Status', ctypes.c_ulong),
                ('RoundTripTime', ctypes.c_uint)]


class _SockaddrIn6(ctypes.Structure):
    _fields_ = [('sin6_family', ctypes.c_short), ('sin6_port', ctypes.c_ushort),
                ('sin6_flowinfo', ctypes.c_ulong), ('sin6_addr', ctypes.c_ubyte * 16),
                ('sin6_scope_id', ctypes.c_ulong)]


_api = None


def _load():
    global _api
    if _api is None:
        if not WINDOWS:
            raise TraceError('The Windows ICMP service is available only on Windows.')
        lib = ctypes.WinDLL('iphlpapi.dll', use_last_error=True)
        handle = ctypes.c_void_p
        lib.IcmpCreateFile.restype = handle
        lib.Icmp6CreateFile.restype = handle
        lib.IcmpCloseHandle.argtypes = [handle]
        lib.IcmpSendEcho.argtypes = [handle, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_ushort,
                                     ctypes.POINTER(_IPOptions), ctypes.c_void_p, ctypes.c_ulong,
                                     ctypes.c_ulong]
        lib.IcmpSendEcho.restype = ctypes.c_ulong
        lib.Icmp6SendEcho2.argtypes = [handle, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.POINTER(_SockaddrIn6), ctypes.POINTER(_SockaddrIn6),
                                       ctypes.c_void_p, ctypes.c_ushort, ctypes.POINTER(_IPOptions),
                                       ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
        lib.Icmp6SendEcho2.restype = ctypes.c_ulong
        lib.Icmp6ParseReplies.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        lib.Icmp6ParseReplies.restype = ctypes.c_ulong
        _api = lib
    return _api


def _send(address, family, ttl, timeout_ms, size, dont_fragment):
    """Send one echo request and wait for the answer (blocking)."""
    api = _load()
    payload = (b'NETTALABBO' * (size // 10 + 1))[:size]
    data = ctypes.create_string_buffer(payload, max(1, size))
    options = _IPOptions(Ttl=max(1, min(255, ttl)), Tos=0,
                         Flags=IP_FLAG_DF if dont_fragment else 0, OptionsSize=0, OptionsData=None)
    if family == socket.AF_INET6:
        handle = api.Icmp6CreateFile()
        if not handle or handle == ctypes.c_void_p(-1).value:
            raise TraceError('Windows could not open an IPv6 ICMP handle.')
        try:
            source = _SockaddrIn6(sin6_family=socket.AF_INET6)
            target = _SockaddrIn6(sin6_family=socket.AF_INET6)
            ctypes.memmove(target.sin6_addr, socket.inet_pton(socket.AF_INET6, address.split('%')[0]), 16)
            size_reply = ctypes.sizeof(_Echo6Reply) + size + 8 + 64
            buffer = ctypes.create_string_buffer(size_reply)
            count = api.Icmp6SendEcho2(handle, None, None, None, ctypes.byref(source), ctypes.byref(target),
                                       data, len(payload), ctypes.byref(options), buffer, size_reply,
                                       int(timeout_ms))
            if not count:
                return Reply(ctypes.get_last_error() or IP_REQ_TIMED_OUT)
            api.Icmp6ParseReplies(buffer, size_reply)
            reply = _Echo6Reply.from_buffer(buffer)
            raw = b''.join(int(word).to_bytes(2, 'little') for word in reply.Address.sin6_addr)
            answered = socket.inet_ntop(socket.AF_INET6, raw)
            return Reply(reply.Status, answered, float(reply.RoundTripTime), None)
        finally:
            api.IcmpCloseHandle(handle)
    handle = api.IcmpCreateFile()
    if not handle or handle == ctypes.c_void_p(-1).value:
        raise TraceError('Windows could not open an ICMP handle.')
    try:
        target = int.from_bytes(socket.inet_aton(address), 'little')
        size_reply = ctypes.sizeof(_EchoReply) + size + 8 + 64
        buffer = ctypes.create_string_buffer(size_reply)
        count = api.IcmpSendEcho(handle, target, data, len(payload), ctypes.byref(options),
                                 buffer, size_reply, int(timeout_ms))
        if not count:
            return Reply(ctypes.get_last_error() or IP_REQ_TIMED_OUT)
        reply = _EchoReply.from_buffer(buffer)
        answered = socket.inet_ntoa(int(reply.Address).to_bytes(4, 'little'))
        return Reply(reply.Status, answered, float(reply.RoundTripTime), int(reply.Options.Ttl))
    finally:
        api.IcmpCloseHandle(handle)


def available():
    if not WINDOWS:
        return False
    try:
        _load()
        return True
    except (OSError, AttributeError, TraceError):
        return False


def ping(address, family=socket.AF_INET, ttl=128, timeout=1.0, size=32, dont_fragment=False):
    """One echo request. Returns a Reply; never raises for network outcomes."""
    return _send(address, family, ttl, max(1, int(timeout * 1000)), max(0, min(1400, int(size))),
                 dont_fragment)


class Tracer:
    """Trace with ICMP echo requests of growing TTL (as tracert.exe does).

    Same interface as trace_probe.Tracer, so the Trace page uses either.
    """

    def __init__(self, host, method='Auto', max_hops=30, first_hop=1, timeout=2.0,
                 payload_size=32, tries=2, parallel=4, delay=0.0, stop=None,
                 clock=time.monotonic, silent_limit=8):
        if method == 'UDP':
            raise TraceError('On Windows traces use ICMP: choose Auto or ICMP.')
        self.family, self.address = resolve(host)
        self.max_hops = max(1, min(64, int(max_hops)))
        self.first_hop = max(1, min(self.max_hops, int(first_hop)))
        self.timeout = max(0.5, float(timeout))
        self.size = max(0, min(1400, int(payload_size)))
        self.tries = max(1, min(3, int(tries)))
        self.parallel = max(1, min(16, int(parallel)))
        self.delay = max(0.0, float(delay))
        self.stop = stop
        self.silent_limit = max(0, int(silent_limit))
        self.stopped_silent = False
        self.kinds = ['ICMP']

    def _stopped(self):
        return self.stop is not None and self.stop.is_set()

    def _probe(self, hop):
        reply = None
        for _attempt in range(self.tries):
            if self._stopped():
                return None
            reply = _send(self.address, self.family, hop, int(self.timeout * 1000), self.size, False)
            if reply.status != IP_REQ_TIMED_OUT:
                return reply
        return reply

    def trace(self):
        """Yield (hop, address or None, rtt_ms or None, reached, flag) in hop order."""
        hop = self.first_hop
        silent = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.parallel) as pool:
            while hop <= self.max_hops and not self._stopped():
                batch = list(range(hop, min(self.max_hops, hop + self.parallel - 1) + 1))
                futures = []
                for number in batch:
                    futures.append(pool.submit(self._probe, number))
                    if self.delay:
                        time.sleep(self.delay)
                finished = False
                for number, future in zip(batch, futures):
                    reply = future.result()
                    if self._stopped():
                        return
                    if reply is None or reply.status in (IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_REASSEM) \
                            or not reply.address or reply.address in ('0.0.0.0', '::'):
                        silent += 1
                        yield number, None, None, False, ''
                        if self.silent_limit and silent >= self.silent_limit and number < self.max_hops:
                            self.stopped_silent = True
                            return
                        continue
                    silent = 0
                    reached = reply.ok
                    flag = UNREACHABLE_FLAGS.get(reply.status, '')
                    if reply.status == IP_DEST_PORT_UNREACHABLE and reply.address == self.address:
                        reached, flag = True, ''
                    yield number, reply.address, max(reply.rtt or 0.0, 0.01), reached, flag
                    if reached or flag:
                        finished = True
                        break
                if finished:
                    return
                hop = batch[-1] + 1
