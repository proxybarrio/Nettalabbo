"""Offline automated checks for SSH/Telnet tab support (no external hosts)."""
import sys
import threading
import time
import unittest
from unittest.mock import patch
from remote_terminal import connection_command, valid_endpoint, PtySession, TerminalScreen

class RemoteTests(unittest.TestCase):
    def test_valid_endpoint(self):
        self.assertEqual(valid_endpoint('example.org', '22'), ('example.org',22))
        self.assertEqual(valid_endpoint('2001:db8::1', 2222), ('2001:db8::1',2222))
        for host,port in [('-oStrictHostKeyChecking=no',22), ('some host',22), ('ok\nbar',22), ('a',0), ('a',65536)]:
            with self.assertRaises(ValueError): valid_endpoint(host,port)

    @patch('remote_terminal.shutil.which')
    def test_ssh_argv_protected(self, which):
        which.return_value = '/usr/bin/ssh'
        cmd = connection_command('SSH','example.org',2222,'alice')
        self.assertEqual(cmd[-1], 'example.org')
        self.assertEqual(cmd[-3:-1], ['-l','alice'])
        self.assertIn('StrictHostKeyChecking=ask', cmd)
        with self.assertRaises(ValueError):
            connection_command('SSH','example.org',22,'-oProxyCommand=bad')

    @unittest.skipIf(sys.platform == 'win32', 'Linux pseudo-terminal and telnet program')

    @patch('remote_terminal.shutil.which')
    def test_telnet_argv(self, which):
        which.return_value = '/usr/bin/telnet'
        self.assertEqual(connection_command('Telnet','example.org',23), ['/usr/bin/telnet','example.org','23'])

    def test_ansi_screen_and_stream(self):
        screen = TerminalScreen()
        self.assertEqual(screen.feed('connecting\rconnected\nnext'), 'connectedg\nnext')
        self.assertEqual(screen.feed('\r\x1b[2Kdone'), 'connectedg\ndone')
        self.assertEqual(screen.feed('\x1b[2JReady\x1b[1;34m!'), 'Ready!')
        screen.feed('\x1b]0;secret-window-title\x07\nOK')
        self.assertEqual(screen.feed(''), 'Ready!\nOK')

    def test_ssh_style_controlling_terminal(self):
        """SSH authentication requires /dev/tty, not just redirected stdio."""
        import os
        if not __import__('shutil').which('setsid'):
            self.skipTest('util-linux setsid not available')
        out = []
        done = threading.Event()
        session = PtySession(out.append, lambda code: done.set())
        try:
            session.start(['/usr/bin/env', 'python3', '-u', '-c',
                           "import os; fd=os.open('/dev/tty', os.O_RDWR); print('CONTROLLING_TTY_OK', flush=True); os.close(fd)"])
            self.assertTrue(done.wait(10), ''.join(out))
            self.assertIn('CONTROLLING_TTY_OK', ''.join(out))
        finally:
            session.close()

    @unittest.skipIf(sys.platform == 'win32', 'Linux pseudo-terminal and telnet program')

    def test_local_pty_process(self):
        out = []
        hello = threading.Event()
        done = threading.Event()
        def on_text(value):
            out.append(value)
            if 'HELLO' in ''.join(out):
                hello.set()
        session = PtySession(on_text, lambda code: done.set())
        try:
            session.start(['/usr/bin/env','python3','-u','-c',
              'import sys; print("HELLO",flush=True); line=sys.stdin.readline(); print("ECHO:"+line.rstrip(),flush=True)'])
            self.assertTrue(hello.wait(10), ''.join(out))
            self.assertTrue(session.send('test123\n'))
            self.assertTrue(done.wait(10), ''.join(out))
            self.assertIn('ECHO:test123', ''.join(out))
        finally:
            session.close()

if __name__ == '__main__': unittest.main()


class BuiltinTelnetTest(unittest.TestCase):
    def test_negotiation_text_and_input(self):
        import socket
        import threading
        from remote_terminal import (TelnetSession, make_session, IAC, DO, WILL, WONT, SB, SE,
                                     OPT_TTYPE, OPT_ECHO, OPT_NAWS)
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        port = server.getsockname()[1]
        received = []

        def serve():
            conn, _ = server.accept()
            conn.sendall(bytes([IAC, DO, OPT_TTYPE, IAC, WILL, OPT_ECHO, IAC, DO, OPT_NAWS, IAC, DO, 39])
                         + b'Welc' + bytes([IAC]))
            conn.sendall(bytes([IAC]) + b'ome\xc3\xa8\r\n' + bytes([IAC, SB, OPT_TTYPE, 1, IAC, SE]))
            conn.settimeout(3)
            data = b''
            try:
                while b'hi\r\n' not in data:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    data += chunk
            finally:
                received.append(data)
                conn.close()
        threading.Thread(target=serve, daemon=True).start()
        texts, done = [], threading.Event()
        codes = []
        session = make_session(['nettalabbo-telnet', '127.0.0.1', str(port)], texts.append,
                               lambda code: (codes.append(code), done.set()))
        self.assertIsInstance(session, TelnetSession)
        session.start(['nettalabbo-telnet', '127.0.0.1', str(port)])
        for _ in range(100):
            if ''.join(texts).endswith('\r\n'):
                break
            threading.Event().wait(0.05)
        self.assertEqual(''.join(texts), 'Welc\ufffdomeè\r\n')
        self.assertTrue(session.send('hi\r'), (codes, received))
        self.assertTrue(done.wait(5))
        self.assertEqual(codes, [0])
        data = received[0]
        self.assertIn(bytes([IAC, WILL, OPT_TTYPE]), data)
        self.assertIn(bytes([IAC, DO, OPT_ECHO]), data)
        self.assertIn(bytes([IAC, WILL, OPT_NAWS, IAC, SB, OPT_NAWS, 0, 120, 0, 32, IAC, SE]), data)
        self.assertIn(bytes([IAC, WONT, 39]), data)
        self.assertIn(bytes([IAC, SB, OPT_TTYPE, 0]) + b'VT100' + bytes([IAC, SE]), data)
        self.assertTrue(data.endswith(b'hi\r\n'))
        server.close()

    def test_windows_telnet_and_ssh_selection(self):
        from unittest.mock import patch
        import remote_terminal
        with patch.object(remote_terminal, 'WINDOWS', True):
            self.assertEqual(remote_terminal.connection_command('Telnet', 'bbs.example', 23),
                             ['nettalabbo-telnet', 'bbs.example', '23'])
            session = remote_terminal.make_session(['C:/Windows/System32/OpenSSH/ssh.exe'], print, print)
            self.assertIsInstance(session, remote_terminal.ConsoleSession)
            with patch('remote_terminal.shutil.which', return_value=None):
                with self.assertRaisesRegex(FileNotFoundError, 'Optional features'):
                    remote_terminal.connection_command('SSH', 'host.example', 22)
