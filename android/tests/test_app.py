"""Screens of the Android app, driven through Toga's dummy backend.

Needs toga-core and toga-dummy (pip install toga-core toga-dummy); skipped
without them.
"""
import os
import sys
import unittest
from pathlib import Path

os.environ.setdefault('TOGA_BACKEND', 'toga_dummy')
try:
    import toga  # noqa: F401
    import toga_dummy  # noqa: F401
except ImportError:  # pragma: no cover
    toga = None

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))   # repository root: test_nntp_client


@unittest.skipIf(toga is None, 'toga-dummy not installed')
class AppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from nettalabbo_mobile.app import main
        cls.app = main()

    def run_async(self, coroutine):
        return self.app.loop.run_until_complete(coroutine)

    def test_home_lists_every_tool(self):
        from nettalabbo_mobile.app import TOOLS
        self.app.show_home()
        self.assertEqual(self.app.current, 'home')
        buttons = [w.text for w in self.app.main_window.content.content.children if hasattr(w, 'on_press')]
        self.assertEqual([b for b in buttons if b != '←'], [name for name, _ in TOOLS])

    def test_ping_screen_runs_and_shows_errors(self):
        self.app.open_tool('Ping')
        self.app.inputs['host'].value = 'not a host!'
        self.run_async(self.app.run_tool('Ping'))
        self.assertEqual(self.app.output.value, 'Enter a host name or an IP address.\n')
        self.assertTrue(self.app.run_button.enabled)
        self.assertFalse(self.app.stop_button.enabled)

    def test_scan_screen(self):
        import socket
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(5)
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        self.app.open_tool('Port Scan')
        self.app.inputs['host'].value = '127.0.0.1'
        self.app.inputs['ports'].value = str(port)
        self.run_async(self.app.run_tool('Port Scan'))
        self.assertIn('{:>5}/tcp  open'.format(port), self.app.output.value)

    def test_leaving_a_screen_stops_the_tool(self):
        self.app.open_tool('Ping')
        import threading
        self.app.stop = threading.Event()
        stop = self.app.stop
        self.app.show_home()
        self.assertTrue(stop.is_set())

    def test_newsgroups_flow(self):
        from test_nntp_client import FakeNewsServer
        server = FakeNewsServer()
        port = server.serve_in_thread()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        app = self.app
        app.show_news_servers()
        app.show_news_groups(('Lab', '127.0.0.1', port, False))
        self.run_async(app.load_groups())
        self.assertEqual([r.group for r in app.group_table.data], ['alt.empty', 'test.one'])
        app.group_find.value = 'test'
        self.run_async(app.load_groups())
        self.assertEqual(len(app.group_table.data), 1)
        records = app.fetch_messages('test.one')
        app.show_messages('test.one', records)
        subjects = [r['subject'] for r in app.messages]
        self.assertEqual(subjects[0], 'First topic')
        self.assertTrue(subjects[1].strip().startswith('↳'))
        article = app.fetch_article('test.one', 2)
        self.assertIn('Hi Ann', article['body'])

    def test_unreachable_news_server_reports_error(self):
        app = self.app
        app.show_news_groups(('Nowhere', '127.0.0.1', 1, False))
        self.run_async(app.load_groups())
        self.assertIn('Cannot connect', app.news_status.text)


if __name__ == '__main__':
    unittest.main()
