"""Nettalabbo for Android: network tools sized for a phone.

The home screen lists the tools; each tool has its own screen with a few
fields, Run and Stop, and a scrolling result. Network work runs in a
background thread and sends lines back to the screen as they arrive.
"""

import asyncio
import threading

import toga
from toga.style import Pack
from toga.style.pack import BOLD, COLUMN, MONOSPACE, ROW

import nntp_client
from nettalabbo_mobile import core

VERSION = '0.5.5-6'

TOOLS = [
    ('Ping', 'Is a host reachable, and how fast?'),
    ('Trace', 'The routers between you and a host.'),
    ('Port Scan', 'Which services a host offers.'),
    ('DNS', 'Records of a domain: addresses, mail servers, text.'),
    ('WhoIs', 'Who registered a domain or an IP network.'),
    ('Newsgroups', 'Read Usenet groups and mailing lists.'),
]

FIELDS = {
    # key, label, placeholder or choices, default
    'Ping': [('host', 'Host', 'example.org', ''), ('count', 'Pings', ['4', '10', '20'], '4')],
    'Trace': [('host', 'Host', 'example.org', ''), ('hops', 'Max hops', ['30', '15', '64'], '30')],
    'Port Scan': [('host', 'Host', '192.168.1.1', ''),
                  ('ports', 'Ports', 'common, or 1-1024, or 22,80,443', 'common')],
    'DNS': [('name', 'Name', 'example.org', ''), ('type', 'Record', list(core.DNS_TYPES), 'A'),
            ('server', 'DNS server (optional)', 'this network', '')],
    'WhoIs': [('query', 'Domain or IP', 'example.org', ''),
              ('server', 'Server', 'whois.iana.org', 'whois.iana.org')],
}


def runner_for(tool, values, stop):
    """The generator of result lines for a tool and the values typed by the user."""
    if tool == 'Ping':
        return core.ping(values['host'], count=int(values['count']), stop=stop)
    if tool == 'Trace':
        return core.trace(values['host'], max_hops=int(values['hops']), stop=stop)
    if tool == 'Port Scan':
        return core.scan(values['host'], values['ports'], stop=stop)
    if tool == 'DNS':
        return core.dns(values['name'], values['type'], values['server'])
    if tool == 'WhoIs':
        return core.whois(values['query'], values['server'], stop=stop)
    raise ValueError(tool)


def column(*children, **style):
    return toga.Box(children=list(children), style=Pack(direction=COLUMN, **style))


def row(*children, **style):
    return toga.Box(children=list(children), style=Pack(direction=ROW, **style))


class NettalabboApp(toga.App):
    def startup(self):
        self.main_window = toga.MainWindow(title=self.formal_name)
        self.stop = None
        self.current = None
        self.show_home()
        self.main_window.show()

    # -- navigation -------------------------------------------------------
    def set_screen(self, content, name):
        if self.stop is not None:
            self.stop.set()
        self.current = name
        self.main_window.content = content

    def header(self, title, back_to_home=True, back=None):
        children = []
        if back_to_home or back:
            children.append(toga.Button('←', on_press=back or (lambda w: self.show_home()),
                                        style=Pack(width=56, margin_right=8)))
        children.append(toga.Label(title, style=Pack(font_size=18, font_weight=BOLD, flex=1)))
        return row(*children, margin_bottom=8)

    def show_home(self):
        items = [toga.Label('Network tools, from the classic Internet to today.',
                            style=Pack(margin_bottom=12))]
        for name, description in TOOLS:
            items.append(toga.Button(name, on_press=lambda w, n=name: self.open_tool(n),
                                     style=Pack(font_size=16, height=56)))
            items.append(toga.Label(description, style=Pack(margin_bottom=12, font_size=12)))
        items.append(toga.Label('Nettalabbo {} · open source'.format(VERSION),
                                style=Pack(font_size=11, margin_top=8)))
        content = column(self.header('Nettalabbo', back_to_home=False), *items, margin=12)
        self.set_screen(toga.ScrollContainer(content=content, horizontal=False), 'home')

    def open_tool(self, name):
        if name == 'Newsgroups':
            self.show_news_servers()
        else:
            self.show_tool(name)

    # -- generic tool screen ----------------------------------------------
    def show_tool(self, tool):
        self.inputs = {}
        widgets = [self.header(tool)]
        for key, label, hint, default in FIELDS[tool]:
            widgets.append(toga.Label(label, style=Pack(font_size=12)))
            if isinstance(hint, list):
                field = toga.Selection(items=hint, value=default, style=Pack(margin_bottom=8))
            else:
                field = toga.TextInput(value=default, placeholder=hint, style=Pack(margin_bottom=8),
                                       on_confirm=lambda w, t=tool: self.loop.create_task(self.run_tool(t)))
            self.inputs[key] = field
            widgets.append(field)
        self.run_button = toga.Button('Run', on_press=lambda w, t=tool: self.loop.create_task(self.run_tool(t)),
                                      style=Pack(flex=1, height=48, margin_right=8))
        self.stop_button = toga.Button('Stop', on_press=self.stop_tool, enabled=False,
                                       style=Pack(flex=1, height=48))
        widgets.append(row(self.run_button, self.stop_button, margin_bottom=8))
        self.output = toga.MultilineTextInput(readonly=True, style=Pack(flex=1, font_family=MONOSPACE,
                                                                        font_size=12))
        widgets.append(self.output)
        self.set_screen(column(*widgets, margin=12, flex=1), tool)

    def values(self):
        return {key: str(field.value or '').strip() for key, field in self.inputs.items()}

    def append(self, line):
        self.output.value = (self.output.value or '') + line + '\n'
        self.output.scroll_to_bottom()

    def stop_tool(self, widget=None):
        if self.stop is not None:
            self.stop.set()

    async def run_tool(self, tool):
        if self.stop is not None and not self.stop.is_set():
            return
        values = self.values()
        stop = self.stop = threading.Event()
        self.output.value = ''
        self.run_button.enabled = False
        self.stop_button.enabled = True
        loop = asyncio.get_running_loop()
        screen = self.current

        def post(line):
            if self.current == screen and self.stop is stop:
                loop.call_soon_threadsafe(self.append, line)

        def work():
            try:
                for line in runner_for(tool, values, stop):
                    post(line)
                    if stop.is_set():
                        break
            except core.ToolError as exc:
                post(str(exc))
            except Exception as exc:  # noqa: BLE001 - show, never crash the app
                post('Unexpected error: {}'.format(exc))

        await loop.run_in_executor(None, work)
        if self.current == screen and self.stop is stop:
            if stop.is_set():
                self.append('Stopped.')
            self.run_button.enabled = True
            self.stop_button.enabled = False
            self.stop = None

    # -- newsgroups -------------------------------------------------------
    def news_screen(self, title, back, *widgets):
        self.news_status = toga.Label('', style=Pack(font_size=12, margin_bottom=6))
        self.set_screen(column(self.header(title, back=back), self.news_status, *widgets,
                               margin=12, flex=1), 'news')

    async def background(self, function, *args):
        """Run a blocking call in a thread; errors become a status message."""
        loop = asyncio.get_running_loop()
        self.news_status.text = 'Working…'
        try:
            result = await loop.run_in_executor(None, function, *args)
            self.news_status.text = ''
            return result
        except (nntp_client.NNTPError, OSError) as exc:
            self.news_status.text = str(exc)
            return None

    def show_news_servers(self):
        servers = [s for s in nntp_client.PUBLIC_SERVERS if s[4] != 'required']
        widgets = [toga.Label('Choose a server. These work without an account.', style=Pack(margin_bottom=8))]
        for name, host, port, tls, _account, note in servers:
            widgets.append(toga.Button(name, style=Pack(height=52),
                                       on_press=lambda w, s=(name, host, port, tls): self.show_news_groups(s)))
            widgets.append(toga.Label(note, style=Pack(font_size=12, margin_bottom=10)))
        self.news_screen('Newsgroups', lambda w: self.show_home(),
                         toga.ScrollContainer(content=column(*widgets), horizontal=False, style=Pack(flex=1)))

    def show_news_groups(self, server):
        if getattr(self, 'news_server', None) != server:
            self.all_groups = None          # new server: list its groups again
        self.news_server = server
        self.group_find = toga.TextInput(placeholder='Find a group, e.g. linux or italia',
                                         on_confirm=lambda w: self.loop.create_task(self.load_groups()))
        self.group_table = toga.Table(columns=['Group', 'Messages'],
                                      on_select=lambda w: self.loop.create_task(self.open_group()),
                                      style=Pack(flex=1))
        self.news_screen(server[0], lambda w: self.show_news_servers(),
                         row(self.group_find, toga.Button('Find', on_press=lambda w: self.loop.create_task(
                             self.load_groups()), style=Pack(width=80, margin_left=6))),
                         self.group_table)
        self.loop.create_task(self.load_groups())

    def connect(self):
        name, host, port, tls = self.news_server
        return nntp_client.Connection(host, port, tls)

    def fetch_groups(self):
        with self.connect() as nntp:
            return nntp.list_groups()[0]

    async def load_groups(self):
        if self.all_groups is None:
            self.all_groups = await self.background(self.fetch_groups)
            if self.all_groups is None:
                return
        query = (self.group_find.value or '').strip().lower()
        rows = [g for g in self.all_groups if query in g[0].lower()][:500]
        self.group_table.data = [{'group': g[0], 'messages': str(max(0, g[2] - g[1] + 1)) if g[2] >= g[1] else ''}
                                 for g in rows]
        self.news_status.text = '{} groups{}'.format(
            len(rows), ' shown: type in Find to narrow the list' if len(rows) == 500 else '')

    def fetch_messages(self, group):
        with self.connect() as nntp:
            _count, first, last = nntp.group(group)
            start = max(first, last - 99)
            return nntp.overview(start, last) if last >= first else []

    async def open_group(self):
        selection = self.group_table.selection
        if selection is None:
            return
        group = selection.group
        records = await self.background(self.fetch_messages, group)
        if records is None:
            return
        self.show_messages(group, records)

    def show_messages(self, group, records):
        depth, rows = {}, []
        for parent, record in nntp_client.build_threads(records):
            level = depth[parent] + 1 if parent else 0
            depth[record['message_id']] = level
            rows.append({'subject': ('  ' * min(level, 6)) + ('↳ ' if level else '') + record['subject'],
                         'from': record['from'], 'number': record['number']})
        self.messages = rows
        table = toga.Table(columns=['Subject', 'From'], data=rows,
                           on_select=lambda w: self.loop.create_task(self.open_article(group, w)),
                           style=Pack(flex=1))
        self.news_screen(group, lambda w: self.show_news_groups(self.news_server), table)
        self.news_status.text = '{} recent messages, newest discussions first'.format(len(rows))

    def fetch_article(self, group, number):
        with self.connect() as nntp:
            nntp.group(group)
            raw, truncated = nntp.article(number)
        return nntp_client.parse_article(raw, truncated)

    async def open_article(self, group, table):
        selection = table.selection
        if selection is None:
            return
        article = await self.background(self.fetch_article, group, selection.number)
        if article is None:
            return
        headers = article['headers']
        text = '\n'.join('{}: {}'.format(k, headers[k]) for k in ('Subject', 'From', 'Date') if k in headers)
        text += '\n\n' + article['body']
        if article['attachments']:
            text += '\n[Attachments not downloaded: {}]'.format(', '.join(article['attachments']))
        view = toga.MultilineTextInput(readonly=True, value=text,
                                       style=Pack(flex=1, font_family=MONOSPACE, font_size=12))
        records_screen = self.messages
        self.news_screen(headers.get('Subject', 'Message'),
                         lambda w: self.show_messages_from_rows(group, records_screen), view)

    def show_messages_from_rows(self, group, rows):
        table = toga.Table(columns=['Subject', 'From'], data=rows,
                           on_select=lambda w: self.loop.create_task(self.open_article(group, w)),
                           style=Pack(flex=1))
        self.news_screen(group, lambda w: self.show_news_groups(self.news_server), table)


def main():
    return NettalabboApp('Nettalabbo', 'org.nettalabbo.nettalabbo')
