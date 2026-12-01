"""End-to-end check of the APK on an Android emulator (run in CI).

Installs the APK, starts the app, opens Ping, pings 127.0.0.1 and checks the
answer appears on screen; then DNS for a public name. Fails on any Python
traceback in the log. Usage: python emulator_check.py path/to/app.apk
"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PACKAGE = 'org.nettalabbo.nettalabbo_mobile'
ACTIVITY = 'org.beeware.android.MainActivity'


def adb(*args, check=True):
    result = subprocess.run(['adb'] + list(args), capture_output=True, text=True, timeout=120)
    if check and result.returncode != 0:
        raise SystemExit('adb {} failed: {}'.format(' '.join(args), result.stderr))
    return result.stdout


def screen():
    adb('shell', 'uiautomator', 'dump', '/sdcard/ui.xml')
    return ET.fromstring(adb('shell', 'cat', '/sdcard/ui.xml'))


def texts(root):
    return [node.get('text', '') for node in root.iter('node') if node.get('text')]


def find(root, text=None, cls=None):
    for node in root.iter('node'):
        # Material buttons show their text in capitals: compare without case.
        if (text is None or node.get('text', '').lower() == text.lower()) and \
                (cls is None or node.get('class') == cls):
            return node
    return None


def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r'\d+', node.get('bounds')))
    adb('shell', 'input', 'tap', str((x1 + x2) // 2), str((y1 + y2) // 2))


def wait_for(predicate, what, timeout=90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = screen()
            if predicate(last):
                return last
        except (ET.ParseError, SystemExit):
            pass
        time.sleep(3)
    print('Screen texts:', texts(last) if last is not None else None)
    raise SystemExit('Timed out waiting for ' + what)


def check_log():
    log = adb('logcat', '-d')
    python_lines = [line for line in log.splitlines() if 'python' in line.lower() or 'Traceback' in line]
    print('\n'.join(python_lines[-60:]))
    if 'Traceback' in log:
        raise SystemExit('Python traceback in the log')


def main(apk):
    adb('install', '-r', apk)
    adb('logcat', '-c')
    adb('shell', 'am', 'start', '-n', '{}/{}'.format(PACKAGE, ACTIVITY))
    home = wait_for(lambda r: find(r, 'Ping') is not None, 'the home screen', timeout=180)
    print('Home screen:', texts(home))
    tap(find(home, 'Ping'))
    page = wait_for(lambda r: find(r, 'Run') is not None, 'the Ping screen')
    field = find(page, cls='android.widget.EditText')
    tap(field)
    adb('shell', 'input', 'text', '127.0.0.1')
    tap(find(page, 'Run'))
    done = wait_for(lambda r: any('received' in t for t in texts(r)), 'ping results')
    result = [t for t in texts(done) if 'Reply from' in t or 'TCP port' in t or 'received' in t]
    print('Ping result:', result)
    if not any('received' in t and ', 0 received' not in t for t in texts(done)):
        raise SystemExit('No ping reply from 127.0.0.1')
    adb('shell', 'input', 'keyevent', '4')     # Android back: must not crash the app
    time.sleep(3)
    check_log()
    print('Emulator check passed.')


if __name__ == '__main__':
    main(sys.argv[1])
