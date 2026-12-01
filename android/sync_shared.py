"""Prepare the Android project: copy the shared network modules and set the version.

Run from anywhere: python android/sync_shared.py
The version comes from packaging/control, e.g. 0.5.5-6 -> version 0.5.5, build 6,
so the APK and the Debian package of a release always match.
"""
import re
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SHARED = ['trace_probe.py', 'win_icmp.py', 'dns_wire.py', 'port_scan.py', 'service_catalog.py', 'nntp_client.py']


def main():
    for name in SHARED:
        shutil.copy2(ROOT / name, HERE / 'src' / name)
    shutil.copy2(ROOT / 'LICENSE', HERE / 'LICENSE')
    control = (ROOT / 'packaging' / 'control').read_text(encoding='utf-8')
    full = re.search(r'^Version: (\S+)$', control, re.M).group(1)
    upstream, _, revision = full.partition('-')
    project = HERE / 'pyproject.toml'
    text = project.read_text(encoding='utf-8')
    text = re.sub(r'^version = ".*"$', 'version = "{}"'.format(upstream), text, count=1, flags=re.M)
    text = re.sub(r'^build = \d+$', 'build = {}'.format(int(revision or 1)), text, count=1, flags=re.M)
    project.write_text(text, encoding='utf-8')
    app = HERE / 'src' / 'nettalabbo_mobile' / 'app.py'
    source = app.read_text(encoding='utf-8')
    app.write_text(re.sub(r"^VERSION = '.*'$", "VERSION = '{}'".format(full), source, count=1, flags=re.M),
                   encoding='utf-8')
    print('Android project ready for version', full)


if __name__ == '__main__':
    main()
