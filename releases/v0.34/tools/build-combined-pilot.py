#!/usr/bin/env python3
"""Stage a dedicated Fail2Ban pilot tree without starting or installing it."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

RELEASE = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = Path('/var/lib/f2b-combined-pilot')
POLICY = (
    'scripts/f2b-combined-native.py',
    'scripts/f2b-import-boot.py',
    'scripts/f2b-import-clock.py',
    'scripts/f2b-import-writers.py',
    'scripts/f2b-finite-boot-authority.py',
    'tools/plan-external-migration.py',
    'tools/collect-external-native.py',
)


def stage(destination, stock_action, root):
    if not root.is_absolute() or '..' in root.parts or not re.fullmatch(r'/[a-zA-Z0-9_/.-]+', str(root)):
        raise ValueError('Expected an absolute pilot path without interpolation characters')
    stock = stock_action.read_bytes()
    if not stock or len(stock) > 65536:
        raise ValueError('Expected the reviewed distribution nftables.conf')
    payload = {f'policy/{Path(path).name}': (RELEASE/path).read_bytes() for path in POLICY}
    payload.update({
        'conf/fail2ban.conf': (
            f'[Definition]\nlogtarget = {root}/daemon.log\n'
            f'dbfile = {root}/native.sqlite3\nsocket = {root}/daemon.sock\n'
            f'pidfile = {root}/daemon.pid\n').encode(),
        'conf/jail.conf': (
            '[pilot-a-import]\nenabled = true\nbackend = polling\n'
            f'filter = synthetic\nlogpath = {root}/synthetic.log\n'
            'findtime = 60\nmaxretry = 2\nbantime = 300\nport = 18444\n'
            'action = nftables-multiport[port="18444", protocol="tcp", table="f2b-combined-pilot", '
            'blocktype="reject with tcp reset"]\n'
            f'         f2b-combined-pilot.py[actname=combined-pilot, profile="{root}/profile.json"]\n').encode(),
        'conf/filter.d/synthetic.conf': b'[Definition]\nfailregex = ^failed from <HOST>$\n',
        'conf/action.d/nftables.conf': stock,
        'conf/action.d/nftables-multiport.conf': (RELEASE/'actions/nftables-multiport.conf').read_bytes(),
        'conf/action.d/nftables-multiport.local': (
            '[Definition]\n'
            f'actionstart = /usr/bin/python3 -I -B {root}/policy/f2b-combined-native.py <addr_family>\n'
        ).encode(),
        'conf/action.d/f2b-combined-pilot.py': (RELEASE/'actions/f2b-combined-pilot.py').read_bytes(),
    })
    manifest = dict(schema=1, profile='external-combined-unban-pilot',
                    files={name: hashlib.sha256(data).hexdigest() for name, data in payload.items()})
    encoded = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
    destination.mkdir(mode=0o700)
    try:
        for name, data in payload.items():
            path = destination/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
        (destination/'MANIFEST.json').write_bytes(encoded)
    except OSError:
        shutil.rmtree(destination)
        raise
    return dict(status='COMBINED_PILOT_STAGED', manifest_sha256=hashlib.sha256(encoded).hexdigest(),
                installed=False, execution_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('stock_nftables_conf', type=Path)
    parser.add_argument('--pilot-root', type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args()
    try:
        print(json.dumps(stage(args.output, args.stock_nftables_conf, args.pilot_root), sort_keys=True))
    except (ValueError, OSError) as error:
        print('Combined pilot refused: ' + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
