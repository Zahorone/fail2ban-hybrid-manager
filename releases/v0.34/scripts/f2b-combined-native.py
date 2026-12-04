#!/usr/bin/python3
"""Create or reuse the exact native nftables policy of one synthetic pilot."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys


JAIL = 'pilot-a-import'
PORT = 18444
TABLE = 'f2b-combined-pilot'
VERDICT = 'reject-tcp-reset'
PREFIX = {'ip': 'addr-set-', 'ip6': 'addr6-set-'}
VERSION = {'ip': 4, 'ip6': 6}


def native_document(boot, collector):
    rows = []
    for kind, obj in boot.table_rows(boot.kernel(), TABLE):
        key = 'name' if kind == 'table' else 'table'
        rows.append({kind: dict(obj, **{key: collector.STOCK_TABLE})})
    return {'nftables': rows}


def verify(collector, document, members):
    collector.stock_binding(document, {JAIL: members}, {JAIL: ('tcp', (PORT,), VERDICT)})


def inventory(boot, collector):
    document = native_document(boot, collector)
    sets = {row['set']['name']: row['set'].get('elem', []) for row in document['nftables'] if 'set' in row}
    members = {address for values in sets.values() for address in values}
    verify(collector, document, members)
    return document, sets


def ensure_family(family, boot, planner, collector):
    boot.need(family in VERSION, 'Expected one canonical pilot address family')
    document, before = inventory(boot, collector)
    name = PREFIX[family] + JAIL
    if name in before:
        return

    location = dict(family='inet', table=TABLE)
    chain = collector.STOCK_CHAIN
    commands = []
    if not document['nftables']:
        commands.extend([
            {'create': {'table': dict(family='inet', name=TABLE)}},
            {'create': {'chain': dict(location, name=chain, type='filter', hook='input', prio=-1,
                                      policy='accept')}},
        ])
    commands.extend([
        {'create': {'set': dict(location, name=name, type=f'ipv{VERSION[family]}_addr')}},
        {'add': {'rule': dict(location, chain=chain, expr=[
            {'match': dict(op='==', left={'payload': dict(protocol='tcp', field='dport')}, right=PORT)},
            {'match': dict(op='==', left={'payload': dict(protocol=family, field='saddr')}, right='@'+name)},
            collector.stock_verdict(VERDICT, 'tcp', VERSION[family]),
        ])}},
    ])
    boot.nft_submit({'nftables': commands}, planner)
    _, after = inventory(boot, collector)
    boot.need(after == dict(before, **{name: []}), 'Native membership changed during startup')


def main(argv):
    try:
        if os.geteuid() != 0 or len(argv) != 1 or argv[0] not in VERSION:
            raise ValueError('Expected root and one canonical pilot address family')
        program = Path(__file__).resolve().parent
        path = program / 'f2b-import-boot.py'
        spec = importlib.util.spec_from_file_location('combined_boot', path)
        boot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(boot)
        boot.protected(program, directory=True)
        planner = boot.load_module(program, 'plan-external-migration.py')
        collector = boot.load_module(program, 'collect-external-native.py')
        with boot.owner(program.parent):
            ensure_family(argv[0], boot, planner, collector)
        return 0
    except (ValueError, TypeError, OSError, KeyError, subprocess.SubprocessError) as error:
        print('Pilot native startup refused: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
