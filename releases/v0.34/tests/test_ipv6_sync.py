import datetime
import importlib.util
import sqlite3
import sys
import tempfile
import time
import types
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# Parser/unit tests do not need a local Fail2Ban installation. Prefer the real
# module when available; the installer requires it before deployment.
try:
    from fail2ban.client.csocket import CSocket as _CSocket  # noqa: F401
except ModuleNotFoundError:
    fail2ban_module = types.ModuleType('fail2ban')
    client_module = types.ModuleType('fail2ban.client')
    csocket_module = types.ModuleType('fail2ban.client.csocket')
    csocket_module.CSocket = object
    sys.modules.setdefault('fail2ban', fail2ban_module)
    sys.modules.setdefault('fail2ban.client', client_module)
    sys.modules.setdefault('fail2ban.client.csocket', csocket_module)

spec = importlib.util.spec_from_file_location(
    'ipv6_sync', Path(__file__).resolve().parents[1] / 'scripts/f2b-ipv6-sync.py'
)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
now = time.time()
future = now + 7200
fmt = lambda stamp: datetime.datetime.fromtimestamp(stamp).strftime('%Y-%m-%d %H:%M:%S')
address = '2001:db8::1'


def call(command):
    if command == ['status']:
        return [('Number of jail', 2), ('Jail list', ['web', 'recidive'])]
    end = now + 3600 if command[1] == 'web' else future
    return [
        f'{address} \t{fmt(now)} + {int(end - now)} = {fmt(end)}',
        '192.0.2.1 \t' + fmt(now) + ' + 3600 = ' + fmt(now + 3600),
    ]


helper.call = call
all_ips, recidive = helper.snapshot()
assert set(all_ips) == {address} and all_ips[address] == recidive[address]
v4, v4_recidive = helper.snapshot(4)
assert set(v4) == {'192.0.2.1'} and v4_recidive
# nft JSON timeout/expiry values use seconds, not netlink milliseconds.
original_nft = helper.nft
helper.nft = lambda *args: SimpleNamespace(stdout=helper.json.dumps({
    'nftables': [{'set': {'elem': [{'elem': {
        'val': address, 'timeout': 7200, 'expires': 7199,
    }}]}}]
}))
assert now + 7190 < helper.readset('test', 'test')[address] < time.time() + 7200
# Interval/prefix encodings must abort instead of being mistaken for an empty
# set, which could otherwise remove live bans.
helper.nft = lambda *args: SimpleNamespace(stdout=helper.json.dumps({
    'nftables': [{'set': {'elem': [{'prefix': {'addr': address, 'len': 64}}]}}]
}))
try:
    helper.readset('test', 'test')
except RuntimeError as error:
    assert 'Unsupported interval' in str(error)
else:
    raise AssertionError('Unsupported nft interval representation was accepted')
helper.nft = original_nft

with tempfile.TemporaryDirectory() as directory:
    db_path = Path(directory) / 'fail2ban.sqlite3'
    start = round(now) - 100
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute('CREATE TABLE fail2banDb(version INTEGER)')
        db.execute('INSERT INTO fail2banDb VALUES (4)')
        db.execute('CREATE TABLE bips(ip TEXT, jail TEXT, timeofban INTEGER, bantime INTEGER)')
        db.executemany('INSERT INTO bips VALUES (?, ?, ?, ?)', [
            (address, 'web', start, 7200),
            (address, 'peer', start, 14400),
            (address, 'permanent', start, -1),
            (address, 'expired', start, 10),
        ])
    with patch.object(helper, 'FAIL2BAN_DB', db_path):
        assert helper.restored_ban_end(address, 'web', str(start), 600, now) == start + 7200
        assert helper.restored_ban_end(address, 'peer', str(start), 14400, now) == start + 14400
        assert helper.restored_ban_end(address, 'permanent', str(start), 600, now) == start + 600
        assert helper.restored_ban_end(address, 'permanent', str(start), -1, now) == float('inf')
        for jail, time_tag, duration in (
            ('missing', str(start), 7200),
            ('web', str(start + 1), 7200),
            ('web', str(start), 7201),
            ('web', str(start), -1),
            ('web', 'nan', 7200),
        ):
            try:
                helper.restored_ban_end(address, jail, time_tag, duration, now)
            except ValueError:
                continue
            raise AssertionError((jail, time_tag, duration))
        with patch.object(helper, 'sync_lock', nullcontext), \
                patch.object(helper, 'advance_generation') as advance, \
                patch.object(helper, 'reconcile') as reconcile:
            helper.hook_ban(address, '10', 'expired', str(start), '1')
            advance.assert_not_called()
            reconcile.assert_not_called()
            helper.hook_ban(address, '7200', 'web', str(start), '1')
            advance.assert_called_once()
            reconcile.assert_called_once_with(
                {address: start + 7200}, 'docker-block', 'docker-banned-ipv6', prune=False)

with patch.object(helper, 'sync_lock', nullcontext), \
        patch.object(helper, 'generation', side_effect=(14, 15)), \
        patch.object(helper, 'snapshot', return_value=({}, {})), \
        patch.object(helper, 'advance_generation') as advance, \
        patch.object(helper, 'reconcile') as reconcile:
    assert helper.sync_once() is False
    advance.assert_not_called()
    reconcile.assert_not_called()

for ip, suffix in (('192.0.2.18', 'ipv4'), (address, 'ipv6')):
    set_name = f'docker-banned-{suffix}'
    for ranges in (False, True):
        existing = helper.AddressSet({ip: 1100})
        existing.ranges = ranges
        with patch.object(helper.time, 'time', return_value=1000.25), \
                patch.object(helper, 'readset', return_value=existing), \
                patch.object(helper.subprocess, 'run') as write:
            helper.reconcile({ip: 1028}, 'docker-block', set_name, authority={ip: 1028})
            batch = write.call_args.kwargs['input']
            assert f'add element inet docker-block {set_name} {{ {ip} timeout 28s }}' in batch, batch
            assert batch.startswith('flush set ' if ranges else 'delete element '), batch
            write.reset_mock()
            helper.reconcile({ip: 1028}, 'docker-block', set_name, prune=False)
            if ranges:
                assert 'timeout 99s' in write.call_args.kwargs['input']
            else:
                write.assert_not_called()

if '--net' not in sys.argv:
    print('PASS: runtime parser, longest expiry and scoped native restore lookup')
    sys.exit()
helper.nft('add', 'table', 'inet', 'docker-block')
helper.nft('add', 'set', 'inet', 'docker-block', 'docker-banned-ipv6',
           '{ type ipv6_addr; flags timeout; timeout 7d; }')
helper.nft('add', 'table', 'inet', 'fail2ban-filter')
helper.nft('add', 'set', 'inet', 'fail2ban-filter', 'f2b-recidive-v6',
           '{ type ipv6_addr; flags timeout; timeout 30d; }')
helper.nft('add', 'set', 'inet', 'fail2ban-filter', 'f2b-webshell-sweep-v6',
           '{ type ipv6_addr; flags timeout; timeout 365d; }')
helper.nft('add', 'element', 'inet', 'fail2ban-filter', 'f2b-webshell-sweep-v6',
           '{ ' + address + ' timeout 365d }')
assert address in helper.readset('fail2ban-filter', 'f2b-webshell-sweep-v6')
helper.nft('add', 'element', 'inet', 'docker-block', 'docker-banned-ipv6',
           '{ ' + address + ' timeout 60s }')
helper.reconcile(all_ips, 'docker-block', 'docker-banned-ipv6')
actual = helper.readset('docker-block', 'docker-banned-ipv6')[address]
assert actual > now + 7100, (
    'Expected >7100 seconds remaining, got', actual - time.time(),
    helper.nft('-j', 'list', 'set', 'inet', 'docker-block', 'docker-banned-ipv6').stdout,
)
helper.reconcile(all_ips, 'docker-block', 'docker-banned-ipv6')
helper.reconcile(recidive, 'fail2ban-filter', 'f2b-recidive-v6')
# A stale snapshot must not remove a freshly active ban.
helper.reconcile({}, 'docker-block', 'docker-banned-ipv6')
assert address in helper.readset('docker-block', 'docker-banned-ipv6')
helper.snapshot = lambda *args: ({}, {})
helper.reconcile({}, 'docker-block', 'docker-banned-ipv6')
assert not helper.readset('docker-block', 'docker-banned-ipv6')
helper.reconcile({address: float('inf')}, 'docker-block', 'docker-banned-ipv6')
assert helper.readset('docker-block', 'docker-banned-ipv6')[address] > time.time() + 29 * 86400
helper.reconcile({address: float('inf')}, 'docker-block', 'docker-banned-ipv6')
assert helper.readset('docker-block', 'docker-banned-ipv6')[address] > time.time() + 29 * 86400
print('PASS: isolated nftables expiry extension, repeated sync, race guard, unban and permanent ban')

# Both immediate hook families extend rather than ignore existing short bans.
helper.nft('add', 'set', 'inet', 'docker-block', 'docker-banned-ipv4',
           '{ type ipv4_addr; flags timeout; timeout 7d; }')
for ip, name in [('192.0.2.1', 'docker-banned-ipv4'), (address, 'docker-banned-ipv6')]:
    helper.nft('delete', 'element', 'inet', 'docker-block', name, '{ ' + ip + ' }', check=False)
    helper.nft('add', 'element', 'inet', 'docker-block', name, '{ ' + ip + ' timeout 60s }')
    helper.hook_ban(ip, '7200')
    assert helper.readset('docker-block', name)[ip] > time.time() + 7100
    helper.hook_ban(ip, '60')
    assert helper.readset('docker-block', name)[ip] > time.time() + 7100
    helper.hook_ban(ip, '-1')
    assert helper.readset('docker-block', name)[ip] > time.time() + 29 * 86400
print('PASS: real IPv4/IPv6 hook longest expiry and permanent lease')

# Legacy auto-merge sets may encode adjacent addresses as ranges/prefixes.
# Keep the active address and remove only its unbanned neighbour atomically.
helper.nft('add', 'set', 'inet', 'docker-block', 'legacy-interval-ipv4',
           '{ type ipv4_addr; flags interval, timeout; auto-merge; timeout 7d; }')
helper.nft('add', 'element', 'inet', 'docker-block', 'legacy-interval-ipv4',
           '{ 192.0.2.8-192.0.2.9 timeout 7200s }')
interval = helper.readset('docker-block', 'legacy-interval-ipv4')
assert interval.ranges and set(interval) == {'192.0.2.8', '192.0.2.9'}
helper.snapshot = lambda *args: ({'192.0.2.8': time.time() + 3600}, {})
helper.reconcile({'192.0.2.8': time.time() + 3600}, 'docker-block', 'legacy-interval-ipv4')
remaining = helper.readset('docker-block', 'legacy-interval-ipv4')
assert set(remaining) == {'192.0.2.8'} and remaining['192.0.2.8'] > time.time() + 7100
print('PASS: atomic legacy interval split preserves longest active expiry')
