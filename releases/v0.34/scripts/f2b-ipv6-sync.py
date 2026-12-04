#!/usr/bin/python3
import datetime
import fcntl
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from pathlib import Path

from fail2ban.client.csocket import CSocket


FAIL2BAN_DB = Path('/var/lib/fail2ban/fail2ban.sqlite3')


def call(command):
    socket = CSocket('/var/run/fail2ban/fail2ban.sock', timeout=15)
    try:
        result = socket.send(command)
    finally:
        socket.close()
    if result[0] != 0:
        raise RuntimeError(str(result))
    return result[1]


def snapshot(family=6):
    status = dict(call(['status']))
    jails = status['Jail list']
    if isinstance(jails, str):
        jails = [item.strip() for item in jails.split(',') if item.strip()]
    all_ips = {}
    recidive = {}
    for jail in jails:
        lines = call(['get', jail, 'banip', '--with-time'])
        if not isinstance(lines, list):
            raise RuntimeError('Unexpected ban list')
        for line in lines:
            match = re.fullmatch(r'(\S+)\s+(.+?) \+ (-?\d+) = (.+)', line)
            if not match:
                raise RuntimeError('Unexpected ban timestamp')
            address = ipaddress.ip_address(match[1])
            if address.version != family:
                continue
            end = (float('inf') if int(match[3]) == -1 else
                   datetime.datetime.strptime(match[4], '%Y-%m-%d %H:%M:%S').timestamp())
            if end <= time.time():
                continue
            key = str(address)
            all_ips[key] = max(all_ips.get(key, 0), end)
            if jail == 'recidive':
                recidive[key] = end
    return all_ips, recidive


def nft(*args, check=True):
    return subprocess.run(
        ['nft', *args], check=check, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


class AddressSet(dict):
    ranges = False


def readset(table, name):
    document = json.loads(nft('-j', 'list', 'set', 'inet', table, name).stdout)
    output = AddressSet()
    for obj in document['nftables']:
        if 'set' not in obj:
            continue
        for element in obj['set'].get('elem', []):
            expiry = None
            if isinstance(element, dict) and 'elem' in element:
                expiry = element['elem'].get('expires')
                element = element['elem']['val']
            if isinstance(element, str):
                addresses = [ipaddress.ip_address(element)]
            elif isinstance(element, dict) and 'prefix' in element:
                prefix = element['prefix']
                network = ipaddress.ip_network(str(prefix['addr']) + '/' + str(prefix['len']), strict=False)
                if network.num_addresses > 65536:
                    raise RuntimeError('Unsupported interval size in ' + name + '; preserving all bans')
                addresses = network
                output.ranges = True
            elif isinstance(element, dict) and 'range' in element:
                first, last = map(ipaddress.ip_address, element['range'])
                if first.version != last.version or not 0 <= int(last) - int(first) < 65536:
                    raise RuntimeError('Unsupported interval size in ' + name + '; preserving all bans')
                addresses = (ipaddress.ip_address(value) for value in range(int(first), int(last) + 1))
                output.ranges = True
            else:
                raise RuntimeError('Unsupported interval in ' + name + '; preserving all bans')
            for address in addresses:
                output[str(address)] = float('inf') if expiry is None else time.time() + expiry
    return output


def reconcile(desired, table, name, prune=True, authority=None):
    # Obtain daemon authority before taking the hook-shared lock. Production
    # callers supply a generation-validated snapshot; never query in a write
    # transaction (including interval rebuilds and per-address pruning).
    # Only the generation-validated Docker sync owns the complete deadline.
    exact_docker = (prune and authority is not None and table == 'docker-block' and
                    name in ('docker-banned-ipv4', 'docker-banned-ipv6'))
    if exact_docker:
        now = time.time()
        desired = authority = {address: end for address, end in authority.items() if end > now}
    elif prune and authority is None:
        fresh, recidive = snapshot(6 if name.endswith(('ipv6', '-v6')) else 4)
        authority = recidive if name.startswith('f2b-recidive') else fresh
    seconds = math.ceil if exact_docker else int
    current = readset(table, name)
    if current.ranges:
        # Individual deletes cannot split nft interval elements reliably. Build
        # the active union in one atomic transaction on this owned set only.
        if prune:
            desired = authority
        else:
            desired = {**current, **{ip: max(current.get(ip, 0), end) for ip, end in desired.items()}}
        commands = ['flush set inet ' + table + ' ' + name]
        for address, end in desired.items():
            if not exact_docker:
                end = max(current.get(address, 0), end)
            target = time.time() + 30 * 86400 if end == float('inf') else end
            commands.append('add element inet ' + table + ' ' + name + ' { ' + address +
                            ' timeout ' + str(max(1, seconds(target - time.time()))) + 's }')
        subprocess.run(['nft', '-f', '-'], input='\n'.join(commands)+'\n', text=True, check=True, capture_output=True)
        return
    # A partial observation can only extend an existing lease.
    for address, end in desired.items():
        # timeout 0 inherits a set default on these kernels. Maintain permanent
        # Fail2Ban bans as explicit 30-day leases, renewed by regular sync.
        permanent = end == float('inf')
        target = time.time() + 30 * 86400 if permanent else end
        if address in current:
            remaining_end = current[address]
            if exact_docker and not permanent:
                if target - 1 <= remaining_end <= target:
                    continue
            elif remaining_end >= target - (86400 if permanent else 5):
                continue
        ttl = ' timeout ' + str(max(1, seconds(target - time.time()))) + 's'
        command = 'add element inet ' + table + ' ' + name + ' { ' + address + ttl + ' }\n'
        if address in current:
            command = 'delete element inet ' + table + ' ' + name + ' { ' + address + ' }\n' + command
        subprocess.run(['nft', '-f', '-'], input=command, text=True, check=True, capture_output=True)
    # Refresh authority before removing anything, to avoid racing a new ban.
    for address in (set(current) - set(desired)) if prune else ():
        if address not in authority:
            nft('delete', 'element', 'inet', table, name, '{ ' + address + ' }', check=False)


@contextmanager
def sync_lock():
    # Only local generation/nft operations are allowed while holding this lock.
    fd = os.open('/run/lock/f2b-runtime-sync.lock',
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'r+') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise RuntimeError('Unsafe runtime sync lock; no changes made')
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield lock


def generation(lock):
    lock.seek(0)
    value = lock.read(65)
    if value == '':
        return 0  # Existing empty v0.33/v0.34 lock file.
    if not re.fullmatch(r'[0-9]{1,60}\n', value):
        raise RuntimeError('Invalid runtime sync generation; preserving all bans')
    return int(value)


def advance_generation(lock):
    value = generation(lock) + 1
    lock.seek(0)
    lock.write(str(value) + '\n')
    lock.truncate()
    lock.flush()


def restored_ban_end(address, jail, started, duration, now):
    # Startup callbacks run inside Fail2Ban's worker and cannot query its socket.
    # bips holds the current row for this jail and address, even after bans ages out.
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', jail):
        raise ValueError('Invalid restored jail name')
    start = float(started)
    if not math.isfinite(start) or not 0 <= start <= now + 1:
        raise ValueError('Invalid restored ticket start')

    with closing(sqlite3.connect(FAIL2BAN_DB.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        if db.execute('SELECT version FROM fail2banDb').fetchall() != [(4,)]:
            raise ValueError('Unsupported restored ticket database schema')
        rows = db.execute(
            'SELECT timeofban, bantime FROM bips WHERE jail = ? AND ip = ? LIMIT 2',
            (jail, address),
        ).fetchall()
    if len(rows) != 1:
        raise ValueError('Expected one current native row for restored ticket')
    original_start, original_duration = rows[0]
    if (type(original_start) is not int or original_start != round(start) or
            type(original_duration) is not int or
            (original_duration != -1 and not 0 < duration <= original_duration)):
        raise ValueError('Restored callback disagrees with current native row')
    if original_duration == -1:
        # Fail2Ban may cap a previously permanent ticket on restore.
        return float('inf') if duration == -1 else original_start + duration
    return original_start + original_duration


def hook_ban(address, bantime, jail=None, started=None, restored=None):
    address = str(ipaddress.ip_address(address))
    duration = int(bantime)
    if duration != -1 and duration <= 0:
        raise ValueError('Invalid ban duration')
    if restored not in (None, '0', '1'):
        raise ValueError('Invalid restored callback flag')
    end = float('inf') if duration == -1 else time.time() + duration
    name = 'docker-banned-ipv6' if ':' in address else 'docker-banned-ipv4'
    with sync_lock() as lock:
        if restored == '1':
            end = restored_ban_end(address, jail, started, duration, time.time())
            if end <= time.time():
                return
        # Invalidate pre-hook observations before any kernel submission.
        advance_generation(lock)
        reconcile({address: end}, 'docker-block', name, prune=False)


def sync_once():
    with sync_lock() as lock:
        before = generation(lock)
    # A manual ban may synchronously run its hook while these queries execute.
    # It can now finish: we are not holding the lock needed by that hook.
    snapshots = {family: snapshot(family) for family in (4, 6)}
    with sync_lock() as lock:
        if generation(lock) != before:
            print('Sync deferred: concurrent hook/sync changed authority; no nft writes')
            return False
        advance_generation(lock)
        for family, (all_ips, recidive) in snapshots.items():
            reconcile(all_ips, 'docker-block', 'docker-banned-ipv%d' % family, authority=all_ips)
            reconcile(recidive, 'fail2ban-filter', 'f2b-recidive' + ('-v6' if family == 6 else ''), authority=recidive)
            print('IPv%d sync OK:' % family, len(all_ips), 'active addresses,', len(recidive), 'recidive addresses')
    return True


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'filter-contract':
        commands = []
        enabled = dict(call(['status']))['Jail list']
        if isinstance(enabled, str): enabled = [name.strip() for name in enabled.split(',') if name.strip()]
        for jail in ('f2b-exploit-critical', 'f2b-webshell-sweep', 'f2b-botnet-signatures',
                     'f2b-fuzzing-payloads', 'f2b-web-medium', 'nginx-recon-bonus'):
            if jail not in enabled: continue
            for key in ('failregex', 'ignoreregex'):
                values = call(['get', jail, key])
                if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                    raise RuntimeError('Unexpected typed filter response: ' + jail + '/' + key)
                commands.append(['multi-set', jail, 'add' + key, values])
        print(json.dumps(commands))
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'export':
        jails = dict(call(['status']))['Jail list']
        if isinstance(jails, str): jails = [j.strip() for j in jails.split(',') if j.strip()]
        print(json.dumps({jail: call(['get', jail, 'banip', '--with-time']) for jail in jails}))
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'hook-ban':
        if len(sys.argv) not in (4, 7):
            raise SystemExit('Usage: hook-ban IP BANTIME [JAIL START RESTORED]')
        hook_ban(*sys.argv[2:])
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'check':
        for family in (4, 6):
            all_ips, recidive = snapshot(family)
            print('Active IPv%d bans:' % family, len(all_ips), 'recidive:', len(recidive))
        return
    sync_once()


if __name__ == '__main__':
    main()
