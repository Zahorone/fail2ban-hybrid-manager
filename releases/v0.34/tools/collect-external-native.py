#!/usr/bin/python3
"""Read-only consistency witness for external Fail2Ban runtime and native history."""
import argparse
from contextlib import closing
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


NAME = re.compile(r'[A-Za-z0-9_.:-]{1,128}')
TIMED = re.compile(r'(\S+)\s+(.+?) \+ (-?\d+) = (.*)')
MAX_HISTORY = 100_000
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'
PERMANENT_DISPLAY = '9999-12-31 23:59:59'
MULTIPORT_ACTION = 'nftables-multiport'
ALLPORTS_ACTION = 'nftables-allports'
STOCK_TABLE = 'f2b-table'
STOCK_CHAIN = 'f2b-chain'
MAINTENANCE_TABLE = 'f2b-migration-maintenance'
STOCK_VERDICTS = {
    'drop': 'drop',
    'reject': 'reject-icmp-port-unreachable',
    'reject with tcp reset': 'reject-tcp-reset',
}
STOCK_PORT = r'[1-9][0-9]{0,4}'
STOCK_PORT_ITEM = rf'{STOCK_PORT}(?::{STOCK_PORT})?'
STOCK_PORT_LIST = re.compile(rf'{STOCK_PORT_ITEM}(?:, ?{STOCK_PORT_ITEM}){{0,63}}')
MAX_STOCK_PORTS = 64
RESOLVER_FILES = (Path('/etc/hosts'), Path('/etc/nsswitch.conf'))
RESOLVER_PROBE = '''
import json
from fail2ban.server.ipdns import DNSUtils

names = sorted(DNSUtils.getSelfNames())
addresses = sorted(str(ip) for ip in DNSUtils.getSelfIPs())
print(json.dumps([names, addresses]))
'''


class Refused(ValueError):
    pass


def need(condition, detail):
    if not condition:
        raise Refused(detail)


def digest(value):
    wire = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n'
    return hashlib.sha256(wire.encode()).hexdigest()


def address(value):
    need(type(value) is str and '%' not in value, 'Expected a singleton address')
    parsed = ipaddress.ip_address(value)
    need(str(parsed) == value, 'Noncanonical source IP address')
    return value


def jail_name(value):
    return type(value) is str and NAME.fullmatch(value) is not None


def trusted_path(path, file_type):
    need(path.is_absolute() and '..' not in path.parts, 'Absolute, normalized source path required')
    for parent in path.parents:
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'Untrusted source directory: ' + str(parent))
    info = path.lstat()
    need(file_type(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022 and info.st_nlink == 1,
         'Untrusted source file: ' + str(path))
    return info.st_dev, info.st_ino


def resolver_files():
    snapshot = []
    for path in RESOLVER_FILES:
        identity = trusted_path(path, stat.S_ISREG)
        with path.open('rb') as stream:
            info = os.fstat(stream.fileno())
            need((info.st_dev, info.st_ino) == identity, 'Local resolver file changed: ' + str(path))
            data = stream.read(1024 * 1024 + 1)
        need(len(data) <= 1024 * 1024 and trusted_path(path, stat.S_ISREG) == identity,
             'Local resolver file changed or exceeds size bound: ' + str(path))
        snapshot.append((identity, data))
    return tuple(snapshot)


def local_resolver_names(hosts, nsswitch, hostname):
    host_lines = [line.split('#', 1)[0].partition(':') for line in nsswitch.splitlines()]
    sources = [value.split() for name, separator, value in host_lines if separator and name.strip() == 'hosts']
    need(len(sources) == 1 and sources[0] and sources[0][0] == 'files' and
         (len(sources[0]) == 1 or not sources[0][1].startswith('[')),
         'Local resolver requires an unconditional files-first hosts lookup')
    names = {}
    canonical_names = {'localhost', hostname.lower()}
    for line in hosts.splitlines():
        fields = line.split('#', 1)[0].lower().split()
        if len(fields) < 2:
            continue
        ip = ipaddress.ip_address(fields[0])
        for name in fields[1:]:
            names.setdefault(name, set()).add(ip)
        if hostname.lower() in fields[1:]:
            canonical_names.add(fields[1])
    for name in sorted(canonical_names):
        need({ip.version for ip in names.get(name, ())} == {4, 6},
             'Local hosts must resolve both IPv4 and IPv6 for ' + name)
    need(all(ip.is_loopback for ip in names['localhost']), 'Localhost must resolve only to loopback addresses')
    return {name: sorted(str(ip) for ip in names[name]) for name in sorted(canonical_names)}


def check_local_resolver(peer):
    peer_path = Path('/proc') / str(peer)
    for relative in ('ns/net', 'ns/mnt', 'ns/uts', 'root'):
        need(os.path.samestat(os.stat(Path('/proc/self') / relative), os.stat(peer_path / relative)),
             'Collector and Fail2Ban use different resolver context: ' + relative)
    snapshot = resolver_files()
    hostname = socket.gethostname()
    hosts, nsswitch = (data.decode('utf-8') for _, data in snapshot)
    local = local_resolver_names(hosts, nsswitch, hostname)
    try:
        probe = subprocess.run(('/usr/bin/python3', '-I', '-B', '-c', RESOLVER_PROBE),
                               capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired as exc:
        raise Refused('Local Fail2Ban resolver probe timed out') from exc
    need(probe.returncode == 0 and len(probe.stdout) < 32768, 'Local Fail2Ban resolver probe failed')
    names, addresses = json.loads(probe.stdout)
    names = {name.lower() for name in names}
    observed = {str(ipaddress.ip_address(ip)) for ip in addresses}
    need({'localhost', hostname.lower()} <= names and
         all(name in local and set(local[name]) <= observed for name in names),
         'Effective Fail2Ban self-resolution differs from local hosts')
    need(resolver_files() == snapshot, 'Local resolver files changed during the probe')
    return snapshot


def trusted_daemon(path):
    from fail2ban.client.csocket import CSocket

    identity = trusted_path(path, stat.S_ISSOCK)
    client = CSocket(str(path), timeout=2)
    try:
        # The SDK decodes a Python object from its peer. Authenticate the
        # connected Linux socket before any reply is read.
        credentials = client._CSocket__csock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, _ = struct.unpack('3i', credentials)
        need(uid == 0 and pid > 1 and trusted_path(path, stat.S_ISSOCK) == identity,
             'Failed to authenticate the Fail2Ban socket peer')
        return client, pid
    except Exception:
        client.close()
        raise


def read_native(path):
    identity = trusted_path(path, stat.S_ISREG)
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as connection:
        connection.execute('PRAGMA query_only=ON')
        connection.execute('BEGIN')
        need(connection.execute('SELECT version FROM fail2banDb').fetchall() == [(4,)], 'Unsupported native SQLite schema')
        result = {}
        for table in ('bips', 'bans'):
            # Table names are fixed. Opaque data stays encoded and is never
            # deserialized or included in the exported witness.
            rows = connection.execute(
                f'SELECT jail,ip,timeofban,bantime,bancount,hex(data) FROM {table} '
                'ORDER BY jail,ip,timeofban,bantime,bancount,hex(data)'
            ).fetchmany(MAX_HISTORY + 1)
            need(len(rows) <= MAX_HISTORY, 'Native history exceeds review bound')
            result[table] = rows
    need(trusted_path(path, stat.S_ISREG) == identity, 'Native database identity changed during read')
    return result


def displayed_epoch(text, timezone):
    wall = datetime.strptime(text, DATE_FORMAT)
    need(wall.strftime(DATE_FORMAT) == text, 'Unexpected runtime wall-clock display')
    candidates = {int(wall.replace(tzinfo=timezone, fold=fold).timestamp()) for fold in (0, 1)}
    valid = {value for value in candidates if datetime.fromtimestamp(value, timezone).replace(tzinfo=None) == wall}
    need(len(valid) == 1, 'Ambiguous or nonexistent runtime wall time in ' + timezone.key + ': ' + text)
    return valid.pop()


def observe_runtime(call, database, timezone):
    need(call(['get', 'dbfile']) == str(database), 'Daemon reports a different or disabled database')
    status = call(['status'])
    names = dict(status).get('Jail list')
    if type(names) is str:
        names = [item.strip() for item in names.split(',') if item.strip()]
    need(type(names) in (list, tuple) and bool(names) and len(names) <= 128 and
         all(jail_name(item) for item in names) and len(set(names)) == len(names), 'Invalid active jail inventory')
    runtime = {}
    for jail in sorted(names):
        lines = call(['get', jail, 'banip', '--with-time'])
        need(type(lines) is list and len(lines) <= MAX_HISTORY, 'Unrecognized timed ban response for ' + jail)
        entries = {}
        for line in lines:
            match = TIMED.fullmatch(line) if type(line) is str else None
            need(match is not None, 'Unreadable runtime lifetime for ' + jail)
            ip = address(match[1])
            duration = int(match[3])
            need(ip not in entries and (duration == -1 or duration > 0), 'Ambiguous runtime lifetime for ' + jail)
            start = displayed_epoch(match[2], timezone)
            if duration == -1:
                need(match[4] == PERMANENT_DISPLAY, 'Invalid permanent runtime expiry display')
                end = None
            else:
                end = displayed_epoch(match[4], timezone)
                need(end - start == duration, 'Runtime timestamp and duration disagree for ' + jail)
            entries[ip] = {'duration': duration, 'start': start, 'end': end}
        runtime[jail] = entries
    return runtime


def reconcile_native(runtime, native, sampled_at):
    seen = set()
    tickets = []
    for jail, raw, started, duration, count, _ in native['bips']:
        need(jail_name(jail), 'Invalid original native jail')
        ip = address(raw)
        key = (jail, ip)
        need(key not in seen and type(started) is int and started >= 0 and
             type(duration) is int and (duration == -1 or duration > 0) and
             type(count) is int and count > 0, 'Ambiguous or unknown original native ticket')
        need(started <= sampled_at, 'Native ticket start is in the future: ' + jail + '/' + ip)
        seen.add(key)
        if jail not in runtime or (duration != -1 and started + duration <= sampled_at):
            continue
        reported = runtime[jail].get(ip)
        need(reported is not None, 'Active SQLite ticket missing from runtime: ' + jail + '/' + ip)
        need(reported['duration'] == duration, 'Runtime and SQLite durations disagree: ' + jail + '/' + ip)
        # Fail2Ban displays seconds without fractions and stores native
        # timeofban rounded to the nearest second.
        need(abs(reported['start'] - started) <= 1 and
             (reported['end'] is None if duration == -1 else abs(reported['end'] - started - duration) <= 1),
             'Runtime and SQLite timestamps disagree: ' + jail + '/' + ip)
        tickets.append(dict(jail=jail, ip=ip, started_at=started, duration_seconds=duration, count=count))
    expected = {(jail, ip) for jail, entries in runtime.items() for ip in entries}
    need({(t['jail'], t['ip']) for t in tickets} == expected,
         'Runtime ticket has no equivalent active SQLite authority')
    return sorted(tickets, key=lambda t: (t['jail'], t['ip']))


def wait_for_native_rounding(native, runtime, now_ns):
    # A just-created ticket can round up in bips while its live display
    # truncates to the current second. Let that second elapse, then repeat
    # both observations before accepting the recorded native epoch.
    next_second = now_ns // 1_000_000_000 + 1
    if any(start == next_second and runtime.get(jail, {}).get(ip, {}).get('start') == next_second - 1
           for jail, ip, start, _, _, _ in native['bips'] if type(start) is int):
        time.sleep((next_second * 1_000_000_000 - now_ns) / 1_000_000_000)


def expand_stock_ports(bounds):
    ports = set()
    for first, last in bounds:
        need(type(first) is int and type(last) is int and 1 <= first <= last <= 65535 and
             last - first < MAX_STOCK_PORTS, 'Invalid stock port or range')
        expanded = set(range(first, last + 1))
        need(ports.isdisjoint(expanded) and len(ports) + len(expanded) <= MAX_STOCK_PORTS,
             'Overlapping stock port entries or too many ports')
        ports.update(expanded)
    return tuple(sorted(ports))


def kernel_port_bounds(selector):
    elements = selector
    if type(selector) is dict and set(selector) == {'set'}:
        elements = selector['set']
        need(type(elements) is list and 1 <= len(elements) <= MAX_STOCK_PORTS, 'Invalid stock kernel port set')
    else:
        elements = [selector]
    for item in elements:
        if type(item) is int:
            yield item, item
        else:
            need(type(item) is dict and set(item) == {'range'} and
                 type(item['range']) is list and len(item['range']) == 2, 'Unknown stock kernel port selector')
            yield tuple(item['range'])


def stock_declaration(call, jail):
    actions = call(['get', jail, 'actions'])
    need(actions in ([MULTIPORT_ACTION], [ALLPORTS_ACTION]), 'Expected exactly one supported stock nftables action: ' + jail)
    action = actions[0]
    keys = call(['get', jail, 'actionproperties', action])
    need(type(keys) in (list, tuple) and all(type(key) is str for key in keys),
         'Unrecognized stock action properties: ' + jail)
    def prop(name):
        return call(['get', jail, 'action', action, name])
    protocol, verdict = prop('protocol'), prop('blocktype')
    need(protocol in ('tcp', 'udp') and type(verdict) is str and verdict in STOCK_VERDICTS and
         (verdict != 'reject with tcp reset' or protocol == 'tcp'),
         'Unsupported stock protocol or verdict: ' + jail)
    common = {'name': jail, 'table_family': 'inet', 'table': STOCK_TABLE, 'chain': STOCK_CHAIN,
              'chain_hook': 'input', 'chain_priority': '-1', 'addr_family': 'ip', 'addr_type': 'ipv4_addr',
              'addr_set': 'addr-set-<name>', 'addr_family?family=inet6': 'ip6',
              'addr_type?family=inet6': 'ipv6_addr', 'addr_set?family=inet6': 'addr6-set-<name>'}
    inspected = {key.split('?', 1)[0] for key in common} | {'port', 'blocktype', 'protocol', 'actionban', 'actionstart'}
    need(all(key in common or '?' not in key or key.split('?', 1)[0] not in inspected for key in keys),
         'Unreviewed conditional stock action property: ' + jail)
    need(all(str(prop(key)) == value for key, value in common.items()), 'Unknown loaded stock placement: ' + jail)
    need(prop('actionban').strip() == r'nft add element inet f2b-table <addr_set> \{ <ip> \}',
         'Unknown stock actionban: ' + jail)
    expected = [
        'nft add table inet f2b-table',
        r'nft -- add chain inet f2b-table f2b-chain \{ type filter hook input priority -1 \; \}',
        r'nft add set inet f2b-table <addr_set> \{ type <addr_type>\; \}',
    ]
    prefix = 'nft add rule inet f2b-table f2b-chain '
    suffix = ' <addr_family> saddr @<addr_set> ' + verdict
    ports = None
    if action == ALLPORTS_ACTION:
        expected.append(prefix + rf'meta l4proto \{{ {protocol} \}}' + suffix)
    else:
        port = prop('port')
        need(type(port) is str and STOCK_PORT_LIST.fullmatch(port), 'Unsupported stock port: ' + jail)
        ranges = [item.split(':') for item in port.split(',')]
        ports = expand_stock_ports((int(bounds[0]), int(bounds[-1])) for bounds in ranges)
        expected.extend([
            f"for proto in $(echo '{protocol}' | sed 's/,/ /g'); do",
            prefix + r"$proto dport \{ $(echo '" + port + r"' | sed s/:/-/g) \}" + suffix,
            'done',
        ])
    need([line.strip() for line in prop('actionstart').splitlines() if line.strip()] == expected,
         'Unknown stock actionstart: ' + jail)
    return protocol, ports, STOCK_VERDICTS[verdict]


def stock_verdict(verdict, protocol, version):
    if verdict == 'drop':
        return {'drop': None}
    if verdict == 'reject-tcp-reset':
        need(protocol == 'tcp', 'TCP reset verdict requires TCP')
        return {'reject': {'type': 'tcp reset'}}
    return {'reject': {'type': 'icmp' if version == 4 else 'icmpv6', 'expr': 'port-unreachable'}}


def maintenance_binding(rows):
    expected_chains = {
        hook: dict(family='inet', table=MAINTENANCE_TABLE, name=hook,
                   type='filter', hook=hook, prio=-300, policy='drop')
        for hook in ('input', 'forward')
    }
    selected = []
    table_seen = False
    for row in rows:
        kind, obj = next(iter(row.items()))
        if (obj.get('family'), obj.get('name' if kind == 'table' else 'table')) != ('inet', MAINTENANCE_TABLE):
            continue
        shape = {key: value for key, value in obj.items() if key != 'handle'}
        if kind == 'table':
            need(not table_seen and shape == dict(family='inet', name=MAINTENANCE_TABLE),
                 'Unreviewed maintenance table')
            table_seen = True
        else:
            need(kind == 'chain' and expected_chains.pop(obj.get('name'), None) == shape,
                 'Unreviewed maintenance chain or rule')
        selected.append(row)
    need(table_seen and not expected_chains, 'Incomplete maintenance ingress closure')
    return selected


def stock_binding(document, runtime, declarations, *, maintenance=False):
    need(isinstance(document, dict) and isinstance(document.get('nftables'), list), 'Malformed nftables inventory')
    chain = {'family': 'inet', 'table': STOCK_TABLE, 'name': STOCK_CHAIN,
             'type': 'filter', 'hook': 'input', 'prio': -1, 'policy': 'accept'}
    objects = {key: [] for key in ('table', 'chain', 'set', 'rule')}
    rows = document['nftables']
    need(all(type(row) is dict and len(row) == 1 and type(next(iter(row.values()))) is dict for row in rows),
         'Unrecognized nftables object')
    fence = maintenance_binding(rows) if maintenance else []
    for row in rows:
        kind, obj = next(iter(row.items()))
        if kind == 'metainfo':
            continue
        if maintenance and obj.get('family') == 'inet' and obj.get('table') == MAINTENANCE_TABLE:
            continue
        if kind == 'chain' and obj.get('hook') in ('ingress', 'prerouting', 'input'):
            need({k:v for k,v in obj.items() if k != 'handle'} == chain, 'Competing incoming nftables hook')
        if (obj.get('family'), obj.get('name' if kind == 'table' else 'table')) == ('inet', STOCK_TABLE):
            need(kind in objects, 'Unreviewed object in stock Fail2Ban table')
            objects[kind].append(obj)
    need(len(objects['table']) == len(objects['chain']) <= 1 and
         all({k:v for k,v in obj.items() if k != 'handle'} == chain for obj in objects['chain']),
         'Missing or ambiguous stock base chain')
    need(all(set(obj) <= {'family', 'name', 'handle'} for obj in objects['table']),
         'Unreviewed stock table options')
    sets = {obj['name']: obj for obj in objects['set']}
    need(len(sets) == len(objects['set']), 'Duplicate nftables set identity')
    expected_rules = {}
    matched_ports = {}
    scopes = {}
    for jail, (protocol, ports, verdict) in declarations.items():
        need(verdict in STOCK_VERDICTS.values(), 'Unsupported stock verdict')
        scope_ports = list(ports) if ports is not None else None
        jail_ports = frozenset(ports) if ports is not None else None
        if ports is None:
            selector = {'op':'==', 'left':{'meta':{'key':'l4proto'}}, 'right':protocol}
        else:
            selector = {'op':'==', 'left':{'payload':{'protocol':protocol,'field':'dport'}}, 'right':ports}
        for version, family, prefix in ((4, 'ip', 'addr-set-'), (6, 'ip6', 'addr6-set-')):
            name = prefix + jail
            expected = {ip for ip in runtime[jail] if ipaddress.ip_address(ip).version == version}
            for ip in expected:
                key = (protocol, ip)
                known = jail_ports
                if key in matched_ports:
                    previous = matched_ports[key]
                    need(previous is not None and jail_ports is not None and previous.isdisjoint(jail_ports),
                         'Overlapping stock jail scopes for ' + ip)
                    known = previous | jail_ports
                matched_ports[key] = known
            obj = sets.pop(name, None)
            if obj is None:
                need(not expected, 'Active ticket has no stock kernel set: ' + name)
                continue
            need(obj.get('type') == f'ipv{version}_addr' and
                 set(obj) <= {'family', 'table', 'name', 'handle', 'type', 'elem'}, 'Unreviewed stock set options: ' + name)
            members = [address(value) for value in obj.get('elem', [])]
            need(len(members) == len(set(members)) and set(members) == expected, 'Runtime and kernel membership disagree: ' + name)
            expected_rules[name] = [
                {'match': selector},
                {'match': {'op':'==', 'left':{'payload':{'protocol':family,'field':'saddr'}}, 'right':'@'+name}},
                stock_verdict(verdict, protocol, version),
            ]
        scopes[jail] = dict(hook='input', protocol=protocol, ports=scope_ports, verdict=verdict,
                            policy_sha256=digest(dict(families=[4,6], chain_type='filter', hook='input',
                                                      priority=-1, policy='accept', protocol=protocol,
                                                      ports=scope_ports, source_match='saddr')))
    need(not sets and len(objects['rule']) == len(expected_rules),
         'Unbound set or rule in stock Fail2Ban table')
    for rule in objects['rule']:
        need(rule.get('chain') == STOCK_CHAIN and set(rule) <= {'family','table','chain','handle','expr'},
             'Unreviewed rule placement or attributes')
        expression = rule.get('expr')
        need(isinstance(expression, list) and len(expression) == 3, 'Unreviewed stock rule expression')
        reference = expression[1].get('match', {}).get('right')
        match = expression[0].get('match', {})
        if match.get('left', {}).get('payload', {}).get('field') == 'dport':
            port_values = expand_stock_ports(kernel_port_bounds(match.get('right')))
            expression = [dict(expression[0], match=dict(match, right=port_values)), *expression[1:]]
        need(isinstance(reference, str) and reference.startswith('@') and
             expected_rules.pop(reference[1:], None) == expression,
             'Stock kernel selector or verdict differs from loaded Fail2Ban action')
    return scopes, digest([objects, fence] if maintenance else objects)


def observe_stock(call, runtime, peer, *, maintenance=False):
    need(os.path.samestat(os.stat('/proc/self/ns/net'), os.stat(f'/proc/{peer}/ns/net')),
         'Collector and Fail2Ban use different network namespaces')
    declarations = {jail:stock_declaration(call, jail) for jail in runtime}
    # Keep symbolic ICMP verdict codes in JSON. Ports still arrive as integers.
    reply = subprocess.run(('/usr/sbin/nft', '-j', 'list', 'ruleset'), capture_output=True, text=True, timeout=4)
    need(reply.returncode == 0 and len(reply.stdout) <= 16 * 1024 * 1024, 'Cannot read stock nftables ruleset')
    return stock_binding(json.loads(reply.stdout), runtime, declarations, maintenance=maintenance)


def collect(database, socket_path, source_id, timezone, *, stock_nft=False, maintenance=False, local_resolver=False):
    need(jail_name(source_id), 'Expected stable source identity')
    need(not maintenance or stock_nft, 'Maintenance observation requires stock kernel evidence')
    client, peer = trusted_daemon(socket_path)
    with closing(client):
        def call(request):
            code, result = client.send(request)
            need(code == 0, 'Read-only Fail2Ban request refused: ' + ' '.join(request))
            return result
        wall, monotonic = time.time_ns(), time.monotonic_ns()
        resolver = check_local_resolver(peer) if local_resolver else None
        original = read_native(database)
        runtime = observe_runtime(call, database, timezone)
        stocks = observe_stock(call, runtime, peer, maintenance=maintenance) if stock_nft else None
        wait_for_native_rounding(original, runtime, time.time_ns())
        repeated_runtime = observe_runtime(call, database, timezone)
        repeated_stocks = observe_stock(call, repeated_runtime, peer, maintenance=maintenance) if stock_nft else None
        repeated_native = read_native(database)
        check, current_peer = trusted_daemon(socket_path)
        check.close()
        if local_resolver:
            need(resolver_files() == resolver, 'Local resolver files changed during source observation')
        end, elapsed = time.time_ns(), time.monotonic_ns() - monotonic
        need(peer == current_peer and runtime == repeated_runtime and original == repeated_native and stocks == repeated_stocks,
             'Daemon, runtime or native history changed during observation')
        need(0 <= elapsed <= 12_000_000_000 and abs(end - wall - elapsed) <= 100_000_000,
             'Source observation too slow or wall clock stepped')
        sampled_at = end // 1_000_000_000
        tickets = reconcile_native(runtime, original, sampled_at)
    if stock_nft:
        return dict(schema=2, source_id=source_id, captured_at=sampled_at, native_history_sha256=digest(original),
                    jails=stocks[0], tickets=tickets)
    return dict(schema=1, status='EXTERNAL_NATIVE_EVIDENCE_ONLY', source_id=source_id, captured_at=sampled_at,
                native_history_sha256=digest(original), active_jails=sorted(runtime), tickets=tickets,
                runtime_timezone=timezone.key, kernel_scope_verified=False, execution_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-id', required=True)
    parser.add_argument('--runtime-timezone', required=True, help='Reviewed IANA time zone of the Fail2Ban daemon')
    parser.add_argument('--database', type=Path, default=Path('/var/lib/fail2ban/fail2ban.sqlite3'))
    parser.add_argument('--socket', type=Path, default=Path('/run/fail2ban/fail2ban.sock'))
    parser.add_argument('--stock-nft', action='store_true', help='Emit planner inventory for the verified stock TCP or UDP profile')
    parser.add_argument('--check-local-resolver', action='store_true',
                        help='Require local dual-stack Fail2Ban self-resolution for maintenance')
    args = parser.parse_args()
    try:
        print(json.dumps(collect(args.database, args.socket, args.source_id,
                                 ZoneInfo(args.runtime_timezone), stock_nft=args.stock_nft,
                                 local_resolver=args.check_local_resolver), sort_keys=True))
        return 0
    except (ValueError, OSError, TypeError, KeyError, AttributeError, ImportError,
            sqlite3.Error, ZoneInfoNotFoundError, subprocess.SubprocessError) as exc:
        print('External native evidence refused: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
