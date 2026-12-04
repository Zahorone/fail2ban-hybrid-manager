"""Fixed lab-profile writer inventory for import boot preinstallation."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess


NETWORK = ('NetworkManager.service', 'systemd-networkd.service')
DEPENDENTS = ('fail2ban.service', 'docker.service', 'cron.service', 'ssh.service')
EARLY = ('nftables.service', 'ufw.service')
HOLD = 'f2b-import-early-hold.service'
RESTORE = 'f2b-import-clock-restore.service'
DROP_IN = '97-f2b-import-boot.conf'
UNITS = EARLY + NETWORK + DEPENDENTS + ('ssh.socket', 'chrony.service', 'f2b-boot-native-overlay.service')
EXCLUDED = ('firewalld.service', 'netfilter-persistent.service', 'networking.service',
            'systemd-timesyncd.service', 'nftables.timer', 'iptables.service', 'ip6tables.service')
BASE = Path('/usr/local/sbin/f2b-boot-phases.py')
BASE_PIN = '5d7ba546ac2dd0e3e7121db73f73643361a028624a777b9ba8f9980bcb9bee99'
FILES = (
    Path('/etc/nftables.conf'), Path('/etc/ufw/ufw.conf'), Path('/etc/crontab'),
    BASE, Path('/usr/local/sbin/f2b-nft-boot-restore.py'), Path('/usr/local/sbin/f2b-persistence-state.py'),
    Path('/usr/local/libexec/f2b-runtime-verify.py'), Path('/etc/docker/daemon.json'),
    Path('/etc/NetworkManager/NetworkManager.conf'), Path('/etc/chrony/chrony.conf'),
    Path('/usr/local/sbin/f2b-ipv6-sync.py'), Path('/usr/local/sbin/f2b-save-owned-tables.py'),
    Path('/etc/ssh/sshd_config'),
)
TREES = tuple(Path(path) for path in (
    '/etc/nftables.d', '/etc/ufw', '/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily',
    '/etc/cron.weekly', '/etc/cron.monthly', '/var/spool/cron/crontabs',
    '/etc/NetworkManager/dispatcher.d', '/usr/lib/NetworkManager/dispatcher.d',
    '/etc/NetworkManager/conf.d', '/etc/network', '/etc/netplan', '/etc/systemd/network',
    '/etc/chrony/conf.d', '/etc/chrony/sources.d', '/etc/fail2ban', '/etc/ssh/sshd_config.d',
))
MAX_ENTRIES = 2048
SCHEMA = 3
MESA_MONITOR = 'snap.mesa-2604.component-monitor.service'
MESA_MONITOR_FILE = Path('/etc/systemd/system') / MESA_MONITOR
MESA_MONITOR_PIN = '437d5ba6e053e25bf56c14dbe9c69a5d5d9d933c3cb31275f0611dccce9461ed'
MESA_MONITOR_REVERSE = ('RequiredBy', 'RequisiteOf', 'WantedBy', 'BoundBy', 'UpheldBy',
                        'Triggers', 'TriggeredBy')
OWNED_SNAPSHOTS = {
    Path('/etc/nftables.d/docker-block.nft'): {'docker-banned-ipv4': 4, 'docker-banned-ipv6': 6},
    Path('/etc/nftables.d/fail2ban-filter.nft'): {
        name + suffix: version
        for name in ('f2b-manualblock', 'f2b-nginx-php-errors', 'f2b-nginx-recon-bonus', 'f2b-recidive')
        for suffix, version in (('', 4), ('-v6', 6))
    },
}
SAVED_AT = re.compile(rb'\A# f2b-persistence-saved-at=[0-9]+\.[0-9]{6}\n')
ADDRESS_ELEMENT = re.compile(
    rb'[ \t\n]*([0-9a-fA-F:.]+(?:/[0-9]+)?)(?:-([0-9a-fA-F:.]+))?'
    rb'(?:[ \t]+timeout[ \t]+[0-9]+s)?(?:[ \t]+expires[ \t]+[0-9]+s)?[ \t\n]*'
)


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_saved_members(raw, version):
    for item in raw.split(b','):
        element = ADDRESS_ELEMENT.fullmatch(item)
        need(element is not None, 'Unexpected member syntax in an owned nft snapshot')
        first, last = element.groups()
        if last:
            start, end = (ipaddress.ip_address(value.decode('ascii')) for value in (first, last))
            need(start.version == end.version == version and start <= end, 'Invalid owned nft address range')
        else:
            member = ipaddress.ip_network(first.decode('ascii'), strict=True)
            need(member.version == version, 'Owned nft member has the wrong address family')


def saved_layout(path, data):
    """Keep the exact saver text except metadata and native-overlay membership."""
    table = path.stem.encode('ascii')
    body, headers = SAVED_AT.subn(b'', data)
    need(headers == 1 and body.startswith(b'table inet ' + table + b' {\n') and
         body.endswith(b'\n}\n'), 'Unexpected owned nft snapshot envelope: ' + str(path))
    for name, version in OWNED_SNAPSHOTS[path].items():
        prefix = rb'^\tset ' + name.encode('ascii') + rb' \{\n\t\ttype ipv' + str(version).encode() + rb'_addr\n'
        block = re.compile(prefix + rb'(?:\t\t[^{}\n]+\n)*?'
                           rb'(\t\telements = \{([^{}]*)\}\n)?\t\}\n', re.MULTILINE)
        matches = list(block.finditer(body))
        need(len(matches) == 1, 'Missing or unexpected owned nft set: ' + name)
        match = matches[0]
        if match[2] is not None:
            validate_saved_members(match[2], version)
            body = body[:match.start(1)] + body[match.end(1):]
    return body


def unit_files():
    common = ('[Service]\nType=oneshot\nRemainAfterExit=yes\nUMask=0077\n'
              'RuntimeDirectory=f2b-import-boot\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n')
    command = 'ExecStart=/usr/bin/python3 -I -B /usr/local/libexec/f2b-import-boot/f2b-import-boot.py '
    mounts = 'RequiresMountsFor=/etc/f2b-import-boot /usr/local/libexec/f2b-import-boot\n'
    units = {
        HOLD: ('[Unit]\nDescription=Hold the lab imported public scopes before networking\nDefaultDependencies=no\n'
               'Requires=nftables.service\nWants=ufw.service\nAfter=nftables.service ufw.service\n'
               'Before=network-pre.target shutdown.target\nConflicts=shutdown.target\n' + mounts +
               common + 'TimeoutStartSec=45s\n' + command + 'early\n'),
        RESTORE: ('[Unit]\nDescription=Restore the lab import after authenticated time\n'
                  f'Requires={HOLD} f2b-boot-native-overlay.service\nWants=chrony.service\n'
                  f'After={HOLD} network.target chrony.service f2b-boot-native-overlay.service\n' + mounts +
                  common + 'TimeoutStartSec=125s\n' + command + 'restore\n'),
    }
    for names, dependency in ((NETWORK, HOLD), (DEPENDENTS, RESTORE)):
        for name in names:
            units[name + '.d/' + DROP_IN] = f'[Unit]\nRequires={dependency}\nAfter={dependency}\n'
    return {name: text.encode('ascii') for name, text in units.items()}


def query(*args):
    result = subprocess.run(args, capture_output=True, timeout=8, env={'LC_ALL': 'C'})
    need(result.returncode == 0 and len(result.stdout) < 4 * 1024 * 1024,
         'Cannot inventory reviewed writer state: ' + ' '.join(args))
    return result.stdout


def record(path, read):
    try:
        info = path.lstat()
    except FileNotFoundError:
        need(path not in OWNED_SNAPSHOTS, 'Missing owned nft snapshot: ' + str(path))
        return None
    if path == Path('/var/spool/cron/crontabs'):
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o1730 and
             not any(path.iterdir()), 'User crontabs or an unexpected cron spool layout are outside this lab profile')
        return dict(kind='directory', mode=stat.S_IMODE(info.st_mode))
    need(info.st_uid == 0 and (stat.S_ISLNK(info.st_mode) or not info.st_mode & 0o022),
         'Untrusted installed writer path: ' + str(path))
    if path in OWNED_SNAPSHOTS:
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             'Untrusted owned nft snapshot: ' + str(path))
        return dict(kind='nft-layout', mode=stat.S_IMODE(info.st_mode), sha256=sha(saved_layout(path, read(path))))
    if stat.S_ISDIR(info.st_mode):
        return dict(kind='directory', mode=stat.S_IMODE(info.st_mode))
    if stat.S_ISLNK(info.st_mode):
        target = path.resolve(strict=True)
        need(target.is_file(), 'Directory or unsupported writer symlink: ' + str(path))
        return dict(kind='link', link=os.readlink(path), sha256=sha(read(target)))
    return dict(kind='file', mode=stat.S_IMODE(info.st_mode), sha256=sha(read(path)))


def file_inventory(read):
    paths = set(FILES) | OWNED_SNAPSHOTS.keys()
    for directory in TREES:
        paths.add(directory)
        if directory.is_dir():
            need(not directory.is_symlink(), 'Unsupported writer directory symlink: ' + str(directory))
            for base, directories, files in os.walk(directory, followlinks=False):
                paths.update(Path(base) / item for item in directories + files)
                need(len(paths) <= MAX_ENTRIES, 'Writer file inventory is too large')
    return {str(path): record(path, read) for path in sorted(paths)}


def show(unit, *keys):
    result = subprocess.run(('/usr/bin/systemctl', 'show', unit, '--all', '-p', ','.join(keys)),
                            capture_output=True, text=True, timeout=5, env={'LC_ALL': 'C'})
    properties = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    optional = {'ExecStop', 'DropInPaths'}
    if properties.get('LoadState') == 'not-found':
        optional.add('UnitFileState')
    need(properties.get('LoadState') in ('loaded', 'masked', 'not-found') and
         set(keys) - optional <= properties.keys(), 'No unit metadata for ' + unit)
    for key in set(keys) & optional:
        properties.setdefault(key, '')
    return properties


def nft_entrypoints(read):
    properties = show('nftables.service', 'LoadState', 'ExecStart', 'ExecReload', 'ExecStop')
    need(properties['LoadState'] == 'loaded' and
         re.findall(r'argv\[\]=([^;]+?)\s*;', properties['ExecStart']) ==
         ['/usr/bin/python3 -I -B /usr/local/sbin/f2b-boot-phases.py base'] and
         re.findall(r'argv\[\]=([^;]+?)\s*;', properties['ExecReload']) == ['/bin/false'] and
         not properties['ExecStop'] and sha(read(BASE)) == BASE_PIN,
         'The installed nftables unit differs from the reviewed non-flushing lab entrypoints')
    need(not re.search(rb'(?m)^\s*flush\s+ruleset\b', read(Path('/etc/nftables.conf'))) and
         re.search(rb'(?m)^\s*ENABLED=no\s*$', read(Path('/etc/ufw/ufw.conf'))),
         'Global nftables flush or enabled UFW is outside this lab profile')


def check_excluded():
    for unit in EXCLUDED:
        facts = show(unit, 'LoadState', 'ActiveState', 'UnitFileState')
        need(facts['ActiveState'] in ('inactive', 'failed') and
             facts['UnitFileState'] not in ('enabled', 'enabled-runtime', 'linked', 'linked-runtime'),
             'Uncovered network, clock or firewall unit: ' + unit)


def unit_inventory():
    raw = query('/usr/bin/systemctl', 'list-unit-files', '--no-pager', '--no-legend',
                '--type=service,socket,timer,path')
    rows = [line.split() for line in raw.decode('ascii').splitlines() if line.strip()]
    return [' '.join(row) for row in rows if row[0] not in (HOLD, RESTORE)]


def inventory_index(rows):
    need(type(rows) is list and 0 < len(rows) <= MAX_ENTRIES, 'Unexpected unit inventory size')
    index = {}
    for row in rows:
        need(type(row) is str and len(row) <= 512 and row.isascii(), 'Unexpected unit inventory row')
        columns = row.split(' ')
        need(len(columns) == 3 and all(re.fullmatch(r'[!-~]+', item) for item in columns) and
             columns[0].endswith(('.service', '.socket', '.timer', '.path')) and
             columns[0] not in index and columns[0] not in (HOLD, RESTORE), 'Unexpected unit inventory row')
        index[columns[0]] = ' '.join(columns[1:])
    return index


def reviewed_unit_inventory(read):
    rows = unit_inventory()
    if inventory_index(rows).get(MESA_MONITOR) != 'disabled enabled':
        return rows
    expected = dict(LoadState='loaded', ActiveState='inactive', SubState='dead',
                    UnitFileState='disabled', UnitFilePreset='enabled',
                    FragmentPath=str(MESA_MONITOR_FILE), DropInPaths='')
    expected.update(dict.fromkeys(MESA_MONITOR_REVERSE, ''))
    facts = show(MESA_MONITOR, *expected)
    need(all(facts[key] == value for key, value in expected.items()),
         'Reviewed optional Mesa monitor has different activation or dependencies')
    need(sha(read(MESA_MONITOR_FILE)) == MESA_MONITOR_PIN,
         'Reviewed optional Mesa monitor unit file changed')
    return [row for row in rows if row != MESA_MONITOR + ' disabled enabled']


def verify_unit_inventory(approved, current):
    before, after = inventory_index(approved), inventory_index(current)
    if approved == current:
        return
    names = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
    details = '; '.join(f'{name} ({before.get(name, "absent")} -> {after.get(name, "absent")})'
                        for name in names[:6])
    if len(names) > 6:
        details += f'; {len(names) - 6} more'
    raise ValueError('Installed unit inventory changed: ' + (details or 'unit order differs'))


def snapshot(read):
    nft_entrypoints(read)
    check_excluded()
    units = {}
    for unit in UNITS:
        facts = show(unit, 'LoadState', 'FragmentPath', 'DropInPaths')
        need(facts['LoadState'] == 'loaded' and facts['FragmentPath'], 'Missing reviewed lab unit: ' + unit)
        paths = [facts['FragmentPath'], *shlex.split(facts['DropInPaths'])]
        units[unit] = {path: record(Path(path), read) for path in paths}
    inventory = reviewed_unit_inventory(read)
    return dict(schema=SCHEMA, machine=Path('/etc/machine-id').read_text().strip(),
                units=units, unit_inventory=inventory, files=file_inventory(read))


def approved_writer_data(state, pinned, read):
    raw = read(state / 'writers.json')
    need(sha(raw) == pinned, 'Writer inventory differs from the reviewed pin')
    value = json.loads(raw)
    need(type(value) is dict and value.get('schema') == SCHEMA and set(value) ==
         {'schema', 'machine', 'units', 'unit_inventory', 'files'} and
         value['machine'] == Path('/etc/machine-id').read_text().strip(), 'Unknown lab writer inventory')
    inventory_index(value['unit_inventory'])
    return value


def verify_preinstall(state, pinned, read):
    approved = approved_writer_data(state, pinned, read)
    current = snapshot(read)
    verify_unit_inventory(approved['unit_inventory'], current['unit_inventory'])
    need(current == approved, 'Installed unit, scheduler or writer files drifted since review')
    need(query('/usr/sbin/ufw', 'status').splitlines()[0] == b'Status: inactive',
         'Effective UFW firewall is outside this lab profile')
    return approved


def verify_boot_files(state, pinned, read):
    approved = approved_writer_data(state, pinned, read)
    nft_entrypoints(read)
    check_excluded()
    verify_unit_inventory(approved['unit_inventory'], reviewed_unit_inventory(read))
    need(approved['files'] == file_inventory(read), 'Writer files changed since preinstallation review')
    need(set(approved['units']) == set(UNITS), 'Incomplete reviewed unit bindings')
    for unit, expected in approved['units'].items():
        facts = show(unit, 'LoadState', 'FragmentPath', 'DropInPaths')
        found = [facts['FragmentPath'], *shlex.split(facts['DropInPaths'])]
        own = '/etc/systemd/system/' + unit + '.d/' + DROP_IN
        need(facts['LoadState'] == 'loaded' and set(path for path in found if path != own) == set(expected) and
             all(record(Path(path), read) == expected[path] for path in expected),
             'Reviewed unit changed: ' + unit)
    for name, content in unit_files().items():
        need(read(Path('/etc/systemd/system') / name) == content, 'Installed boot unit differs: ' + name)
    for unit, mode in ((HOLD, 'early'), (RESTORE, 'restore')):
        facts = show(unit, 'LoadState', 'FragmentPath', 'DropInPaths', 'ExecStart')
        need(facts['LoadState'] == 'loaded' and facts['FragmentPath'] == '/etc/systemd/system/' + unit and
             not facts['DropInPaths'] and re.findall(r'argv\[\]=([^;]+?)\s*;', facts['ExecStart']) ==
             ['/usr/bin/python3 -I -B /usr/local/libexec/f2b-import-boot/f2b-import-boot.py ' + mode],
             'Effective boot command differs: ' + unit)
    for names, dependency in ((NETWORK, HOLD), (DEPENDENTS, RESTORE)):
        for name in names:
            effective = show(name, 'LoadState', 'Requires', 'After', 'DropInPaths')
            path = '/etc/systemd/system/' + name + '.d/' + DROP_IN
            need(path in shlex.split(effective['DropInPaths']) and dependency in effective['Requires'].split() and
                 dependency in effective['After'].split(), 'Boot dependency is not effective: ' + name)


def verify_public_listeners(scopes):
    """Reject a bound lab listener in an imported scope without a startup dependency."""
    for line in query('/usr/bin/ss', '-H', '-lntup').decode().splitlines():
        columns = line.split(maxsplit=6)
        need(len(columns) >= 6 and columns[0] in ('tcp', 'udp'), 'Unknown public listener shape')
        protocol, local = columns[0], columns[4]
        host, separator, port = local.rpartition(':')
        need(separator and port.isascii() and port.isdigit(), 'Unknown listener port')
        host = host.strip('[]').split('%', 1)[0]
        if host != '*' and ipaddress.ip_address(host).is_loopback:
            continue
        if not any(scope['protocol'] == protocol and (scope['ports'] is None or int(port) in scope['ports'])
                   for scope in scopes):
            continue
        processes = set(re.findall(r'\("(.*?)",pid=([1-9][0-9]*),fd=', columns[6] if len(columns) == 7 else ''))
        need(bool(processes), 'Unattributed listener in imported scope: ' + local)
        for process, pid in processes:
            # The lab SSH socket can listen early; only its gated ssh.service handles connections.
            if pid == '1' and process == 'systemd' and protocol == 'tcp' and port == '22':
                need(show('ssh.socket', 'LoadState', 'Triggers').get('Triggers') == 'ssh.service',
                     'Unexpected SSH socket activation target')
                continue
            memberships = (Path('/proc') / pid / 'cgroup').read_text().splitlines()
            need(len(memberships) == 1 and memberships[0].startswith('0::/') and
                 any(unit in memberships[0].split('/') for unit in DEPENDENTS),
                 'Listener lacks a reviewed boot dependency: ' + local + ' ' + process)
