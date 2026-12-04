#!/usr/bin/python3
"""Scoped mail start/stop suppression. Default is read-only; no reload/restart."""
import argparse
import ast
import configparser
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
SOURCE = Path(__file__).resolve().parent
CONFIG = Path('/etc/fail2ban')
TARGET = CONFIG / 'jail.d/zzzz-f2b-mail-lifecycle.local'
EXCEPTIONS = {'sshd', 'f2b-exploit-critical'}
MAIL = {'mail', 'mail-whois', 'mail-whois-lines', 'sendmail', 'sendmail-whois', 'sendmail-whois-lines'}


class Refused(RuntimeError): pass


def verify_payload():
    root = SOURCE.parent; path = root / 'MAIL-LIFECYCLE-MANIFEST.json'
    if not path.exists(): raise Refused('Use the complete verified standalone mail lifecycle archive')
    manifest = json.loads(path.read_text())
    if manifest.get('schema') != 'mail-lifecycle-v1': raise Refused('Unknown mail lifecycle payload')
    if any(p.is_symlink() for p in root.rglob('*')): raise Refused('Payload symlinks forbidden')
    actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}
    if actual != set(manifest['files']) | {'MAIL-LIFECYCLE-MANIFEST.json', 'SHA256SUMS'}: raise Refused('Payload inventory mismatch')
    for name, digest in manifest['files'].items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts or hashlib.sha256((root / relative).read_bytes()).hexdigest() != digest:
            raise Refused('Payload checksum mismatch')


def run(*args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=20)
    if result.returncode: raise Refused('Read/check command failed (details kept private): ' + args[0])
    return result.stdout


def socket(command):
    from fail2ban.client.csocket import CSocket
    client = CSocket('/var/run/fail2ban/fail2ban.sock', timeout=3)
    try: result = client.send(command)
    finally: client.close()
    if result[0] != 0: raise Refused('Fail2Ban command refused; retain private evidence')
    return result[1]


def secure(path, missing=False):
    for item in (path, *path.parents):
        if missing and not item.exists() and not item.is_symlink(): continue
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused('Unsafe mail hotfix path/ancestor: ' + str(item))
    if path.exists() and not path.is_file(): raise Refused('Expected regular mail hotfix file: ' + str(path))


def fingerprint():
    result = {}
    for path in CONFIG.rglob('*'):
        if path.is_symlink(): raise Refused('Symlinked configuration requires review')
        if path.is_file() and path != TARGET:
            secure(path); result[str(path.relative_to(CONFIG))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def structural(reader, jail, text):
    """Expand action-list macros, not scalar recipient/transport/banaction refs."""
    for _ in range(30):
        depth = 0; quote = None; out = []; index = 0; changed = False
        while index < len(text):
            char = text[index]
            if quote:
                if char == quote and (index == 0 or text[index-1] != '\\'): quote = None
            elif char in '\"\'': quote = char
            elif char == '[': depth += 1
            elif char == ']': depth -= 1
            if not quote and not depth and text[index:index+2] == '%(':
                match = re.match(r'%\(([^)]+)\)s', text[index:])
                if match:
                    key = match[1]; resolved = reader.get(jail, key)
                    if '[' in resolved or '\n' in resolved:
                        out.append(reader.get(jail, key, raw=True)); index += len(match[0]); changed = True; continue
            if depth < 0: raise Refused('Ambiguous action list')
            out.append(char); index += 1
        if depth or quote: raise Refused('Unbalanced action options')
        output = ''.join(out)
        if not changed: return output
        text = output
    raise Refused('Recursive action-list macros require review')


def trusted_mail(name, conffiles):
    """Stock distro definitions; narrow local transport/recipient overrides only."""
    seen = set()
    def visit(path):
        if path in seen: return
        if not path.exists():
            if path.suffix == '.local': return
            raise Refused('Missing stock mail definition: ' + str(path))
        seen.add(path); secure(path)
        # Inspect each physical section, without inheriting [DEFAULT] keys into
        # INCLUDES. For example helpers-common.conf declares grep defaults that
        # are values, never additional include filenames.
        parser = configparser.ConfigParser(interpolation=None, default_section='__MAIL_HOTFIX_UNUSED_DEFAULT__')
        parser.read(path)
        if path.suffix == '.conf':
            if hashlib.md5(path.read_bytes()).hexdigest() != conffiles.get(str(path)):
                raise Refused('Unknown local mail definition; nothing overwritten: ' + str(path))
            visit(path.with_suffix('.local'))
        else:
            for section in parser.sections():
                allowed = ({'dest', 'sender', 'sendername', 'mailcmd', 'grepopts', 'grepmax', 'logpath', 'protocol', 'chain'}
                           if section == 'Init' else {'_whois_command'} if section == 'Definition' else set())
                if set(parser[section]) - allowed: raise Refused('Unknown local mail command override: ' + str(path))
        if parser.has_section('INCLUDES'):
            for value in parser['INCLUDES'].values():
                for filename in value.split():
                    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.(conf|local)', filename): raise Refused('Unknown mail include path')
                    visit(CONFIG / 'action.d' / filename)
    visit(CONFIG / 'action.d' / (name + '.conf'))


def commands(config):
    output = run('fail2ban-client', '-c', str(config), '-d')
    return [ast.literal_eval(line) for line in output.splitlines() if line.startswith('[')]


def action_map(stream):
    result = {}
    for command in stream:
        if len(command) >= 5 and command[0] == 'set' and command[2] == 'addaction':
            raise Refused('Python actions require explicit review')
        if len(command) == 5 and command[2] == 'action':
            result[(command[1], command[3])] = dict(command[4])
        elif len(command) == 6 and command[2] == 'action':
            result.setdefault((command[1], command[3]), {})[command[4]] = command[5]
    return result


def runtime(expected):
    jails = dict(socket(['status']))['Jail list']
    if isinstance(jails, str): jails = [j.strip() for j in jails.split(',') if j.strip()]
    if set(jails) != {j for j, _ in expected}: raise Refused('Configured/live jail profiles differ')
    result = {}
    for jail in sorted(jails):
        names = socket(['get', jail, 'actions'])
        if set(names) != {a for j, a in expected if j == jail}: raise Refused('Configured/live actions differ')
        for name in names:
            properties = socket(['get', jail, 'actionproperties', name])
            result[(jail, name)] = {key: socket(['get', jail, 'action', name, key]) for key in properties}
    return result


def assert_config_live(configured, loaded):
    from fail2ban.server.mytime import MyTime
    for key, values in configured.items():
        for prop, value in values.items():
            if prop == 'bantime': continue  # ignored dynamic tag, not stored on CommandAction
            if prop == 'timeout': value = MyTime.str2seconds(value)
            if loaded[key].get(prop, object()) != value: raise Refused('Configured/live action property drift; no changes made')


def prove(before, after, changes):
    normalized = []
    for command in after:
        command = list(command)
        if len(command) == 5 and command[2] == 'action' and (command[1], command[3]) in changes:
            props = dict(command[4]); original = action_map(before)[(command[1], command[3])]
            for field in ('actionstart', 'actionstop'):
                if props.get(field) != '': raise Refused('Mail lifecycle suppression ineffective')
                if field in original: props[field] = original[field]
                else: props.pop(field)
            command[4] = list(props.items())
        normalized.append(command)
    # Compare action maps independent of property order, not action/rule ordering.
    before_non = [c for c in before if not (len(c) >= 3 and c[2] == 'action')]
    after_non = [c for c in normalized if not (len(c) >= 3 and c[2] == 'action')]
    if before_non != after_non or action_map(before) != action_map(normalized):
        raise Refused('Candidate changes outside mail lifecycle; no changes made')


def plan():
    from fail2ban.client.jailsreader import JailsReader
    from fail2ban.client.actionreader import ActionReader
    from fail2ban.helpers import extractOptions, splitWithOptions
    secure(TARGET, missing=True)
    if TARGET.exists(): raise Refused('Existing lifecycle override requires its recorded rollback; no overwrite/adoption')
    files = fingerprint(); before = commands(CONFIG); actions = action_map(before)
    loaded = runtime(actions); assert_config_live(actions, loaded)
    conffiles = {}
    for line in run('dpkg-query', '-W', '-f=${Conffiles}', 'fail2ban').splitlines():
        row = line.split()
        if len(row) == 2: conffiles[row[0]] = row[1]
    reader = JailsReader(basedir=str(CONFIG))
    if not reader.read() or not reader.getOptions(ignoreWrong=False): raise Refused('Invalid jail configuration')
    output = ['# Owned mail lifecycle-only hotfix; rollback before action-list reconfiguration.\n']
    changes = set()
    for jail_reader in reader.jails:
        jail = jail_reader.getName()
        raw = splitWithOptions(structural(jail_reader, jail, jail_reader.get(jail, 'action', raw=True)))
        resolved = splitWithOptions(jail_reader.options['action'])
        if len(raw) != len(resolved): raise Refused('Ambiguous action macro expansion')
        patched = []
        for template, effective in zip(raw, resolved):
            name, options = extractOptions(effective)
            if name.endswith('.py'): raise Refused('Python actions require explicit review')
            if name in MAIL:
                trusted_mail(name, conffiles)
                for field in ('actionstart', 'actionstop'):
                    if options.get(field, ''): raise Refused('Inline local mail lifecycle command requires review')
                action_name = ActionReader(name, jail, dict(options), basedir=str(CONFIG)).getName()
                if jail not in EXCEPTIONS:
                    changes.add((jail, action_name))
                    _, raw_options = extractOptions(template)
                    extra = ', '.join(field + '=""' for field in ('actionstart', 'actionstop') if field not in raw_options)
                    if extra: template = template.rstrip()[:-1] + ', ' + extra + ']' if template.rstrip().endswith(']') else template.strip() + '[' + extra + ']'
            else:
                action_name = ActionReader(name, jail, dict(options), basedir=str(CONFIG)).getName()
                values = actions.get((jail, action_name), {})
                if re.search(r'mail|smtp', name, re.I) or 'mailcmd' in values or any(
                        re.search(r'(?i)\b(?:sendmail|mail|msmtp|smtp)\b|Subject:', str(values.get(field, '')))
                        for field in ('actionstart', 'actionstop', 'actionban')):
                    raise Refused('Unknown mail action family; nothing overwritten')
            patched.append(template.strip())
        if jail not in EXCEPTIONS and any(j == jail for j, _ in changes):
            output.append('[' + jail + ']\naction = ' + '\n         '.join(patched) + '\n')
    if not changes: raise Refused('No supported non-exception mail instances to change')
    content = '\n'.join(output).encode()
    with tempfile.TemporaryDirectory(prefix='f2b-mail-check-') as temporary:
        candidate = Path(temporary) / 'config'; shutil.copytree(CONFIG, candidate)
        (candidate / 'jail.d' / TARGET.name).write_bytes(content)
        run('fail2ban-client', '-c', str(candidate), '-t')
        prove(before, commands(candidate), changes)
    if 'recidive' in {j for j, _ in actions}:
        for key, expected in (('maxretry', 5), ('findtime', 30*86400), ('bantime', 30*86400)):
            if socket(['get', 'recidive', key]) != expected: raise Refused('Recidive policy is not 5/30d/30d; hotfix does not change it')
    return {'content': content, 'files': files, 'actions': loaded, 'changes': sorted(changes), 'configured': actions}


def backup_property(value):
    if isinstance(value, re.Pattern):
        return {'compiled_pattern': value.pattern, 'flags': int(value.flags)}
    return value


def restored_property(value):
    if isinstance(value, dict) and value.keys() == {'compiled_pattern', 'flags'}:
        return re.compile(value['compiled_pattern'], value['flags'])
    return value


def pack(actions):
    return [
        [jail, name, {key: backup_property(value) for key, value in values.items()}]
        for (jail, name), values in sorted(actions.items())
    ]


def unpack(actions):
    return {
        (jail, name): {key: restored_property(value) for key, value in values.items()}
        for jail, name, values in actions
    }


def atomic(path, content):
    secure(path, missing=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.mail-lifecycle-', delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content); stream.flush(); os.fsync(stream.fileno()); os.replace(temporary, path)
        finally: temporary.unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(directory)
    finally: os.close(directory)


def state(directory, status): atomic(directory / 'state.json', (json.dumps({'status': status}) + '\n').encode())


def semantic():
    spec = importlib.util.spec_from_file_location('mail_runtime_guard', SOURCE / 'lab-nft-snapshot.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module


def bans():
    started = time.time()
    names = dict(socket(['status']))['Jail list']
    if isinstance(names, str): names = [x.strip() for x in names.split(',') if x.strip()]
    return {'sample_started': started, 'jails': {j: socket(['get', j, 'banip', '--with-time']) for j in names}}


def guard_bans(before, after):
    def records(data):
        result = {}
        for jail, lines in data['jails'].items():
            result[jail] = {}
            for line in lines:
                match = re.fullmatch(r'(\S+)\s+(.+?) \+ (-?\d+) = (.+)', line)
                if not match: raise Refused('Unknown native ticket format')
                end = None if int(match[3]) == -1 else dt.datetime.strptime(match[4], '%Y-%m-%d %H:%M:%S').timestamp()
                result[jail][match[1]] = (line, end)
        return result
    old, new = records(before), records(after)
    if old.keys() != new.keys(): raise Refused('Concurrent native jail change')
    for jail, tickets in old.items():
        if new[jail].keys() - tickets.keys(): raise Refused('Concurrent native ban added; no ban writes attempted')
        for address, (line, end) in tickets.items():
            if address not in new[jail]:
                if end is not None and end + 1 <= after['sample_started']: continue
                raise Refused('Concurrent native unban/uncertain expiry; no re-add attempted')
            if new[jail][address][0] != line: raise Refused('Native ticket/expiry changed; no TTL reset attempted')


def deploy():
    proposal = plan()
    if fingerprint() != proposal['files'] or runtime(proposal['configured']) != proposal['actions']:
        raise Refused('Configuration/runtime changed since preflight')
    helper = semantic(); nft_before = helper.capture(run); ban_before = bans()
    backup_root = Path('/var/backups'); secure(backup_root / 'mail-safety-placeholder', missing=True)
    backup = Path(tempfile.mkdtemp(prefix='f2b-mail-lifecycle-', dir=backup_root)); backup.chmod(0o700)
    atomic(backup / 'override.local', proposal['content'])
    manifest = {'schema': 1, 'files': proposal['files'], 'actions': pack(proposal['actions']),
                'changes': proposal['changes'], 'sha256': hashlib.sha256(proposal['content']).hexdigest()}
    atomic(backup / 'manifest.json', (json.dumps(manifest, sort_keys=True) + '\n').encode())
    atomic(backup / 'manifest.sha256', (hashlib.sha256((backup / 'manifest.json').read_bytes()).hexdigest() + '\n').encode())
    atomic(backup / 'runtime-before.json', json.dumps(nft_before).encode())
    atomic(backup / 'native-before.json', json.dumps(ban_before).encode())
    state(backup, 'applying'); print('Private mail-only backup:', backup)
    changed = []
    try:
        with TARGET.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600); stream.write(proposal['content']); stream.flush(); os.fsync(stream.fileno())
        for jail, name in proposal['changes']:
            for field in ('actionstart', 'actionstop'):
                changed.append((jail, name, field))
                socket(['set', jail, 'action', name, field, ''])
        after = runtime(proposal['configured']); expected = dict(proposal['actions'])
        expected = {key: dict(value) for key, value in expected.items()}
        for key in map(tuple, proposal['changes']): expected[key].update(actionstart='', actionstop='')
        if after != expected or fingerprint() != proposal['files']: raise Refused('Unexpected property/config change')
        nft_after, ban_after = helper.capture(run), bans()
        atomic(backup / 'runtime-after.json', json.dumps(nft_after).encode())
        atomic(backup / 'native-after.json', json.dumps(ban_after).encode())
        helper.compare(nft_before, nft_after); guard_bans(ban_before, ban_after)
        state(backup, 'applied')
    except Exception:
        # Restore ONLY owned callback fields/file; never reset bans/firewall or
        # force any concurrent recipient/transport/enforcement modification.
        state(backup, 'recovering')
        try:
            for jail, name, field in reversed(changed):
                original = proposal['actions'][(jail, name)][field]
                current = socket(['get', jail, 'action', name, field])
                if current == original: continue  # A refused setter need not have changed the field.
                if current != '': raise Refused('Concurrent lifecycle edit; private recovery required')
                socket(['set', jail, 'action', name, field, original])
            if TARGET.exists():
                if hashlib.sha256(TARGET.read_bytes()).hexdigest() != manifest['sha256']: raise Refused('Owned override changed/partial; private recovery required')
                TARGET.unlink()
            state(backup, 'failed-restored')
        except Exception:
            state(backup, 'recovery-required'); raise
        raise
    print('PASS: mail lifecycle-only apply; no reload/start/stop/ban/unban or global mail-common edit')


def rollback(backup):
    secure(backup / 'manifest.json'); secure(backup / 'override.local'); secure(TARGET)
    secure(backup / 'manifest.sha256')
    if hashlib.sha256((backup / 'manifest.json').read_bytes()).hexdigest() != (backup / 'manifest.sha256').read_text().strip():
        raise Refused('Private backup manifest checksum mismatch')
    manifest = json.loads((backup / 'manifest.json').read_text())
    secure(backup / 'state.json')
    if json.loads((backup / 'state.json').read_text()).get('status') != 'applied':
        raise Refused('Backup is not in applied state; partial recovery needs review, not blind retry')
    if manifest.get('schema') != 1 or fingerprint() != manifest['files'] or hashlib.sha256(TARGET.read_bytes()).hexdigest() != manifest['sha256'] or hashlib.sha256((backup / 'override.local').read_bytes()).hexdigest() != manifest['sha256']:
        raise Refused('Intervening local config edit or invalid backup; no overwrite')
    original = unpack(manifest['actions']); expected = {k: dict(v) for k, v in original.items()}
    for key in map(tuple, manifest['changes']): expected[key].update(actionstart='', actionstop='')
    if runtime(original) != expected: raise Refused('Intervening action edit; no rollback overwrite')
    helper = semantic(); nft_before = helper.capture(run); ban_before = bans()
    state(backup, 'rolling-back')
    try:
        for jail, name in manifest['changes']:
            for field in ('actionstart', 'actionstop'):
                socket(['set', jail, 'action', name, field, original[(jail, name)][field]])
        TARGET.unlink()
        if runtime(original) != original or fingerprint() != manifest['files']: raise Refused('Mail-only rollback verification failed; retain backup')
        helper.compare(nft_before, helper.capture(run)); guard_bans(ban_before, bans())
        state(backup, 'rolled-back'); print('PASS: mail lifecycle-only rollback; no messages or enforcement operations')
    except Exception:
        state(backup, 'recovery-required'); raise


@contextmanager
def lock():
    # Upgrade lock only: querying Fail2Ban under the runtime hook lock could
    # deadlock. Noncooperative changes are detected, never flushed/re-added.
    secure(Path('/run/mail-safety-placeholder'), missing=True)
    directory = os.open('/run/lock', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(directory)
    if info.st_uid != 0 or (info.st_mode & 0o022 and stat.S_IMODE(info.st_mode) != 0o1777):
        os.close(directory); raise Refused('Unsafe lock directory')
    try: fd = os.open('f2b-upgrade.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    finally: os.close(directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022: raise Refused('Unsafe upgrade lock')
        try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error: raise Refused('Upgrade operation busy; no hotfix changes') from error
        yield
    finally: os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(); mode.add_argument('--check', action='store_true'); mode.add_argument('--apply', action='store_true'); mode.add_argument('--rollback', type=Path)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0: raise Refused('Run with sudo')
        verify_payload()
        if args.apply or args.rollback:
            with lock():
                if args.apply: deploy()
                else: rollback(args.rollback.resolve())
        else:
            plan(); print('PASS: read-only effective mail lifecycle preflight; no test messages or service lifecycle commands')
        return 0
    except Exception as error:
        print('REFUSED/FAILED:', error, file=sys.stderr); return 1


if __name__ == '__main__': sys.exit(main())
