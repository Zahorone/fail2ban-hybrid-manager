#!/usr/bin/python3
"""Real daemon/NFT/mail-sink tests in PRIVATE root net+mount namespaces only.

Usage: unshare --mount --net python3 -I -B THIS.py VERIFIED_HOTFIX_ROOT
No production profile, systemctl, SMTP, whois network, or guest daemon socket.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


def run(*args, check=True):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=30)
    if check and result.returncode:
        raise AssertionError(str(args) + '\n' + result.stdout[-2500:] + result.stderr[-2500:])
    return result


def load(path):
    spec = importlib.util.spec_from_file_location('mail_live_fixture', path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def wait(predicate, description):
    for _ in range(100):
        if predicate(): return
        time.sleep(0.1)
    raise AssertionError(description)


def main():
    assert os.geteuid() == 0 and len(sys.argv) == 2, 'root private namespace and pinned payload required'
    for namespace in ('net', 'mnt'):
        assert os.readlink('/proc/self/ns/' + namespace) != os.readlink('/proc/1/ns/' + namespace), 'NOT an isolated namespace'
    payload = Path(sys.argv[1]).resolve()
    hotfix = load(payload / 'scripts/install-mail-lifecycle-hotfix.py')
    hotfix.verify_payload()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix='f2b-mail-private-fixture-', dir='/var/tmp'))
    work.chmod(0o700)
    run('/usr/bin/mount', '--make-rprivate', '/')
    # Copy only configuration and package metadata. Never copy live logs/DB/backups.
    config = work / 'config'; shutil.copytree('/etc/fail2ban', config, symlinks=True)
    private_lib = work / 'var-lib'; private_lib.mkdir()
    shutil.copytree('/var/lib/dpkg', private_lib / 'dpkg', symlinks=True)
    for name in ('fail2ban', 'f2b-mail-test'): (private_lib / name).mkdir()
    for target, source in (('/etc/fail2ban', config), ('/var/lib', private_lib)):
        run('/usr/bin/mount', '--bind', str(source), target)
    for target in ('/run', '/var/log', '/var/backups'):
        run('/usr/bin/mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', target)
    Path('/run/lock').mkdir(mode=0o700)
    sinkdir = Path('/var/lib/f2b-mail-test'); sinkdir.chmod(0o700)
    sink = sinkdir / 'mail.log'; sink.touch(); sink.chmod(0o600)
    binary_log = sinkdir / 'input.log'
    binary_log.write_bytes(b'\x00 synthetic binary prefix\n192.0.2.10 SYNTHETIC_EVIDENCE\n192.0.2.12 SYNTHETIC_PHP_EVIDENCE\n')
    cfg = Path('/etc/fail2ban')
    for path in (cfg / 'jail.d').iterdir():
        if path.is_dir(): shutil.rmtree(path)
        else: path.unlink()
    (cfg / 'jail.local').unlink(missing_ok=True)
    for path in (cfg / 'action.d').glob('*.local'): path.unlink()
    (cfg / 'filter.d/lab-mail-input.conf').write_text('[Definition]\nfailregex = ^<HOST> ONLY_EXPLICIT_SYNTHETIC_FAILURE$\n')
    (cfg / 'action.d/lab-mail-enforcement.conf').write_text('''[Definition]
actionstart =
actionstop =
actioncheck =
actionban = case "<ip>" in *:*) nft add element inet synthetic_mail ipv6 { <ip> timeout <bantime>s };; *) nft add element inet synthetic_mail ipv4 { <ip> timeout <bantime>s };; esac
actionunban = case "<ip>" in *:*) nft delete element inet synthetic_mail ipv6 { <ip> };; *) nft delete element inet synthetic_mail ipv4 { <ip> };; esac
''')
    (cfg / 'action.d/sendmail-common.local').write_text('[Init]\nmailcmd = /bin/cat >> ' + str(sink) + '\n')
    (cfg / 'action.d/helpers-common.local').write_text('[Init]\ngrepopts = -a -m <grepmax>\n')
    stubdir = sinkdir / 'bin'; stubdir.mkdir(mode=0o700)
    (stubdir / 'mail').write_text('#!/bin/sh\nprintf "SUBJECT_ARGS %s\\n" "$*" >> ' + str(sink) + '\n/bin/cat >> ' + str(sink) + '\nprintf "\\nMAIL_END\\n" >> ' + str(sink) + '\n')
    (stubdir / 'whois').write_text('#!/bin/sh\nprintf "SYNTHETIC WHOIS; NO NETWORK\\n"\n')
    for path in stubdir.iterdir(): path.chmod(0o755)
    os.environ.clear()
    os.environ.update(PATH=str(stubdir) + ':/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root',
                      LANG='C.UTF-8', LC_ALL='C.UTF-8', TZ='Europe/Bratislava')
    # Fresh net namespace has no external interface/routes. Loopback only.
    run('/usr/sbin/ip', 'link', 'set', 'lo', 'up')
    assert len(json.loads(run('/usr/sbin/ip', '-j', 'link').stdout)) == 1
    run('nft', 'add', 'table', 'inet', 'synthetic_mail')
    for version, kind in (('ipv4', 'ipv4_addr'), ('ipv6', 'ipv6_addr')):
        run('nft', 'add', 'set', 'inet', 'synthetic_mail', version, '{ type ' + kind + '; flags timeout; }')
    run('nft', 'add', 'chain', 'inet', 'synthetic_mail', 'sentinel')
    run('nft', 'add', 'rule', 'inet', 'synthetic_mail', 'sentinel', 'counter', 'accept')
    profiles = [('sshd', 'sendmail-whois-lines'), ('f2b-exploit-critical', 'sendmail-whois-lines'),
                ('nginx-php-errors', 'sendmail-whois-lines'), ('ordinary', 'sendmail'),
                ('lab-mail', 'mail'), ('lab-mail-whois', 'mail-whois'),
                ('lab-mail-whois-lines', 'mail-whois-lines'), ('lab-sendmail-whois', 'sendmail-whois'),
                ('recidive', 'sendmail')]
    text = '''[DEFAULT]
enabled = false
backend = polling
filter = lab-mail-input
logpath = {log}
maxretry = 3
findtime = 600
bantime = 900
usedns = no
'''.format(log=binary_log)
    for jail, mail in profiles:
        text += '\n[' + jail + ']\nenabled = true\naction = lab-mail-enforcement\n'
        text += '         ' + mail + '[dest="synthetic@example.invalid", sender="fixture@example.invalid", logpath="' + str(binary_log) + '"]\n'
        if jail == 'recidive': text += 'maxretry = 5\nfindtime = 30d\nbantime = 30d\n'
    (cfg / 'jail.conf').write_text(text)
    run('fail2ban-client', '-t')
    script = str(payload / 'scripts/install-mail-lifecycle-hotfix.py')
    cli = ['/usr/bin/python3', '-I', '-B', script]
    def mailtext(): return sink.read_text(errors='replace')
    def callbacks(): return {k: dict(v) for k,v in hotfix.runtime(hotfix.action_map(hotfix.commands(cfg))).items()}
    started = False
    try:
        run('fail2ban-client', '-x', 'start'); started = True
        wait(lambda: run('fail2ban-client', 'ping', check=False).returncode == 0, 'fixture daemon not ready')
        # Seed real native tickets and real callback executions inside the namespace.
        for index, (jail, _) in enumerate(profiles):
            run('fail2ban-client', 'set', jail, 'banip', '192.0.2.' + str(10 + index))
        run('fail2ban-client', 'set', 'ordinary', 'banip', '2001:db8::10')
        wait(lambda: all(jail + ': banned' in mailtext() for jail, _ in profiles), 'baseline ban mails missing')
        original = callbacks(); before_files = hotfix.fingerprint()
        nft_before = hotfix.semantic().capture(hotfix.run); ban_before = hotfix.bans()
        before_mail = sink.read_bytes()
        run(*cli, '--check')
        assert sink.read_bytes() == before_mail and hotfix.fingerprint() == before_files
        hotfix.semantic().compare(nft_before, hotfix.semantic().capture(hotfix.run))
        hotfix.guard_bans(ban_before, hotfix.bans())
        result = run(*cli, '--apply')
        assert sink.read_bytes() == before_mail, 'apply emitted a lifecycle/ban mail'
        backup = re.search(r'^Private mail-only backup: (.+)$', result.stdout, re.M)
        assert backup, 'missing private backup receipt'
        backup = Path(backup[1])
        live = callbacks()
        for key, values in original.items():
            expected = dict(values)
            if key[0] not in hotfix.EXCEPTIONS and key[1] in hotfix.MAIL:
                expected.update(actionstart='', actionstop='')
            assert live[key] == expected, 'non-lifecycle callback/recipient/transport changed'
        hotfix.semantic().compare(nft_before, hotfix.semantic().capture(hotfix.run))
        hotfix.guard_bans(ban_before, hotfix.bans())
        # Real stop/start of ONLY the namespace daemon, to exercise persistent override.
        at = len(mailtext())
        run('fail2ban-client', 'stop'); started = False
        stop_events = mailtext()[at:]
        for jail, _ in profiles:
            assert (jail + ': stopped' in stop_events) == (jail in hotfix.EXCEPTIONS), 'wrong stop mail policy: ' + jail
        run('fail2ban-client', '-x', 'start'); started = True
        wait(lambda: run('fail2ban-client', 'ping', check=False).returncode == 0, 'fixture restart not ready')
        at = len(mailtext())
        for index, (jail, _) in enumerate(profiles):
            run('fail2ban-client', 'set', jail, 'banip', '192.0.2.' + str(40 + index))
        wait(lambda: all('192.0.2.' + str(40+i) in mailtext()[at:] for i in range(len(profiles))), 'ban mails suppressed after apply')
        new_events = mailtext()[at:]
        for jail, _ in profiles:
            assert (jail + ': started' in new_events) == (jail in hotfix.EXCEPTIONS), 'wrong start mail policy: ' + jail
        assert 'SYNTHETIC_PHP_EVIDENCE' in mailtext(), 'binary-safe PHP evidence missing'
        # Rollback must preserve CURRENT tickets, including post-apply synthetic bans.
        current_nft = hotfix.semantic().capture(hotfix.run); current_bans = hotfix.bans()
        before_mail = sink.read_bytes()
        run(*cli, '--rollback', str(backup))
        assert callbacks() == original and not hotfix.TARGET.exists()
        assert sink.read_bytes() == before_mail, 'rollback executed mail callbacks'
        hotfix.semantic().compare(current_nft, hotfix.semantic().capture(hotfix.run))
        hotfix.guard_bans(current_bans, hotfix.bans())
        assert hotfix.fingerprint() == before_files
        # Refused setter before mutation must restore the first changed field too.
        original_socket = hotfix.socket; injected = [False]
        def failing_socket(command):
            if command[0] == 'set' and command[-2:] == ['actionstop', ''] and not injected[0]:
                injected[0] = True
                raise hotfix.Refused('SYNTHETIC setter refusal before mutation')
            return original_socket(command)
        hotfix.socket = failing_socket
        try:
            try: hotfix.deploy()
            except hotfix.Refused as error: assert 'SYNTHETIC setter refusal' in str(error)
            else: raise AssertionError('injected setter failure accepted')
        finally: hotfix.socket = original_socket
        assert injected[0] and not hotfix.TARGET.exists() and callbacks() == original
        hotfix.semantic().compare(current_nft, hotfix.semantic().capture(hotfix.run))
        hotfix.guard_bans(current_bans, hotfix.bans())
        assert hotfix.fingerprint() == before_files
        print('PASS: real namespace daemon; all six mail families; exceptions; ban mails; binary evidence; rollback; fault recovery; nft/native TTL preservation')
        print('SCOPE: synthetic local sink only, no SMTP/external whois; not guest reboot/production/packet acceptance')
    finally:
        if started: run('fail2ban-client', 'stop', check=False)
        # Evidence remains root-private in this disposable guest, never exported.
        print('Private synthetic fixture directory:', work)


if __name__ == '__main__': main()
