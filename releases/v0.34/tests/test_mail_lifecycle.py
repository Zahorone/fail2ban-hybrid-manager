"""Pure units and optional real Linux Fail2Ban reader tests; never live sockets."""
import ast
import configparser
import datetime as dt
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
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('mail_lifecycle', ROOT / 'scripts/install-mail-lifecycle-hotfix.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


class Reader:
    def __init__(self, values): self.values = values
    def get(self, jail, key, raw=False):
        value = self.values[key]
        return value[0 if raw else 1] if isinstance(value, tuple) else value


class PureTests(unittest.TestCase):
    def test_structural_preserves_scalar_overrides(self):
        reader = Reader({'action_mwl': ('%(action_)s\nsendmail-whois-lines[dest="%(destemail)s"]',
                                      'nftables[name=lab]\nsendmail-whois-lines[dest="lab@example.invalid"]'),
                         'action_': ('%(banaction)s[name=lab]', 'nftables[name=lab]'),
                         'banaction': 'nftables'})
        result = m.structural(reader, 'lab', '%(action_mwl)s')
        self.assertIn('%(banaction)s', result)
        self.assertIn('%(destemail)s', result)
        self.assertEqual(result.count('sendmail-whois-lines'), 1)

    def test_structural_quote_comma(self):
        value = 'sendmail[dest="one,two@example.invalid", sender="%(sender)s"]'
        self.assertEqual(m.structural(Reader({}), 'lab', value), value)

    def test_structural_refuses_unbalanced(self):
        for value in ('sendmail[dest="x]', 'sendmail]', 'sendmail['):
            with self.assertRaises(m.Refused): m.structural(Reader({}), 'lab', value)

    def test_python_action_refusal(self):
        with self.assertRaises(m.Refused):
            m.action_map([['set', 'lab', 'addaction', 'custom', '/tmp/custom.py', '{}']])

    def test_action_map_both_dump_forms(self):
        a = ['multi-set', 'lab', 'action', 'mail', [['actionstart', 'start'], ['actionban', 'ban']]]
        b = [['set', 'lab', 'action', 'mail', 'actionstart', 'start'],
             ['set', 'lab', 'action', 'mail', 'actionban', 'ban']]
        self.assertEqual(m.action_map([a]), m.action_map(b))

    def test_backup_roundtrips_compiled_action_properties(self):
        actions = {('lab', 'sendmail'): {
            'actionstart': '/bin/true',
            'timeout': 30,
            'pattern': re.compile(r'^SYNTHETIC$', re.IGNORECASE | re.MULTILINE),
        }}
        manifest_actions = json.loads(json.dumps(m.pack(actions)))
        self.assertEqual(m.unpack(manifest_actions), actions)

    def test_proof_only_lifecycle(self):
        before = [['set', 'lab', 'bantime', 900],
                  ['multi-set', 'lab', 'action', 'mail', [['actionstart', 'start'], ['actionstop', 'stop'], ['actionban', 'ban']]]]
        after = [['set', 'lab', 'bantime', 900],
                 ['multi-set', 'lab', 'action', 'mail', [['actionstart', ''], ['actionstop', ''], ['actionban', 'ban']]]]
        m.prove(before, after, {('lab', 'mail')})
        after[1][4][-1][1] = 'different-ban'
        with self.assertRaises(m.Refused): m.prove(before, after, {('lab', 'mail')})

    def test_proof_rejects_recidive_or_order_change(self):
        before = [['set', 'recidive', 'maxretry', 5], ['set', 'recidive', 'findtime', 2592000]]
        for after in (list(reversed(before)), [['set', 'recidive', 'maxretry', 6], before[1]]):
            with self.assertRaises(m.Refused): m.prove(before, after, set())

    def test_native_no_reset(self):
        line = '192.0.2.1 2026-01-01 00:00:00 + 900 = 2026-01-01 00:15:00'
        before = {'sample_started': 0, 'jails': {'lab': [line]}}
        m.guard_bans(before, before)
        for values in ([], [line.replace('00:15:00', '00:16:00')], [line, line.replace('192.0.2.1', '192.0.2.2')]):
            with self.assertRaises(m.Refused):
                m.guard_bans(before, {'sample_started': 0, 'jails': {'lab': values}})

    def test_native_only_proven_expiry(self):
        end = dt.datetime(2026, 1, 1, 0, 15).timestamp()
        line = '192.0.2.1 2026-01-01 00:00:00 + 900 = 2026-01-01 00:15:00'
        m.guard_bans({'jails': {'lab': [line]}}, {'sample_started': end + 2, 'jails': {'lab': []}})
        permanent = line.replace('+ 900', '+ -1')
        with self.assertRaises(m.Refused):
            m.guard_bans({'jails': {'lab': [permanent]}}, {'sample_started': end + 2, 'jails': {'lab': []}})

    def test_stock_trust_and_unknown_local(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory); actions = config / 'action.d'; actions.mkdir()
            file = actions / 'mail.conf'
            file.write_text('[DEFAULT]\nhelper = never-an-include\n[INCLUDES]\nafter = mail.local\n[Definition]\nactionban = true\n')
            hashes = {str(file): hashlib.md5(file.read_bytes()).hexdigest()}
            with patch.object(m, 'CONFIG', config), patch.object(m, 'secure'):
                m.trusted_mail('mail', hashes)
                (actions / 'mail.local').write_text('[Init]\ndest = local@example.invalid\n')
                m.trusted_mail('mail', hashes)
                (actions / 'mail.local').write_text('[Definition]\nactionban = arbitrary\n')
                with self.assertRaises(m.Refused): m.trusted_mail('mail', hashes)
                with self.assertRaises(m.Refused): m.trusted_mail('sendmail', hashes)
                with self.assertRaises(m.Refused): m.trusted_mail('mail', {})


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('fail2ban-client'), 'real Linux Fail2Ban parser required')
class RealParserTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='f2b-mail-reader-test-')
        self.root = Path(self.temporary.name); self.config = self.root / 'config'; self.config.mkdir()
        shutil.copytree('/etc/fail2ban/action.d', self.config / 'action.d')
        for file in (self.config / 'action.d').glob('*.local'): file.unlink()
        (self.config / 'filter.d').mkdir(); (self.config / 'jail.d').mkdir()
        (self.config / 'filter.d/lab-empty.conf').write_text('[Definition]\nfailregex = ^<HOST> syntheticfailure$\n')
        (self.config / 'action.d/lab-enforcement.conf').write_text('[Definition]\nactionban = /bin/true\nactionunban = /bin/true\n')
        shutil.copyfile('/etc/fail2ban/fail2ban.conf', self.config / 'fail2ban.conf')
        (self.root / 'input.log').touch()
        (self.config / 'action.d/sendmail-common.local').write_text('[Init]\nmailcmd = /bin/cat >> ' + str(self.root / 'mail.log') + '\n')
        self.settings = '''[DEFAULT]
enabled = false
backend = polling
filter = lab-empty
logpath = {log}
bantime = 900
findtime = 600
maxretry = 3
destemail = synthetic@example.invalid
sender = fixture@example.invalid
action_ = lab-enforcement
action_mwl = %(action_)s
             sendmail-whois-lines[dest="%(destemail)s", sender="%(sender)s"]
[sshd]
enabled = true
action = %(action_mwl)s
[f2b-exploit-critical]
enabled = true
action = %(action_mwl)s
[ordinary]
enabled = true
action = %(action_mwl)s
[recidive]
enabled = true
maxretry = 5
findtime = 30d
bantime = 30d
action = %(action_mwl)s
'''.format(log=self.root / 'input.log')
        (self.config / 'jail.conf').write_text(self.settings)

    def tearDown(self): self.temporary.cleanup()

    def proposal(self):
        original_run = m.run
        def run(*args):
            data = original_run(*args)
            if args[0] == 'dpkg-query': data = data.replace('/etc/fail2ban/', str(self.config) + '/')
            return data
        def runtime(configured):
            from fail2ban.server.mytime import MyTime
            return {key: {prop: MyTime.str2seconds(value) if prop == 'timeout' else value
                          for prop, value in values.items() if prop != 'bantime'} for key, values in configured.items()}
        def socket(command):
            assert command[:2] == ['get', 'recidive']
            return {'maxretry': 5, 'findtime': 2592000, 'bantime': 2592000}[command[2]]
        with patch.object(m, 'CONFIG', self.config), patch.object(m, 'TARGET', self.config / 'jail.d/zzzz-f2b-mail-lifecycle.local'), \
                patch.object(m, 'secure'), patch.object(m, 'run', run), patch.object(m, 'runtime', runtime), patch.object(m, 'socket', socket):
            return m.plan()

    def test_real_macros_exceptions_and_scope(self):
        before = {str(p): p.read_bytes() for p in self.config.rglob('*') if p.is_file()}
        proposal = self.proposal()
        self.assertEqual({j for j, _ in proposal['changes']}, {'ordinary', 'recidive'})
        text = proposal['content'].decode()
        self.assertNotIn('[sshd]', text); self.assertNotIn('[f2b-exploit-critical]', text)
        self.assertIn('%(destemail)s', text); self.assertIn('%(sender)s', text)
        self.assertEqual(before, {str(p): p.read_bytes() for p in self.config.rglob('*') if p.is_file()})

    def test_aliases_and_multiple_mail_instances(self):
        text = self.settings.replace('[ordinary]\nenabled = true\naction = %(action_mwl)s',
            '[ordinary]\nenabled = true\naction = %(action_mwl)s\n         sendmail[actname=second-mail, dest="other@example.invalid"]')
        (self.config / 'jail.conf').write_text(text)
        proposal = self.proposal()
        self.assertIn(('ordinary', 'second-mail'), proposal['changes'])
        self.assertIn('other@example.invalid', proposal['content'].decode())

    def test_unknown_local_override_refused(self):
        (self.config / 'action.d/sendmail-common.local').write_text('[Definition]\nactionstop = arbitrary\n')
        with self.assertRaises(m.Refused): self.proposal()


if __name__ == '__main__': unittest.main()
