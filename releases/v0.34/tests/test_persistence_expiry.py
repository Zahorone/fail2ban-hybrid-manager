"""Stateful snapshot regressions from the aged IPv4/IPv6 nft roundtrip probe.

These tests model installed nft output; they never query the host firewall or
run an installer. Kernel evidence remains the separately reported private V15.
"""
import ast
from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('stateful_saver', 'f2b-save-owned-tables.py')
U = load('stateful_upgrade', 'upgrade-v033-v034.py')


def nft_text(name, stateless=False):
    expires4 = '' if stateless else ' expires 12s'
    expires6 = '' if stateless else ' expires 32s'
    counter = 'counter' if stateless else 'counter packets 7 bytes 70'
    return ('table inet ' + name + ' {\n'
            ' set aged4 { type ipv4_addr; flags timeout; timeout 30d;\n'
            '  elements = { 192.0.2.18 timeout 20s' + expires4 + ' }\n }\n'
            ' set aged6 { type ipv6_addr; flags timeout; timeout 30d;\n'
            '  elements = { 2001:db8::18 timeout 40s' + expires6 + ' }\n }\n'
            ' chain foreign { ' + counter + ' accept comment "operator-rule"; }\n}\n')


def fake_nft(*args, **kwargs):
    if args[0] != 'nft' or args[-4:-1] != ('list', 'table', 'inet'):
        raise AssertionError('Unexpected command: ' + repr(args))
    if args[-1] not in S.TABLES:
        raise AssertionError('Foreign table requested')
    return nft_text(args[-1], '-s' in args or '--stateless' in args)


class SnapshotTests(unittest.TestCase):
    def test_aged_ipv4_ipv6_keep_remaining_expiry(self):
        with patch.object(S, 'run', side_effect=fake_nft):
            contents = S.snapshots(Path('/private-fixture'))
        self.assertEqual({p.name for p in contents}, {n + '.nft' for n in S.TABLES})
        for raw in contents.values():
            # Original timeouts remain distinct from the aged remaining TTL.
            self.assertIn(b'192.0.2.18 timeout 20s expires 12s', raw)
            self.assertIn(b'2001:db8::18 timeout 40s expires 32s', raw)

    def test_snapshot_timestamp_and_foreign_text(self):
        with patch.object(S.time, 'time', return_value=1007), patch.object(S, 'run', side_effect=fake_nft):
            contents = S.snapshots(Path('/private-fixture'))
        for target, raw in contents.items():
            self.assertEqual(raw, ('# f2b-persistence-saved-at=1007.000000\n' +
                                   nft_text(target.stem)).encode())

    def test_second_table_read_failure_never_commits(self):
        @contextmanager
        def locked():
            yield
        with patch.object(S, 'locks', locked), \
             patch.object(S, 'run', side_effect=[nft_text(S.TABLES[0]), S.PersistenceError('second read failed')]), \
             patch.object(S, 'commit') as commit:
            with self.assertRaisesRegex(S.PersistenceError, 'second read failed'):
                S.save(Path('/private-fixture'))
            commit.assert_not_called()

    def test_save_commits_complete_stateful_snapshot_under_lock(self):
        held = []
        @contextmanager
        def locked():
            held.append(True)
            try:
                yield
            finally:
                held.pop()
        def commit(contents):
            self.assertEqual(held, [True])
            self.assertEqual(len(contents), 2)
            self.assertTrue(all(b'expires 12s' in v and b'expires 32s' in v for v in contents.values()))
        with patch.object(S, 'locks', locked), patch.object(S, 'run', side_effect=fake_nft), \
             patch.object(S, 'commit', side_effect=commit) as committed:
            S.save(Path('/private-fixture'))
        committed.assert_called_once()
        self.assertEqual(held, [])


class CallerTests(unittest.TestCase):
    def test_upgrade_preparation_preserves_remaining_lifetimes(self):
        real_path = Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'nftables.conf'
            config.write_text('include "/etc/nftables.d/*.nft"\n# operator note\n')
            staged = root / 'staged'
            staged.mkdir()
            mapping = {}
            def private_path(value):
                return config if str(value) == '/etc/nftables.conf' else real_path(value)
            def command(*args, **kwargs):
                return subprocess.CompletedProcess(args, 0, fake_nft(*args), '')
            with patch.object(U, 'Path', side_effect=private_path), patch.object(U, 'run', side_effect=command):
                U.prepare_persistence(mapping, staged)
            for name in S.TABLES:
                self.assertEqual((staged / (name + '.nft')).read_text(), nft_text(name))
                self.assertIn(real_path('/etc/nftables.d') / (name + '.nft'), mapping)
            self.assertEqual(config.read_text(), (staged / 'nftables.conf').read_text())

    def test_current_python_capture_routes_do_not_drop_expiry(self):
        calls = []
        for module, names in ((S, ('snapshots',)), (U, ('prepare_persistence', 'create_backup'))):
            text = Path(module.__file__).read_text()
            for function in ast.parse(text).body:
                if not isinstance(function, ast.FunctionDef) or function.name not in names:
                    continue
                for node in ast.walk(function):
                    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != 'run':
                        continue
                    args = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                    if args and args[0] == 'nft' and 'list' in args:
                        self.assertNotIn('-s', args)
                        self.assertNotIn('--stateless', args)
                        self.assertIn('-n', args)
                        calls.append((function.name, 'table' if 'table' in args else 'ruleset'))
        self.assertCountEqual(calls, [('snapshots', 'table'), ('prepare_persistence', 'table'),
                                     ('create_backup', 'table'), ('create_backup', 'ruleset')])

    def test_live_docker_refresh_keeps_expiry_and_operator_rule(self):
        script = (ROOT / 'scripts/04-install-docker-block-v034.sh').read_text()
        blocks = re.findall(r'^if nft list table inet docker-block >/dev/null 2>&1; then\n'
                            r'  nft [^\n]+ > "\$TMP_NFT"\nfi$', script, re.M)
        self.assertEqual(len(blocks), 1)
        # Execute ONLY the live-table capture block with an owned nft stub,
        # never the installer, service commands or system nft.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stub = root / 'nft'
            stub.write_text('#!/bin/sh\ncase " $* " in\n*" -s "*)\ncat <<\'OLD\'\n' +
                            nft_text('docker-block', True) + 'OLD\n;;\n*)\ncat <<\'NEW\'\n' +
                            nft_text('docker-block') + 'NEW\n;;\nesac\n')
            stub.chmod(0o700)
            output = root / 'saved.nft'
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ.get('PATH', '/usr/bin:/bin'),
                       TMP_NFT=str(output))
            subprocess.run(['/bin/bash', '-eu', '-c', blocks[0]], env=env, check=True, capture_output=True)
            self.assertEqual(output.read_text(), nft_text('docker-block'))


if __name__ == '__main__':
    unittest.main()
