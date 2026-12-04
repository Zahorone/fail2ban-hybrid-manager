"""Pure clean profile construction and loaded-binding refusal controls."""
import ast
import configparser
import copy
import hashlib
import importlib.util
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('finite_profile', ROOT / 'scripts/f2b-finite-profile.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.root = '/tmp/reviewed-finite-profile'
        self.pin = 'a' * 64
        self.profile = M.render(self.root, self.pin)

    def test_definition_parses_and_matches_all_seven_bound_methods(self):
        config = configparser.ConfigParser(interpolation=None)
        config.read_string(self.profile['definition'])
        self.assertEqual({k: config['Definition'][k] for k in M.METHODS}, self.profile['callbacks'])
        self.assertEqual(config['Definition']['actionstart_on_demand'], 'false')
        self.assertEqual(config['Init']['timeout'], '15')
        self.assertTrue(self.profile['callbacks']['actionrepair'].endswith(' refuse-repair'))

    def test_core_pin_is_embedded_without_executing_entry(self):
        tree = ast.parse(self.profile['entry_source'])
        pins = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'CORE_SHA']
        self.assertEqual(pins, [self.pin])
        self.assertNotIn('__CORE_LITERAL__', self.profile['entry_source'])
        self.assertNotIn('fault-hook', self.profile['entry_source'])
        self.assertNotIn('InjectedLoss', self.profile['entry_source'])

    def test_loaded_profile_requires_exact_reviewed_commands(self):
        pin = self.profile['contract']['callback_entry_sha256']
        self.assertEqual(M.validate_loaded(self.profile['callbacks'], self.root, self.pin, entry_sha256=pin), self.profile['contract'])
        changed = dict(self.profile['callbacks'], actionrepair='')
        with self.assertRaises(M.Refused):
            M.validate_loaded(changed, self.root, self.pin, entry_sha256=pin)

    def test_loaded_family_override_and_unknown_method_refused(self):
        for method in ('actionban?family=inet6', 'actionreload', 'actionreban'):
            with self.subTest(method=method), self.assertRaises(M.Refused):
                M.validate_loaded(dict(self.profile['callbacks'], **{method: 'extra'}), self.root, self.pin,
                                  entry_sha256=self.profile['contract']['callback_entry_sha256'])

    def test_other_root_or_core_cannot_adopt_loaded_profile(self):
        for root, pin in ((self.root + '-other', self.pin), (self.root, 'b' * 64)):
            with self.subTest(root=root, pin=pin):
                with self.assertRaises(M.Refused):
                    M.validate_loaded(self.profile['callbacks'], root, pin,
                                      entry_sha256=self.profile['contract']['callback_entry_sha256'])

    def test_parent_and_source_metadata_checks_precede_repair_refusal(self):
        source = self.profile['entry_source']
        self.assertLess(source.index('m=core()'), source.index("if operation=='refuse-repair':"))
        self.assertIn('meta(st)==meta(os.fstat(f.fileno()))==meta(p.lstat())', source)
        self.assertIn('hashlib.sha256(raw).hexdigest()==CORE_SHA', source)
        self.assertIn("parent==registry['daemon_pid']", source)
        self.assertLess(source.index("if operation=='refuse-repair':"), source.index('return m.run(operation,args)'))

    def test_root_cannot_supply_interpolation_or_traversal(self):
        for value in ('relative', '/', '//tmp/root', '/tmp/a/../root', '/tmp/./root',
                      '/tmp/<ip>/root', '/tmp/%(name)s/root', '/tmp/root#comment',
                      '/tmp/root\nnext', '/tmp/root\x00', '/tmp/root/', '/tmp//root'):
            with self.subTest(value=value), self.assertRaises(M.Refused):
                M.render(value, self.pin)

    def test_shell_metacharacters_stay_literal_path_arguments(self):
        root = "/tmp/profile space; $(touch NEVER) 'quote'"
        value = M.render(root, self.pin)
        words = shlex.split(value['callbacks']['actionstart'])
        self.assertEqual(words[-2:], [root + '/start-helper.py', root + '/native-ingress/startup/REGISTRY.json'])
        self.assertEqual(words[:4], ['exec', '/usr/bin/python3', '-I', '-B'])

    def test_invalid_pin_cannot_be_python_or_command_text(self):
        for pin in ('', 'A' * 64, 'a' * 63, "x'; import os", True):
            with self.subTest(pin=pin), self.assertRaises(M.Refused):
                M.render(self.root, pin)

    def test_rendering_writes_nothing_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'not-created'
            first = M.render(root, self.pin)
            self.assertEqual(first, M.render(root, self.pin))
            self.assertFalse(root.exists())
            self.assertFalse(first['contract']['runtime_installation_authorized'])
            self.assertFalse(first['contract']['automatic_repair_allowed'])
            self.assertEqual(first['contract']['new_bantime_seconds'], 2592000)
            self.assertEqual(first['contract']['callback_entry_sha256'], hashlib.sha256(first['entry_source'].encode()).hexdigest())

    def test_cli_has_no_apply_mode(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'scripts/f2b-finite-profile.py'), '--apply'],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
