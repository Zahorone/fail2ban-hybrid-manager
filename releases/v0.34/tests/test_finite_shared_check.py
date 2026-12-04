"""Prepared shared read operations remain distinct from mutating lifecycle."""
import configparser
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / ('f2b-finite-' + name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('shared-check')
C = load('shared-callback')
P = load('pair')


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.original = C.render('/private/prepared scope', base=P)
        self.profile = M.render('/private/prepared scope', base=P, profile=C)

    def test_only_start_and_reload_are_added(self):
        for key, value in self.original['callbacks'].items():
            if key != 'actionstart':
                self.assertEqual(self.profile['callbacks'][key], value)
        self.assertEqual(set(self.profile['callbacks']), set(self.original['callbacks']) | {'actionreload'})

    def test_all_read_entries_share_fixed_command(self):
        prefix = self.profile['callbacks']['actioncheck'][:-len(' check')]
        for key, operation in [('actionstart', 'start'), ('actioncheck', 'check'), ('actionreload', 'reload')]:
            self.assertEqual(self.profile['callbacks'][key], prefix + ' ' + operation)
            self.assertNotIn('<', self.profile['callbacks'][key])

    def test_start_is_explicit_and_definition_matches(self):
        parsed = configparser.ConfigParser(interpolation=None)
        parsed.read_string(self.profile['definition'])
        self.assertFalse(parsed.getboolean('Definition', 'actionstart_on_demand'))
        for key, value in self.profile['callbacks'].items():
            self.assertEqual(parsed['Definition'][key], value)

    def test_mutating_lifecycle_and_repair_still_refuse(self):
        for key in ('actionflush', 'actionstop'):
            self.assertTrue(self.profile['callbacks'][key].endswith(' refuse-lifecycle'))
        self.assertTrue(self.profile['callbacks']['actionrepair'].endswith(' refuse-repair'))
        for key in ('lifecycle_implemented', 'mutating_lifecycle_implemented', 'installation_authorized', 'release_acceptance'):
            self.assertFalse(self.profile[key])

    def test_original_profile_and_policy_unchanged(self):
        original = copy.deepcopy(self.original)
        self.assertEqual(C.render('/private/prepared scope', base=P), original)
        self.assertEqual(self.profile['jail_policy'], original['jail_policy'])
        self.assertEqual(self.profile['contract'], original['contract'])

    def test_nonliteral_root_refused(self):
        with self.assertRaises(P.Refused):
            M.render('/private/<ip>', base=P, profile=C)

    def test_unknown_base_entry_refused(self):
        class Unknown:
            @staticmethod
            def render(*args, **kwargs):
                return {'callbacks': {'actioncheck': 'arbitrary-caller-command'}}
        with self.assertRaises(ValueError):
            M.render('/private/fixture', base=P, profile=Unknown)


if __name__ == '__main__':
    unittest.main()
