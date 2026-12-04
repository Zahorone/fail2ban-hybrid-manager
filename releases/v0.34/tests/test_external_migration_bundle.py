import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


RELEASE = Path(__file__).resolve().parents[1]


def load(relative):
    path = RELEASE / relative
    spec = importlib.util.spec_from_file_location(path.name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load('tools/build-external-migration.py')
cli = load('scripts/f2b-external-import-cli.py')


class TestExactMigrationBundle(unittest.TestCase):
    def test_build_is_reproducible_and_includes_exact_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / 'first'
            second = Path(folder) / 'second'
            result = builder.stage(first)
            self.assertEqual(result, builder.stage(second))
            self.assertEqual(sorted(p.name for p in first.iterdir()), sorted(p.name for p in second.iterdir()))
            for path in first.iterdir():
                self.assertEqual(path.read_bytes(), (second / path.name).read_bytes())
            manifest = (first / 'MANIFEST.json').read_bytes()
            self.assertEqual(hashlib.sha256(manifest).hexdigest(), result['manifest_sha256'])
            self.assertEqual(set(json.loads(manifest)['files']), cli.PROGRAMS)
            result = subprocess.run((sys.executable, '-I', '-B', str(first/'f2b-external-import-cli.py'), '--help'),
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('recover-target', result.stdout)
            self.assertIn('recover-source', result.stdout)

    def test_bundle_rejects_tampered_member_and_unexpected_file(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(cli, 'protected'):
            path = Path(folder) / 'package'
            pin = builder.stage(path)['manifest_sha256']
            self.assertEqual(set(cli.bundle(path, pin)), cli.PROGRAMS)
            with self.assertRaisesRegex(ValueError, 'manifest differs'):
                cli.bundle(path, '0' * 64)
            extra = path / 'unexpected.py'
            extra.touch()
            with self.assertRaisesRegex(ValueError, 'Unexpected package layout'):
                cli.bundle(path, pin)
            extra.unlink()
            with (path / 'f2b-external-handoff.py').open('ab') as stream:
                stream.write(b'\n')
            with self.assertRaisesRegex(ValueError, 'Package member digest differs'):
                cli.bundle(path, pin)
