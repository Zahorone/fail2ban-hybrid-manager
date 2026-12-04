"""Source-only consolidation/refusal tests; no root, daemon or kernel effects."""
import copy
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('finite_source_bundle', ROOT / 'tools/assemble-finite-handoff.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class SourceBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in M.SOURCE_FILES:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('# synthetic working-tree writer entry\n')
        self.normal = {name + '.py': '# ' + name + '\ndef component(): return None\n' for name in M.PAYLOAD_NAMES}
        self.fault = dict(self.normal)
        for name in M.FAULT_CHANGED:
            self.fault[name + '.py'] += '# bounded test overlay\n'
        self.fault['normal-core.py'] = self.normal['normal-callback.py']
        self.fault['normal-fault-hook.py'] = '# synthetic hook\n'
        self.fault['normal-callback.py'] += ('CORE_SHA=' + repr(M.sha(self.fault['normal-core.py'].encode())) +
            '\nHOOK_SHA=' + repr(M.sha(self.fault['normal-fault-hook.py'].encode())) + '\n')
        self.normal_report = self.report('PRIVATE_NORMAL_PROFILE_HANDOFF_GATE_PASS', ['forward', 'ack-loss'])
        self.fault_report = self.report('PRIVATE_NORMAL_COMPLETION_FAULTS_GATE_PASS', ['forward'])

    @staticmethod
    def report(status, modes):
        return M.encoded(dict(report=dict(status=status, passed=True, error=None, post_error=None,
            phases=[dict(mode=m, passed=True) for m in modes], ready_for_apply=False, release_acceptance=False)))

    @staticmethod
    def bootstrap(payload, extra=''):
        return ('PAYLOADS=' + repr(payload) + '\nPINS=' +
            repr({k: M.sha(v.encode()) for k, v in payload.items()}) + '\n' + extra).encode()

    def build(self, normal=None, fault=None, extra=''):
        n = self.bootstrap(self.normal if normal is None else normal, extra)
        f = self.bootstrap(self.fault if fault is None else fault)
        return M.assemble(n, M.sha(n), f, M.sha(f), self.normal_report, self.fault_report, self.root)

    def repack(self, raw, transform):
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
            entries = [(copy.copy(p), archive.extractfile(p).read()) for p in archive]
        transform(entries)
        out = io.BytesIO()
        with gzip.GzipFile(filename='', fileobj=out, mode='wb', mtime=0) as z:
            with tarfile.open(fileobj=z, mode='w') as archive:
                for entry, data in entries:
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
        return out.getvalue()

    def test_reproducible_separate_clean_and_validation_sources(self):
        raw, manifest, prefix = self.build()
        self.assertEqual(raw, self.build()[0])
        self.assertEqual(M.verify(raw), manifest)
        self.assertEqual(manifest['readiness'], M.READINESS)
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
            names = [v.name for v in archive]
            self.assertEqual(len([n for n in names if '/payload/' in n]), 32)
            self.assertEqual(len([n for n in names if '/fault-overlay/' in n]), 7)
            self.assertNotIn(prefix + '/payload/normal-fault-hook.py', names)

    def test_bootstrap_is_literal_data_never_executed(self):
        sentinel = self.root / 'must-not-exist'
        extra = 'from pathlib import Path\nPath(' + repr(str(sentinel)) + ').touch()\n'
        self.build(extra=extra)
        self.assertFalse(sentinel.exists())

    def test_source_digest_and_literal_expression_refusals(self):
        raw = self.bootstrap(self.normal)
        with self.assertRaises(M.Refused):
            M.literal_payload(raw, '0' * 64, M.PAYLOAD_NAMES)
        raw = b'PAYLOADS=dict()\nPINS={}\n'
        with self.assertRaises(M.Refused):
            M.literal_payload(raw, M.sha(raw), M.PAYLOAD_NAMES)

    def test_unknown_filename_and_missing_dependency_refused(self):
        normal = dict(self.normal, **{'../escape.py': 'pass\n'})
        with self.assertRaises(M.Refused):
            self.build(normal=normal)
        normal = dict(self.normal)
        normal['api.py'] += "load('not-present')\n"
        fault = dict(self.fault, **{'api.py': normal['api.py']})
        with self.assertRaisesRegex(M.Refused, 'Missing fixed loader'):
            self.build(normal=normal, fault=fault)

    def test_unexpected_overlay_or_changed_core_refused(self):
        fault = dict(self.fault)
        fault['sync.py'] += '# unreviewed change\n'
        with self.assertRaises(M.Refused):
            self.build(fault=fault)
        fault = dict(self.fault)
        fault['normal-core.py'] += '# changed core\n'
        with self.assertRaises(M.Refused):
            self.build(fault=fault)

    def test_stale_embedded_delegate_pin_refused(self):
        fault = dict(self.fault)
        fault['normal-callback.py'] = fault['normal-callback.py'].replace(
            M.sha(fault['normal-core.py'].encode()), '0' * 64)
        with self.assertRaisesRegex(M.Refused, 'delegate pin'):
            self.build(fault=fault)

    def test_private_paths_are_not_exported(self):
        normal = dict(self.normal)
        normal['api.py'] += '# /home/example/private-evidence\n'
        with self.assertRaisesRegex(M.Refused, 'Private host'):
            self.build(normal=normal)

    def test_supplied_success_claim_never_authorizes_apply(self):
        value = json.loads(self.normal_report)
        value['report']['ready_for_apply'] = True
        self.normal_report = M.encoded(value)
        with self.assertRaises(M.Refused):
            self.build()

    def test_changed_member_bytes_refused(self):
        raw = self.build()[0]
        def alter(entries):
            p, data = entries[0]
            entries[0] = (p, data + b' ')
        with self.assertRaises(M.Refused):
            M.verify(self.repack(raw, alter))

    def test_recomputed_identity_cannot_promote_readiness(self):
        raw = self.build()[0]
        def alter(entries):
            index = next(i for i, (p, _) in enumerate(entries) if p.name.endswith('/MANIFEST.json'))
            entry, data = entries[index]
            manifest = json.loads(data)
            manifest['readiness']['ready_for_apply'] = True
            manifest['artifact_id'] = M.sha(M.encoded({k: v for k, v in manifest.items() if k != 'artifact_id'}))
            newprefix = 'f2b-finite-handoff-prototype-' + manifest['artifact_id'][:12]
            entries[index] = (entry, M.encoded(manifest))
            for p, _ in entries:
                p.name = newprefix + '/' + p.name.split('/', 1)[1]
        with self.assertRaisesRegex(M.Refused, 'Non-installable'):
            M.verify(self.repack(raw, alter))

    def test_duplicate_traversal_and_symlink_members_refused_without_extraction(self):
        raw = self.build()[0]
        def duplicate(entries):
            entries.append((copy.copy(entries[0][0]), entries[0][1]))
        def traversal(entries):
            entries[0][0].name = entries[0][0].name.split('/')[0] + '/../../escape'
        def symlink(entries):
            entries[0][0].type = tarfile.SYMTYPE
            entries[0][0].linkname = '/unrelated/target'
        for change in (duplicate, traversal, symlink):
            with self.subTest(change=change.__name__), self.assertRaises(M.Refused):
                M.verify(self.repack(raw, change))

    def test_no_overwrite_or_output_symlink(self):
        path = self.root / 'artifact'
        M.write_new_or_identical(path, b'first')
        M.write_new_or_identical(path, b'first')
        with self.assertRaises(M.Refused):
            M.write_new_or_identical(path, b'other')
        link = self.root / 'link'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            M.write_new_or_identical(link, b'other')
        self.assertEqual(path.read_bytes(), b'first')

    def test_no_apply_cli(self):
        result = subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'tools/assemble-finite-handoff.py'), '--apply'],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unrecognized arguments', result.stderr)


if __name__ == '__main__':
    unittest.main()
