import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_external_migration_plan import EPOCH, planner


def load_handoff():
    script = Path(__file__).resolve().parents[1] / 'scripts' / 'f2b-external-handoff.py'
    spec = importlib.util.spec_from_file_location('external_handoff', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


handoff = load_handoff()


class TestExternalHandoff(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        selector = dict(families=[4, 6], chain_type='filter', hook='input', priority=-1,
                        policy='accept', protocol='tcp', ports=[22], source_match='saddr')
        scope = dict(hook='input', protocol='tcp', ports=[22], policy_sha256=planner.digest(selector),
                     verdict='drop')
        self.source = dict(schema=2, source_id='test-stock', captured_at=EPOCH, native_history_sha256='3'*64,
                           jails={'ssh': scope}, tickets=[dict(jail='ssh', ip='192.0.2.18',
                           started_at=EPOCH, duration_seconds=-1, count=1)])
        self.review = dict(schema=2, migration_id='test-handoff', migration_epoch=EPOCH,
                           source_sha256=planner.digest(self.source), retain_permanent=[],
                           jails={'ssh': dict(target_jail='adopt-ssh', scope=scope, supports_permanent=False,
                                              verdict_change_reference=None)})
        self.plan = planner.build_plan(self.source, self.review)
        self.barrier = [{'maintenance': 'original'}]
        self.document = {'nftables': self.barrier}
        self.history = self.plan['native_history_sha256']
        self.target_rows = []
        self.submissions = []
        self.ack_lost = False
        self.rejected = False
        self.valid = True
        self.collector = SimpleNamespace(maintenance_binding=lambda rows: rows,
                                         STOCK_TABLE='stock', MAINTENANCE_TABLE='maintenance')
        self.boot = SimpleNamespace(protected=lambda path, directory: path,
                                    protected_bytes=Path.read_bytes, kernel=lambda: self.document,
                                    table_rows=lambda _, name: [] if name == 'stock' else self.target_rows,
                                    verify_target=self.verify, nft_submit=self.submit)
        proc = SimpleNamespace(read_text=lambda: 'linux-lab')
        clock = SimpleNamespace(time_ns=lambda: self.plan['migration_epoch'] * 1_000_000_000)
        for attr, replacement in (('Path', lambda _: proc), ('time', clock)):
            patcher = patch.object(handoff, attr, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def transaction(self):
        return handoff.Handoff(self.directory, self.source, self.review, planner.canonical_bytes(self.plan),
                               self.barrier, planner=planner, collector=self.collector, boot=self.boot,
                               closed_history=lambda: self.history)

    def verify(self, document, target, begin, end):
        if not self.valid:
            raise handoff.Refused('Target audit differs')

    def submit(self, transaction, api):
        self.submissions.append(transaction)
        if self.rejected:
            raise OSError('Atomic rejection')
        if 'delete' in transaction['nftables'][0]:
            self.document = {'nftables': []}
            return
        self.target_rows = transaction['nftables']
        if self.ack_lost:
            raise OSError('Lost ACK')

    def approval(self, transaction):
        return dict(intent_sha256=planner.digest(transaction.identity),
                    decision='verify-committed-target', reference='review-42')

    def test_loss_of_ack_requires_verified_adoption_without_replay(self):
        self.ack_lost = True
        with self.assertRaisesRegex(OSError, 'Lost ACK'):
            self.transaction().submit_once()
        tx = self.transaction()
        self.assertEqual(tx.disposition(), 'committed')
        with self.assertRaisesRegex(handoff.Refused, 'Prior handoff intent'):
            tx.submit_once()
        with self.assertRaises(FileNotFoundError):
            tx.release()
        approval = self.approval(tx)
        with self.assertRaisesRegex(handoff.Refused, 'approval differs'):
            tx.reconcile(approval, '0' * 64)
        tx.reconcile(approval, planner.digest(approval))
        self.assertEqual(len(self.submissions), 1)
        tx.release()
        self.assertEqual(self.submissions[-1], {'nftables': [
            {'delete': {'table': {'family': 'inet', 'name': 'maintenance'}}}]})

    def test_rejected_batch_cannot_publish_or_release(self):
        self.rejected = True
        tx = self.transaction()
        with self.assertRaisesRegex(OSError, 'Atomic rejection'):
            tx.submit_once()
        self.assertEqual(self.transaction().disposition(), 'absent')
        approval = self.approval(tx)
        with self.assertRaisesRegex(handoff.Refused, 'No committed target'):
            tx.reconcile(approval, planner.digest(approval))
        with self.assertRaises(FileNotFoundError):
            tx.release()
        self.assertEqual(len(self.submissions), 1)
        self.assertEqual(self.document['nftables'], self.barrier)

    def test_target_drift_after_verification_keeps_maintenance(self):
        tx = self.transaction()
        tx.submit_once()
        self.valid = False
        with self.assertRaisesRegex(handoff.Refused, 'Target audit differs'):
            tx.release()
        self.assertEqual(len(self.submissions), 1)
        self.assertEqual(self.document['nftables'], self.barrier)

    def test_closed_history_mutation_refuses_before_creating_intent(self):
        self.history = '0' * 64
        with self.assertRaisesRegex(handoff.Refused, 'Closed native history differs'):
            self.transaction().submit_once()
        self.assertFalse((self.directory / 'intent.json').exists())
        self.assertEqual(self.submissions, [])

    def test_explicit_source_recovery_publishes_once_and_then_reopens(self):
        self.rejected = True
        tx = self.transaction()
        with self.assertRaisesRegex(OSError, 'Atomic rejection'):
            tx.submit_once()
        self.rejected = False
        actions = []
        approval = dict(self.approval(tx), decision='restore-original-source')
        start = lambda: actions.append('start')
        with self.assertRaisesRegex(handoff.Refused, 'approval differs'):
            tx.recover_source(approval, '0'*64, start, lambda: self.source)
        self.assertEqual(actions, [])
        receipt = tx.recover_source(approval, planner.digest(approval), start, lambda: self.source)
        self.assertEqual(receipt['status'], 'source-verified')
        self.assertEqual(actions, ['start'])
        with self.assertRaisesRegex(handoff.Refused, 'Prior source recovery attempt'):
            tx.recover_source(approval, planner.digest(approval), start, lambda: self.source)
        self.assertEqual(len(self.submissions), 2)

    def test_source_history_drift_after_restart_keeps_fence_and_blocks_retry(self):
        self.rejected = True
        tx = self.transaction()
        with self.assertRaisesRegex(OSError, 'Atomic rejection'):
            tx.submit_once()
        approval = dict(self.approval(tx), decision='restore-original-source')
        bad = dict(self.source, native_history_sha256='0'*64)
        with self.assertRaisesRegex(ValueError, 'Current native history differs'):
            tx.recover_source(approval, planner.digest(approval), lambda: None, lambda: bad)
        self.assertFalse((self.directory / 'source-verified.json').exists())
        with self.assertRaisesRegex(handoff.Refused, 'Prior source recovery attempt'):
            tx.recover_source(approval, planner.digest(approval), lambda: None, lambda: self.source)
        self.assertEqual(len(self.submissions), 1)
        self.assertEqual(self.document['nftables'], self.barrier)
