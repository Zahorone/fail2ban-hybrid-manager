"""One stock source handoff under a caller-owned maintenance and writer lease."""

import json
from pathlib import Path
import time


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


class Handoff:
    """Use a closed source and retain an immutable intent before submission.

    The caller owns service admission and must hold the writer lease for the
    entire operation. The callback rechecks that lease and the original source
    closure each time it returns the closed SQLite history digest.
    """

    def __init__(self, directory, source, review, plan_bytes, barrier, *,
                 planner, collector, boot, closed_history):
        boot.protected(directory, directory=True)
        self.directory = directory
        self.source = source
        self.review = review
        self.plan_bytes = plan_bytes
        self.barrier = barrier
        self.planner = planner
        self.collector = collector
        self.boot = boot
        self.closed_history = closed_history
        self.plan = planner.build_plan(source, review)
        require(plan_bytes == planner.canonical_bytes(self.plan), 'Reviewed plan bytes differ')
        self.identity = {
            'schema': 1,
            'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'machine': Path('/etc/machine-id').read_text().strip(),
            'plan_sha256': planner.digest(self.plan),
            'native_history_sha256': self.plan['native_history_sha256'],
            'barrier_sha256': planner.digest(barrier),
            'table': planner.import_table(self.plan),
        }

    def _read(self, name):
        raw = self.boot.protected_bytes(self.directory / name)
        record = json.loads(raw, object_pairs_hook=self.planner.unique_object)
        require(raw == self.planner.canonical_bytes(record), 'Noncanonical handoff evidence')
        return record

    def _publish(self, name, record):
        self.planner.publish(self.directory / name, self.planner.canonical_bytes(record))

    def _maintenance(self):
        require(Path('/proc/sys/kernel/random/boot_id').read_text().strip() == self.identity['boot'],
                'Handoff boot identity changed')
        begin = time.time_ns()
        document = self.boot.kernel()
        end = time.time_ns()
        require(self.collector.maintenance_binding(document['nftables']) == self.barrier,
                'Maintenance barrier changed')
        return begin, end, document

    def _observe(self):
        begin, end, document = self._maintenance()
        require(not self.boot.table_rows(document, self.collector.STOCK_TABLE), 'Stock enforcement still present')
        history = self.closed_history()
        require(history == self.identity['native_history_sha256'], 'Closed native history differs')
        target = self.planner.build_import_target(self.source, self.review, self.plan_bytes, history, time.time_ns())
        return begin, end, document, target

    def submit_once(self):
        require(not (self.directory / 'intent.json').exists(), 'Prior handoff intent requires explicit recovery')
        require(not (self.directory / 'verified.json').exists(), 'Prior verification already exists')
        _, _, document, target = self._observe()
        require(not self.boot.table_rows(document, target['table']), 'Target exists before handoff intent')
        self._publish('intent.json', self.identity)
        # Revalidate and refresh remaining TTLs after publishing durable intent.
        _, _, document, target = self._observe()
        require(not self.boot.table_rows(document, target['table']), 'Target changed after handoff intent')
        self.boot.nft_submit(target['transaction'], self.planner)
        return self._verify_committed()

    def disposition(self):
        require(self._read('intent.json') == self.identity, 'Handoff intent differs')
        begin, end, document, target = self._observe()
        if not self.boot.table_rows(document, target['table']):
            return 'absent'
        self.boot.verify_target(document, target, begin, end)
        return 'committed'

    def _verify_committed(self):
        require(not (self.directory / 'source-recovery-intent.json').exists(), 'Prior source recovery attempt')
        require(self.disposition() == 'committed', 'No committed target under maintenance')
        receipt = dict(self.identity, status='target-verified')
        self._publish('verified.json', receipt)
        return receipt

    def _approve(self, approval, approval_sha256, decision):
        self.planner.exact(approval, 'intent_sha256 decision reference', 'handoff recovery approval')
        require(self.planner.digest(approval) == approval_sha256 and self.planner.identifier(approval['reference'])
                and approval['intent_sha256'] == self.planner.digest(self.identity)
                and approval['decision'] == decision, 'Handoff recovery approval differs')

    def reconcile(self, approval, approval_sha256):
        """Publish verification for an already committed target without writing nftables."""
        self._approve(approval, approval_sha256, 'verify-committed-target')
        return self._verify_committed()

    def release(self):
        require(not (self.directory / 'source-recovery-intent.json').exists(), 'Prior source recovery attempt')
        require(self._read('verified.json') == dict(self.identity, status='target-verified'),
                'Expected verified handoff receipt')
        require(self.disposition() == 'committed', 'Target no longer matches before release')
        self._release_barrier()

    def recover_source(self, approval, approval_sha256, start_source, capture_source):
        """Allow one approved source restart only when the target batch is absent.

        The caller holds the writer lease while restarting the reviewed source
        and observing its current API, native history and enforcement scope.
        A failed start or observation leaves the release blocked and records
        the attempt. A later call cannot start the source a second time.
        """
        self._approve(approval, approval_sha256, 'restore-original-source')
        require(not (self.directory / 'source-recovery-intent.json').exists(), 'Prior source recovery attempt')
        require(not (self.directory / 'verified.json').exists(), 'Target was already verified')
        require(self.disposition() == 'absent', 'Target must be absent before source restart')
        record = dict(self.identity, approval_sha256=approval_sha256)
        self._publish('source-recovery-intent.json', record)
        start_source()

        def verify():
            self.planner.verify_current(self.source, self.plan, capture_source(), time.time_ns() // 1_000_000_000)
            _, _, document = self._maintenance()
            require(not self.boot.table_rows(document, self.identity['table']), 'Target appeared during source recovery')

        verify()
        receipt = dict(record, status='source-verified')
        self._publish('source-verified.json', receipt)
        verify()
        self._release_barrier()
        return receipt

    def _release_barrier(self):
        command = {'delete': {'table': {'family': 'inet', 'name': self.collector.MAINTENANCE_TABLE}}}
        self.boot.nft_submit({'nftables': [command]}, self.planner)
