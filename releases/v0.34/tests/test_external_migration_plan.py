import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'tools/plan-external-migration.py'
SPEC = importlib.util.spec_from_file_location('external_plan', SCRIPT)
planner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(planner)
BOOT_SPEC = importlib.util.spec_from_file_location('boot_authority',
    SCRIPT.parents[1] / 'scripts/f2b-finite-boot-authority.py')
boot_authority = importlib.util.module_from_spec(BOOT_SPEC)
BOOT_SPEC.loader.exec_module(boot_authority)
EPOCH = 1709164800  # UTC near the leap-day boundary.


def fixture():
    ssh_scope = dict(hook='input', protocol='tcp', ports=[22], policy_sha256='1' * 64,
                     verdict='reject-icmp-port-unreachable')
    web_scope = dict(hook='forward', protocol='tcp', ports=[443], policy_sha256='2' * 64, verdict='drop')
    source = dict(schema=2, source_id='test-external', captured_at=EPOCH - 10, native_history_sha256='3' * 64,
                  jails={'ssh': ssh_scope, 'web': web_scope},
                  tickets=[
                      dict(jail='ssh', ip='192.0.2.18', started_at=EPOCH - 100, duration_seconds=120, count=2),
                      dict(jail='web', ip='192.0.2.18', started_at=EPOCH - 100, duration_seconds=-1, count=1),
                      dict(jail='web', ip='2001:db8::18', started_at=EPOCH - 80, duration_seconds=-1, count=1),
                      dict(jail='ssh', ip='192.0.2.19', started_at=EPOCH - 80, duration_seconds=80, count=1),
                  ])
    review = dict(schema=2, migration_id='reviewed-first', migration_epoch=EPOCH,
                  source_sha256=planner.digest(source), retain_permanent=[],
                  jails={name: dict(target_jail='import-' + name, scope=copy.deepcopy(scope),
                                    supports_permanent=False, verdict_change_reference=None)
                         for name, scope in source['jails'].items()})
    return source, review


class MigrationPreviewTests(unittest.TestCase):
    def setUp(self):
        self.source, self.review = fixture()

    def entries(self):
        plan = planner.build_plan(self.source, self.review)
        self.assertFalse(plan['execution_authorized'])
        self.assertEqual(plan['native_history_sha256'], self.source['native_history_sha256'])
        return {(entry['source_jail'], entry['ip']): entry for entry in plan['entries']}

    def test_exact_finite_expiry_permanent_default_and_expired_boundary(self):
        entries = self.entries()
        finite = entries['ssh', '192.0.2.18']
        self.assertEqual((finite['decision'], finite['target_expires_at']), ('preserve_finite', EPOCH + 20))
        self.assertEqual(finite['scope']['ports'], [22])
        self.assertEqual(finite['target_scope']['verdict'], 'reject-icmp-port-unreachable')
        self.assertIsNone(finite['verdict_change_reference'])
        self.assertEqual(finite['source_count'], 2)
        expired = entries['ssh', '192.0.2.19']
        self.assertEqual((expired['decision'], expired['target_expires_at']), ('skip_expired', None))
        self.assertEqual(expired['source_expires_at'], EPOCH)
        for ip, family in [('192.0.2.18', 4), ('2001:db8::18', 6)]:
            converted = entries['web', ip]
            self.assertEqual((converted['decision'], converted['target_expires_at']),
                             ('convert_to_365_days', EPOCH + 31_536_000))
            self.assertTrue(converted['source_permanent'])
            self.assertEqual(converted['family'], family)
            self.assertIsNone(converted['source_expires_at'])
        self.assertNotEqual(finite['source_ticket_id'], entries['web', '192.0.2.18']['source_ticket_id'])

    def test_finite_annual_ticket_is_never_reinterpreted(self):
        ticket = self.source['tickets'][0]
        ticket['duration_seconds'] = 31557600
        self.review['source_sha256'] = planner.digest(self.source)
        self.assertEqual(self.entries()['ssh', '192.0.2.18']['target_expires_at'],
                         ticket['started_at'] + 31557600)

    def test_explicit_retention_is_scoped_and_needs_support(self):
        self.review['retain_permanent'] = [dict(jail='web', ip='2001:db8::18', reference='approved-42')]
        with self.assertRaisesRegex(planner.Refused, 'cannot retain'):
            self.entries()
        self.review['jails']['web']['supports_permanent'] = True
        result = self.entries()
        retained = result['web', '2001:db8::18']
        self.assertEqual((retained['decision'], retained['retention_reference']), ('retain_permanent', 'approved-42'))
        self.assertIsNone(retained['target_expires_at'])
        self.assertEqual(result['web', '192.0.2.18']['target_expires_at'], EPOCH + 31_536_000)
        self.review['retain_permanent'][0]['jail'] = 'ssh'
        with self.assertRaisesRegex(planner.Refused, 'stale or out-of-scope'):
            self.entries()

    def test_scope_broadening_unknown_time_drift_and_collision_are_refused(self):
        self.review['jails']['ssh']['scope']['ports'] = None
        with self.assertRaisesRegex(planner.Refused, 'scope differs'):
            self.entries()
        self.source, self.review = fixture()
        self.source['tickets'][0]['duration_seconds'] = None
        with self.assertRaisesRegex(planner.Refused, 'Unknown or invalid'):
            self.entries()
        self.source, self.review = fixture()
        self.source['tickets'][0]['duration_seconds'] += 1
        with self.assertRaisesRegex(planner.Refused, 'does not bind'):
            self.entries()
        self.source, self.review = fixture()
        self.review['jails']['web']['target_jail'] = self.review['jails']['ssh']['target_jail']
        with self.assertRaisesRegex(planner.Refused, 'collide'):
            self.entries()

    def test_only_explicit_scoped_reject_to_drop_is_allowed(self):
        ssh = self.review['jails']['ssh']
        ssh['scope']['verdict'] = 'drop'
        with self.assertRaisesRegex(planner.Refused, 'explicit approval'):
            self.entries()
        ssh['verdict_change_reference'] = 'operator-reviewed-1'
        result = self.entries()
        changed = result['ssh', '192.0.2.18']
        self.assertEqual(changed['scope']['verdict'], 'reject-icmp-port-unreachable')
        self.assertEqual(changed['target_scope']['verdict'], 'drop')
        self.assertEqual(changed['verdict_change_reference'], 'operator-reviewed-1')
        self.assertEqual(changed['target_expires_at'], EPOCH + 20)
        self.assertIsNone(result['web', '192.0.2.18']['verdict_change_reference'])
        ssh['scope']['ports'] = [22, 443]
        with self.assertRaisesRegex(planner.Refused, 'scope differs'):
            self.entries()
        ssh['scope']['ports'] = [22]
        ssh['scope']['policy_sha256'] = '4' * 64
        with self.assertRaisesRegex(planner.Refused, 'scope differs'):
            self.entries()

    def test_unknown_verdict_and_unused_or_out_of_policy_approval_refused(self):
        ssh = self.review['jails']['ssh']
        ssh['verdict_change_reference'] = 'unused-approval'
        with self.assertRaisesRegex(planner.Refused, 'Unused verdict'):
            self.entries()
        ssh['scope']['verdict'] = 'reject-tcp-reset'
        with self.assertRaisesRegex(planner.Refused, 'explicit approval'):
            self.entries()
        ssh['scope']['verdict'] = 'unknown'
        with self.assertRaisesRegex(planner.Refused, 'unknown enforcement verdict'):
            self.entries()
        self.source, self.review = fixture()
        web = self.review['jails']['web']
        web['scope']['verdict'] = 'reject-icmp-port-unreachable'
        web['verdict_change_reference'] = 'wrong-direction-approval'
        with self.assertRaisesRegex(planner.Refused, 'explicit approval'):
            self.entries()

    def test_cli_create_verify_and_immutable_output_on_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory, review, saved = (Path(directory) / name for name in ('inventory.json', 'review.json', 'plan.json'))
            inventory.write_text(json.dumps(self.source))
            review.write_text(json.dumps(self.review))
            def invoke(mode):
                return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), mode,
                                       str(inventory), str(review), str(saved)], capture_output=True, text=True)
            created = invoke('create')
            self.assertEqual(created.returncode, 0, created.stderr)
            written = saved.read_bytes()
            self.assertEqual(invoke('verify').returncode, 0)
            self.review['migration_epoch'] += 86400
            review.write_text(json.dumps(self.review))
            self.assertEqual(invoke('create').returncode, 2)
            self.assertEqual(saved.read_bytes(), written)
            self.assertEqual(invoke('verify').returncode, 2)
            self.review['migration_epoch'] = EPOCH
            review.write_text(json.dumps(self.review))
            self.assertEqual(invoke('verify').returncode, 0)
            tampered = json.loads(written)
            tampered['execution_authorized'] = True
            saved.write_text(json.dumps(tampered))
            self.assertEqual(invoke('verify').returncode, 2)

    def test_duplicate_review_fields_refused(self):
        with self.assertRaisesRegex(planner.Refused, 'Duplicate JSON field'):
            json.loads('{"migration_epoch":1,"migration_epoch":2}', object_pairs_hook=planner.unique_object)

    def test_current_check_allows_expected_expired_entry_already_skipped(self):
        plan = planner.build_plan(self.source, self.review)
        current = copy.deepcopy(self.source)
        current['captured_at'] = EPOCH + 1
        current['tickets'].pop()
        current['tickets'].reverse()
        planner.verify_current(self.source, plan, current, EPOCH + 2)
        self.assertEqual(plan['entries'][-1]['target_expires_at'], EPOCH + planner.DAYS_365)
        current['captured_at'] = EPOCH + 20
        current['tickets'] = [ticket for ticket in current['tickets'] if ticket['jail'] == 'web']
        with self.assertRaisesRegex(planner.Refused, 'expiry has passed'):
            planner.verify_current(self.source, plan, current, EPOCH + 20)

    def test_current_check_refuses_source_history_scope_and_ticket_drift(self):
        plan = planner.build_plan(self.source, self.review)
        current = copy.deepcopy(self.source)
        current['captured_at'] = EPOCH + 1
        current['tickets'].pop()
        for field, value, error in (
            ('source_id', 'another-source', 'identity differs'),
            ('native_history_sha256', '4' * 64, 'history differs'),
            ('tickets', current['tickets'][1:], 'tickets differ'),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(planner.Refused, error):
                planner.verify_current(self.source, plan, dict(current, **{field:value}), EPOCH + 1)
        current['jails']['ssh']['verdict'] = 'drop'
        with self.assertRaisesRegex(planner.Refused, 'scopes or verdicts differ'):
            planner.verify_current(self.source, plan, current, EPOCH + 1)

    def test_current_cli_checks_freshness_and_preserves_exact_plan_bytes(self):
        now = int(time.time())
        shift = now - EPOCH
        self.source['captured_at'] += shift
        for ticket in self.source['tickets']:
            ticket['started_at'] += shift
        self.source['tickets'][0]['duration_seconds'] += 120
        self.review.update(migration_epoch=now, source_sha256=planner.digest(self.source))
        plan_bytes = planner.canonical_bytes(planner.build_plan(self.source, self.review))
        current = copy.deepcopy(self.source)
        current['captured_at'] = now
        current['tickets'].pop()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = (root/'source.json', root/'review.json', root/'plan.json', root/'current.json')
            inputs[0].write_text(json.dumps(self.source))
            inputs[1].write_text(json.dumps(self.review))
            inputs[2].write_bytes(plan_bytes)
            cmd = [sys.executable, '-I', '-B', str(SCRIPT), 'verify-current', *map(str, inputs)]
            inputs[3].write_text(json.dumps(current))
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt['status'], 'CURRENT_SOURCE_VERIFIED')
            self.assertFalse(receipt['execution_authorized'])
            for bad_capture in (now - 31, now + 60):
                with self.subTest(captured=bad_capture):
                    inputs[3].write_text(json.dumps(dict(current, captured_at=bad_capture)))
                    result = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, '')
                    self.assertIn('stale, future-dated', result.stderr)
            self.assertEqual(inputs[2].read_bytes(), plan_bytes)

    def import_inputs(self):
        self.source['jails']['web'].update(hook='input', protocol='udp', ports=None)
        for jail, scope in self.source['jails'].items():
            scope['policy_sha256'] = planner.digest(dict(families=[4, 6], chain_type='filter',
                hook='input', priority=-1, policy='accept', protocol=scope['protocol'],
                ports=scope['ports'], source_match='saddr'))
            self.review['jails'][jail]['scope'] = copy.deepcopy(scope)
        self.review['source_sha256'] = planner.digest(self.source)
        plan = planner.canonical_bytes(planner.build_plan(self.source, self.review))
        return plan, self.source['native_history_sha256']

    def test_import_has_distinct_scopes_and_absolute_deadlines(self):
        self.import_inputs()
        self.review['jails']['web']['supports_permanent'] = True
        self.review['retain_permanent'] = [dict(jail='web', ip='2001:db8::18', reference='approved-ipv6')]
        original = planner.canonical_bytes(planner.build_plan(self.source, self.review))
        history = self.source['native_history_sha256']
        first = planner.build_import_target(self.source, self.review, original, history, EPOCH * 10**9)
        later = planner.build_import_target(self.source, self.review, original, history, (EPOCH + 3) * 10**9)
        self.assertFalse(first['execution_authorized'])
        self.assertEqual(first['table'], later['table'])
        self.assertEqual(first['members'], later['members'])
        self.assertEqual([entry['expires_at'] for entry in first['members']], [EPOCH+20, EPOCH+planner.DAYS_365, None])
        for output, timeouts in ((first, [20, planner.DAYS_365]), (later, [17, planner.DAYS_365-3])):
            commands = output['transaction']['nftables']
            self.assertIn('create', commands[0])
            effects = [cmd['add']['element']['elem'][0] for cmd in commands[1:] if 'element' in cmd['add']]
            self.assertEqual([member['elem']['timeout'] for member in effects[:2]], timeouts)
            self.assertEqual(effects[2], '2001:db8::18')
            rules = [cmd['add']['rule']['expr'] for cmd in commands[1:] if 'rule' in cmd['add']]
            self.assertEqual(rules[0][0]['match']['right'], 22)
            self.assertEqual(rules[1][-1], {'reject': {'type': 'icmpv6', 'expr': 'port-unreachable'}})
            self.assertEqual(rules[2][0]['match']['right'], 'udp')

    def test_import_refuses_changed_history_or_plan_expired_tickets_and_unknown_scope(self):
        original, history = self.import_inputs()
        for plan, observed, at, reason in (
            (original, '9'*64, EPOCH, 'history differs'),
            (original+b'\n', history, EPOCH, 'exact reviewed plan'),
            (original, history, EPOCH+20, 'deadline passed'),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(planner.Refused, reason):
                planner.build_import_target(self.source, self.review, plan, observed, at*10**9)
        self.source['jails']['ssh']['policy_sha256'] = '9' * 64
        self.review['jails']['ssh']['scope']['policy_sha256'] = '9' * 64
        self.review['source_sha256'] = planner.digest(self.source)
        original = planner.canonical_bytes(planner.build_plan(self.source, self.review))
        with self.assertRaisesRegex(planner.Refused, 'exact supported stock INPUT scope'):
            planner.build_import_target(self.source, self.review, original, history, EPOCH*10**9)

    def import_clock(self, epoch, boot_number, *, since_boot=1):
        clock = dict(boot=f'00000000-0000-0000-0000-{boot_number:012d}', time_namespace=1,
                     wall_ns=epoch*10**9, boottime_ns=since_boot*10**9)
        health = dict(clock=clock, synchronized=True, correction_ns=0, source_error_ns=50_000_000)
        return clock, health

    def test_sealed_import_rebuilds_after_downtime_without_reviving_expired_bans(self):
        original, history = self.import_inputs()
        machine = 'a'*32
        activated, prior_health = self.import_clock(EPOCH+1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, activated,
                                     prior_health, boot_authority=boot_authority)
        pinned = planner.digest(sealed)
        now, health = self.import_clock(EPOCH+50, 2)
        restored = planner.restore_import(sealed, pinned, machine, now, health, boot_authority=boot_authority)
        self.assertEqual(restored['table'], sealed['table'])
        self.assertEqual(len(restored['expired_ticket_ids']), 1)
        self.assertEqual({member['ip'] for member in restored['members']}, {'192.0.2.18', '2001:db8::18'})
        self.assertEqual({member['expires_at'] for member in restored['members']}, {EPOCH+planner.DAYS_365})
        elements = [command['add']['element'] for command in restored['transaction']['nftables']
                    if 'element' in command.get('add', {})]
        self.assertTrue(all(item['elem'][0]['elem']['timeout'] == planner.DAYS_365-51 for item in elements))
        self.assertFalse(restored['execution_authorized'])
        self.assertNotIn('transaction', sealed)

    def test_cold_import_refuses_untrusted_clock_boot_and_seal(self):
        original, history = self.import_inputs()
        machine = 'a'*32
        activated, prior_health = self.import_clock(EPOCH+1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, activated,
                                     prior_health, boot_authority=boot_authority)
        pinned = planner.digest(sealed)
        now, health = self.import_clock(EPOCH+20, 2)
        with self.assertRaisesRegex(planner.Refused, 'within clock uncertainty'):
            planner.restore_import(sealed, pinned, machine, now, health, boot_authority=boot_authority)
        with self.assertRaisesRegex(boot_authority.Refused, 'not synchronized'):
            planner.restore_import(sealed, pinned, machine, now, dict(health, synchronized=False),
                                   boot_authority=boot_authority)
        same, same_health = self.import_clock(EPOCH+50, 1)
        with self.assertRaisesRegex(planner.Refused, 'later boot'):
            planner.restore_import(sealed, pinned, machine, same, same_health, boot_authority=boot_authority)
        with self.assertRaisesRegex(planner.Refused, 'trusted digest'):
            planner.restore_import(dict(sealed, table='another-table'), pinned, machine, now, health,
                                   boot_authority=boot_authority)

    def test_cold_import_omits_only_the_reviewed_retired_ticket(self):
        original, history = self.import_inputs()
        machine = 'a'*32
        activated, prior_health = self.import_clock(EPOCH+1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, activated,
                                     prior_health, boot_authority=boot_authority)
        pinned = planner.digest(sealed)
        clock, health = self.import_clock(EPOCH+50, 2)
        complete = planner.restore_import(sealed, pinned, machine, clock, health, boot_authority=boot_authority)
        ticket, other = complete['members']
        selected = ticket['source_ticket_id']
        result = planner.restore_import(sealed, pinned, machine, clock, health, boot_authority=boot_authority,
                                        retired_ticket_ids=(selected,))
        self.assertEqual(result['members'], [other])
        self.assertEqual(result['retired_ticket_ids'], [selected])
        self.assertEqual(result['expired_ticket_ids'], complete['expired_ticket_ids'])
        self.assertEqual(planner.digest(sealed), pinned)
        plan = planner.verified_import_seal(sealed, pinned, machine)
        due = next(entry for entry in plan['entries'] if entry['target_expires_at'] == EPOCH + 20)
        boundary, boundary_health = self.import_clock(EPOCH + 20, 2)
        result = planner.restore_import(sealed, pinned, machine, boundary, boundary_health,
                                        boot_authority=boot_authority,
                                        retired_ticket_ids=(due['source_ticket_id'],))
        self.assertNotIn(due['source_ticket_id'], {member['source_ticket_id'] for member in result['members']})
        for invalid in (('a'*64,), (selected, selected)):
            with self.assertRaisesRegex(planner.Refused, 'Unknown or duplicate'):
                planner.restore_import(sealed, pinned, machine, clock, health, boot_authority=boot_authority,
                                       retired_ticket_ids=invalid)

    def test_import_adoption_requires_exact_seal_ticket_receipt_and_successor(self):
        original, history = self.import_inputs()
        machine = 'a'*32
        activated, health = self.import_clock(EPOCH+1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, activated, health,
                                     boot_authority=boot_authority)
        pin = planner.digest(sealed)
        plan = planner.verified_import_seal(sealed, pin, machine)
        entry = next(item for item in plan['entries'] if item['source_jail'] == 'ssh' and
                     item['ip'] == '192.0.2.18')
        clock, _ = self.import_clock(EPOCH+3, 2)
        request = dict(instance=[100, 'b'*32], expected=[EPOCH+1.5, 180, 1], boot=clock['boot'],
                       selected=entry['source_ticket_id'], target_jail=entry['target_jail'],
                       ip=entry['ip'], seal_sha256=pin)
        receipt = dict(request=request, outcome='NATIVE_ABSENCE_VERIFIED')
        evidence = dict(machine=machine, boot=clock['boot'], successor=[200, 'c'*32],
                        request=request, dispatch=request, native_receipt=receipt)
        approval = planner.build_import_adoption_approval(sealed, pin, **evidence)
        self.assertEqual(planner.verify_import_adoption_approval(
            approval, planner.digest(approval), sealed, pin, **evidence), approval)
        for changed, reason in (
            (dict(evidence, successor=[100, 'd'*32]), 'distinct daemon'),
            (dict(evidence, boot=activated['boot']), 'different boot'),
            (dict(evidence, request=dict(request, target_jail='import-web')), 'jail or address'),
            (dict(evidence, request=dict(request, expected=[EPOCH+1.5, 180, True])), 'ticket identity'),
            (dict(evidence, dispatch=dict(request, ip='192.0.2.19')), 'dispatch differs'),
            (dict(evidence, native_receipt=dict(receipt, outcome='API_ACK')), 'verified receipt'),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(planner.Refused, reason):
                planner.build_import_adoption_approval(sealed, pin, **changed)
        with self.assertRaisesRegex(planner.Refused, 'pinned digest'):
            planner.verify_import_adoption_approval(approval, '0'*64, sealed, pin, **evidence)
        changed = dict(approval, successor=[300, 'd'*32])
        with self.assertRaisesRegex(planner.Refused, 'current successor'):
            planner.verify_import_adoption_approval(changed, planner.digest(changed), sealed, pin, **evidence)

        with tempfile.TemporaryDirectory() as directory:
            seal_path, evidence_path, prepared_path, approved_path = (
                Path(directory) / name for name in ('seal.json', 'evidence.json', 'prepared.json', 'approved.json'))
            seal_path.write_bytes(planner.canonical_bytes(sealed))
            evidence_path.write_bytes(planner.canonical_bytes(evidence))

            def cli(mode, output, *options):
                return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), mode, str(seal_path),
                                       str(evidence_path), str(output), '--seal-sha256', pin, *options],
                                      capture_output=True, text=True)

            preparation = cli('prepare-adoption', prepared_path)
            self.assertEqual(preparation.returncode, 0, preparation.stderr)
            preview = json.loads(preparation.stdout)
            self.assertFalse(preview['execution_authorized'])
            review_options = ('--prepared', str(prepared_path), '--approve-sha256')
            self.assertEqual(cli('approve-adoption', approved_path, *review_options, '0'*64).returncode, 2)
            self.assertFalse(approved_path.exists())
            prepared_bytes = prepared_path.read_bytes()
            with self.assertRaises(planner.Refused):
                planner.verify_import_adoption_approval(
                    json.loads(prepared_bytes), preview['artifact_sha256'], sealed, pin, **evidence)
            prepared_path.write_bytes(prepared_bytes + b' ')
            self.assertEqual(cli('approve-adoption', approved_path, *review_options,
                                 preview['artifact_sha256']).returncode, 2)
            self.assertFalse(approved_path.exists())
            prepared_path.write_bytes(prepared_bytes)
            approved = cli('approve-adoption', approved_path, *review_options, preview['artifact_sha256'])
            self.assertEqual(approved.returncode, 0, approved.stderr)
            self.assertEqual(json.loads(approved.stdout)['artifact_sha256'], planner.digest(approval))
            self.assertEqual(approved_path.read_bytes(), planner.canonical_bytes(approval))
            self.assertEqual(cli('approve-adoption', approved_path, *review_options,
                                 preview['artifact_sha256']).returncode, 2)

    def test_restored_native_ticket_preserves_finite_authority(self):
        native = dict(jail='ssh', ip='192.0.2.18', started_at=EPOCH, duration_seconds=120, count=2)
        runtime = dict(native, restored=True, count=3, started_at=float(EPOCH))
        self.assertEqual(planner.verify_restored_native_ticket(native, runtime, EPOCH+119), [EPOCH, 120, 3])
        for change in (dict(restored=False), dict(count=2), dict(count=4), dict(started_at=EPOCH+1),
                       dict(duration_seconds=121), dict(jail='other'), dict(ip='192.0.2.19')):
            with self.subTest(change=change), self.assertRaises(planner.Refused):
                planner.verify_restored_native_ticket(native, dict(runtime, **change), EPOCH+119)
        for clock in (EPOCH-1, EPOCH+120):
            with self.assertRaisesRegex(planner.Refused, 'not active'):
                planner.verify_restored_native_ticket(native, runtime, clock)
        with self.assertRaisesRegex(planner.Refused, 'finite native ticket'):
            planner.verify_restored_native_ticket(dict(native, duration_seconds=-1), runtime, EPOCH+119)

    def test_boot_hold_closes_exact_service_scope_and_pins_reply_exceptions(self):
        original, history = self.import_inputs()
        machine = 'a'*32
        clock, health = self.import_clock(EPOCH+1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, clock,
                                     health, boot_authority=boot_authority)
        endpoints = [dict(ip='192.0.2.54', protocol='udp', port=123)]
        endpoint_pin = planner.digest(endpoints)
        result = planner.build_import_boot_hold(sealed, planner.digest(sealed), machine, endpoints, endpoint_pin)
        self.assertFalse(result['execution_authorized'])
        self.assertEqual(result['import_table'], sealed['table'])
        rules = [row['add']['rule']['expr'] for row in result['transaction']['nftables'] if 'rule' in row.get('add', {})]
        self.assertEqual([rule[-1] for rule in rules], [{'accept':None}, {'drop':None}, {'drop':None}])
        self.assertEqual([item['match']['right'] for item in rules[0][:-1]], ['reply','established','192.0.2.54',123])
        self.assertEqual(rules[1][0]['match']['right'], 22)
        self.assertEqual(rules[2][0]['match']['right'], 'udp')
        observed = {'nftables': [
            {kind: dict(row, handle=index)}
            for index, command in enumerate(result['transaction']['nftables'], 1)
            for kind, row in next(iter(command.values())).items()
        ]}
        proof = planner.verify_import_boot_hold(observed, result)
        refreshed = copy.deepcopy(observed)
        refreshed['nftables'][0]['table']['handle'] += 1
        self.assertNotEqual(planner.verify_import_boot_hold(refreshed, result), proof)
        observed['nftables'].pop()
        with self.assertRaisesRegex(planner.Refused, 'Boot hold is missing or differs'):
            planner.verify_import_boot_hold(observed, result)
        endpoints[0]['port'] = 124
        with self.assertRaisesRegex(planner.Refused, 'trusted approval'):
            planner.build_import_boot_hold(sealed, planner.digest(sealed), machine, endpoints, endpoint_pin)

    def test_ingress_hold_preserves_exact_pre_dnat_tuple(self):
        original, history = self.import_inputs()
        machine = 'a' * 32
        clock, health = self.import_clock(EPOCH + 1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, clock,
                                     health, boot_authority=boot_authority)
        ingress = [
            dict(interface='eth0', destination='2001:db8::1', port=22),
            dict(interface='eth0', destination='192.0.2.1', port=22),
        ]
        result = planner.build_ingress_boot_hold(sealed, planner.digest(sealed), machine,
                                                 ingress, planner.digest(ingress))
        commands = result['transaction']['nftables']
        self.assertFalse(result['execution_authorized'])
        self.assertEqual(result['ingress_sha256'], planner.digest(ingress))
        self.assertEqual(result['import_table'], sealed['table'])
        self.assertEqual(commands[1]['add']['chain']['hook'], 'prerouting')
        self.assertEqual(commands[1]['add']['chain']['prio'], -110)
        expressions = [command['add']['rule']['expr'] for command in commands[2:]]
        for expr, destination, family in zip(expressions, ('192.0.2.1', '2001:db8::1'), ('ip', 'ip6')):
            self.assertEqual(expr, [
                {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'eth0'}},
                {'match': {'op': '==', 'left': {'payload': {'protocol': family, 'field': 'daddr'}},
                           'right': destination}},
                {'match': planner.transport_selector('tcp', [22])},
                {'drop': None},
            ])

    def test_ingress_hold_refuses_changed_or_overbroad_review(self):
        original, history = self.import_inputs()
        machine = 'a' * 32
        clock, health = self.import_clock(EPOCH + 1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, clock,
                                     health, boot_authority=boot_authority)
        original_route = dict(interface='eth0', destination='192.0.2.1', port=22)
        variants = [
            ([], 'trusted review'),
            ([dict(original_route, interface='eth*')], 'exact Linux interface'),
            ([dict(original_route, destination='192.0.2.0/24')], 'does not appear'),
            ([dict(original_route, destination='::')], 'unicast ingress'),
            ([dict(original_route, port=443)], 'outside the sealed scope'),
            ([dict(original_route, port=True)], 'outside the sealed scope'),
            ([original_route, original_route], 'Duplicate ingress'),
        ]
        for ingress, message in variants:
            with self.subTest(ingress=ingress), self.assertRaisesRegex(ValueError, message):
                planner.build_ingress_boot_hold(sealed, planner.digest(sealed), machine,
                                                ingress, planner.digest(ingress))
        with self.assertRaisesRegex(planner.Refused, 'trusted review'):
            planner.build_ingress_boot_hold(sealed, planner.digest(sealed), machine,
                                            [original_route], '0' * 64)

    def test_ingress_preview_cli_writes_review_artifact(self):
        original, history = self.import_inputs()
        machine = 'a' * 32
        clock, health = self.import_clock(EPOCH + 1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, clock,
                                     health, boot_authority=boot_authority)
        ingress = [dict(interface='eth0', destination='192.0.2.1', port=22)]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            seal_path, ingress_path, output = [root / name for name in ('seal', 'ingress', 'output')]
            seal_path.write_bytes(planner.canonical_bytes(sealed))
            ingress_path.write_bytes(planner.canonical_bytes(ingress))
            command = [sys.executable, '-I', '-B', str(SCRIPT), 'preview-ingress-hold',
                       str(seal_path), str(ingress_path), str(output), '--machine', machine,
                       '--seal-sha256', planner.digest(sealed), '--ingress-sha256', planner.digest(ingress)]
            success = subprocess.run(command, capture_output=True, check=True)
            artifact = json.loads(output.read_text())
            self.assertEqual(json.loads(success.stdout)['artifact_sha256'], planner.digest(artifact))
            self.assertFalse(artifact['execution_authorized'])
            refused = subprocess.run(command, capture_output=True)
            self.assertEqual(refused.returncode, 2)
            self.assertEqual(json.loads(output.read_text()), artifact)

    def test_ingress_restore_reuses_timed_sets_without_broadening_port_membership(self):
        self.source['jails']['ssh']['verdict'] = 'drop'
        original, history = self.import_inputs()
        machine = 'a' * 32
        prior, prior_health = self.import_clock(EPOCH + 1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, prior,
                                     prior_health, boot_authority=boot_authority)
        now, health = self.import_clock(EPOCH + 10, 2)
        ingress = [dict(interface='eth0', destination='192.0.2.1', port=22),
                   dict(interface='eth0', destination='2001:db8::1', port=22)]
        native = planner.restore_import(sealed, planner.digest(sealed), machine, now, health,
                                        boot_authority=boot_authority)
        combined = planner.restore_ingress_import(sealed, planner.digest(sealed), machine,
                                                  ingress, planner.digest(ingress), now, health,
                                                  boot_authority=boot_authority)
        self.assertEqual(combined['members'], native['members'])
        self.assertEqual(combined['expired_ticket_ids'], native['expired_ticket_ids'])
        native_commands = native['transaction']['nftables']
        commands = combined['transaction']['nftables']
        self.assertEqual(commands[:len(native_commands)], native_commands)
        chain_command, rule4, rule6 = commands[len(native_commands):]
        self.assertEqual(chain_command['add']['chain']['hook'], 'prerouting')
        for rule, family, destination in ((rule4, 4, '192.0.2.1'), (rule6, 6, '2001:db8::1')):
            expressions = rule['add']['rule']['expr']
            self.assertEqual(expressions[1]['match']['right'], destination)
            self.assertEqual(expressions[2]['match']['right'], 22)
            self.assertEqual(expressions[3]['match']['right'], '@' + planner.import_set_name('import-ssh', family))
            self.assertEqual(expressions[-1], {'drop': None})
        self.assertFalse(combined['execution_authorized'])

    def test_ingress_restore_refuses_implicit_verdict_change(self):
        original, history = self.import_inputs()
        machine = 'a' * 32
        clock, health = self.import_clock(EPOCH + 1, 1)
        sealed = planner.seal_import(self.source, self.review, original, history, machine, clock,
                                     health, boot_authority=boot_authority)
        now, health = self.import_clock(EPOCH + 10, 2)
        ingress = [dict(interface='eth0', destination='192.0.2.1', port=22)]
        with self.assertRaisesRegex(planner.Refused, 'reviewed TCP drop scope'):
            planner.restore_ingress_import(sealed, planner.digest(sealed), machine,
                                           ingress, planner.digest(ingress), now, health,
                                           boot_authority=boot_authority)


if __name__ == '__main__':
    unittest.main()
