from contextlib import nullcontext
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch


RELEASE = Path(__file__).resolve().parents[1]


def load(relative):
    path = RELEASE / relative
    spec = importlib.util.spec_from_file_location(path.name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load('tools/build-external-import-boot.py')
combined = load('tools/build-combined-pilot.py')
preflight = load('scripts/f2b-import-preflight.py')
writer = load('scripts/f2b-import-writers.py')
boot = load('scripts/f2b-import-boot.py')
native = load('scripts/f2b-combined-native.py')
collector = load('tools/collect-external-native.py')


class CombinedNativeStartupTests(unittest.TestCase):
    def test_reuses_exact_policy_and_creates_only_the_missing_family(self):
        rows = []

        def submit(batch, _planner):
            for command in batch['nftables']:
                kind, obj = next(iter(next(iter(command.values())).items()))
                rows.append({kind: dict(obj, handle=len(rows)+1)})

        with patch.multiple(boot, kernel=Mock(return_value={'nftables': rows}),
                            nft_submit=Mock(side_effect=submit)):
            native.ensure_family('ip', boot, None, collector)
            self.assertEqual(boot.nft_submit.call_count, 1)
            rows[2]['set']['elem'] = ['192.0.2.18']
            native.ensure_family('ip', boot, None, collector)
            self.assertEqual(boot.nft_submit.call_count, 1)
            native.ensure_family('ip6', boot, None, collector)
            self.assertEqual(boot.nft_submit.call_count, 2)
            self.assertEqual(rows[2]['set']['elem'], ['192.0.2.18'])
            self.assertEqual(rows[4]['set']['name'], 'addr6-set-pilot-a-import')
            rows.append({'rule': dict(rows[3]['rule'], handle=8)})
            with self.assertRaisesRegex(ValueError, 'Unbound set or rule'):
                native.ensure_family('ip', boot, None, collector)
            self.assertEqual(boot.nft_submit.call_count, 2)


class ImportRetirementPrecheckTests(unittest.TestCase):
    def test_bound_precheck_reads_live_policy_without_mutating(self):
        selected = dict(source_ticket_id='ticket', target_jail='pilot-a', ip='192.0.2.18')
        seal = dict(plan_sha256='plan', review={}, table='import-table')
        policy = dict(schema=2, seal_sha256='seal', writer_pin='writer', endpoints=[])
        target = dict(members=[selected])
        planner = Mock()
        planner.verified_import_seal.return_value = dict(entries=[selected])
        planner.materialize_active_import.return_value = target
        observed = dict(boot='current', wall_ns=1)
        authority = Mock()
        authority.clock.return_value = observed
        clock = Mock()
        clock.observe_chrony.return_value = observed, None
        audit = Mock()
        modules = dict(zip(('plan-external-migration.py', 'f2b-finite-boot-authority.py',
                            'f2b-import-clock.py', 'f2b-import-writers.py'), (planner, authority, clock, audit)))
        receipt = b'{"boot":"current","plan_sha256":"plan","table":"import-table"}'
        lock = Mock(side_effect=lambda *args, **kwargs: nullcontext())
        machine_file = Mock()
        machine_file.read_text.return_value = 'lab-machine\n'
        with patch.multiple(boot, Path=Mock(return_value=machine_file), owner=lock,
                            load_module=lambda _, name: modules[name],
                            enrollment=Mock(return_value=(seal, policy, {'table': 'hold'})),
                            read_retirements=Mock(return_value=()), protected_bytes=Mock(return_value=receipt),
                            kernel=Mock(return_value={'nftables': []}), verify_target=Mock(),
                            persist_retirement=Mock(), sync_retirement_directory=Mock(), nft_submit=Mock()):
            planner.unique_object = dict
            with self.assertRaisesRegex(boot.Refused, 'jail or address differs'):
                boot.retire_member('ticket', 'seal', check_binding=('pilot-b', selected['ip']))
            boot.kernel.assert_not_called()
            self.assertEqual(boot.retire_member('ticket', 'seal', check_binding=('pilot-a', selected['ip'])),
                             'IMPORT_RETIREMENT_READY')
            boot.verify_target.assert_called_once()
            lock.assert_called_with(boot.RUNTIME, create=False)
            binding = ('pilot-a', selected['ip'])
            with self.assertRaisesRegex(boot.Refused, 'not recorded as retired'):
                boot.retire_member('ticket', 'seal', check_binding=binding, verify_completed=True)
            boot.read_retirements.return_value = ('ticket',)
            with self.assertRaisesRegex(boot.Refused, 'already retired'):
                boot.retire_member('ticket', 'seal', check_binding=binding)
            self.assertEqual(boot.retire_member('ticket', 'seal', check_binding=binding, verify_completed=True),
                             'IMPORT_RETIREMENT_ALREADY_APPLIED')
            boot.verify_target.side_effect = boot.Refused('Imported kernel members differ')
            with self.assertRaisesRegex(boot.Refused, 'Imported kernel members differ'):
                boot.retire_member('ticket', 'seal', check_binding=binding, verify_completed=True)
            for write in (boot.persist_retirement, boot.sync_retirement_directory, boot.nft_submit):
                write.assert_not_called()


class ImportBootPackageTests(unittest.TestCase):
    def test_ingress_schema_requires_and_binds_an_exact_review(self):
        planner = load('tools/plan-external-migration.py')
        seal = {'review': {}, 'plan_sha256': 'plan', 'table': 'target'}
        machine = 'a' * 32
        legacy = dict(schema=2, machine=machine, seal_sha256='seal', endpoints=[{'protocol': 'udp'}],
                      endpoints_sha256='endpoint', writer_pin='b' * 64)
        ingress = [dict(interface='eth0', destination='192.0.2.1', port=22)]
        extended = dict(legacy, schema=3, ingress=ingress, ingress_sha256=planner.digest(ingress))
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            (state/'seal.json').write_text(json.dumps(seal))
            approval = state/'approval.json'
            with patch.object(boot, 'protected_bytes', lambda path: path.read_bytes()), \
                    patch.multiple(planner, build_import_boot_hold=Mock(return_value={'table': 'hold'}),
                                   build_ingress_boot_hold=Mock(return_value={'table': 'ingress'}),
                                   with_ingress_hold=Mock(return_value={'table': 'hold', 'combined': True})):
                approval.write_text(json.dumps(legacy))
                self.assertEqual(boot.enrollment(state, planner, machine)[2], {'table': 'hold'})
                self.assertNotIn('ingress_sha256', boot.target_receipt('current', seal, legacy))
                planner.build_ingress_boot_hold.assert_not_called()
                approval.write_text(json.dumps(extended))
                self.assertTrue(boot.enrollment(state, planner, machine)[2]['combined'])
                planner.build_ingress_boot_hold.assert_called_once_with(
                    seal, 'seal', machine, ingress, extended['ingress_sha256'])
                self.assertEqual(boot.target_receipt('current', seal, extended)['ingress_sha256'],
                                 extended['ingress_sha256'])
                approval.write_text(json.dumps(dict(legacy, schema=3)))
                with self.assertRaisesRegex(ValueError, 'boot approval fields'):
                    boot.enrollment(state, planner, machine)

    def test_ingress_hold_releases_once_only_after_combined_target_verification(self):
        planner = Mock()
        planner.canonical_bytes.side_effect = lambda value: json.dumps(value).encode()
        planner.verify_import_boot_hold.return_value = 'hold-identity'
        policy = dict(schema=3, seal_sha256='seal', writer_pin='writer',
                      ingress=[], ingress_sha256='ingress')
        seal = dict(review={'jails': {}}, table='target')
        hold = dict(table='combined-hold')
        restored = dict(table='target', plan_sha256='plan', transaction={'nftables': ['restored']})
        planner.restore_import.return_value = {'table': 'legacy-target'}
        planner.with_ingress_target.return_value = restored
        clock = Mock()
        current = dict(boot='current', boottime_ns=1)
        authority = Mock()
        authority.clock.return_value = current
        audit = Mock()
        modules = dict(zip(('plan-external-migration.py', 'f2b-finite-boot-authority.py',
                            'f2b-import-clock.py', 'f2b-import-writers.py'), (planner, authority, clock, audit)))
        runtime = Path('/unused-test-runtime')
        machine_file = Mock()
        machine_file.read_text.return_value = 'lab-machine\n'
        observation = b'{"boot":"current","identity":"hold-identity"}'
        for missing in (True, False):
            with self.subTest(missing=missing), patch.multiple(
                    boot, Path=Mock(return_value=machine_file), owner=lambda *_: nullcontext(),
                    load_module=lambda _, name: modules[name],
                    enrollment=Mock(return_value=(seal, policy, hold)),
                    read_retirements=Mock(return_value=()), protected_bytes=Mock(return_value=observation),
                    kernel=Mock(return_value={'nftables': []}), read_clock=Mock(return_value=(current, {})),
                    verify_target=Mock(side_effect=boot.Refused('Imported kernel policy differs') if missing else None),
                    nft_submit=Mock()):
                planner.publish.reset_mock()
                if missing:
                    with self.assertRaisesRegex(boot.Refused, 'kernel policy differs'):
                        boot.phase('restore', runtime=runtime)
                    self.assertEqual(boot.nft_submit.call_count, 1)
                    self.assertEqual(planner.publish.call_count, 1)
                else:
                    boot.phase('restore', runtime=runtime)
                    self.assertEqual(boot.verify_target.call_count, 2)
                    self.assertEqual(boot.nft_submit.call_count, 2)
                    release = boot.nft_submit.call_args.args[0]
                    self.assertEqual(release, {'nftables': [{'delete': {'table': {
                        'family': 'inet', 'name': 'combined-hold'}}}]})
                    receipt_path, data = planner.publish.call_args.args
                    self.assertEqual(receipt_path.name, 'current.target-audited')
                    self.assertEqual(json.loads(data)['ingress_sha256'], 'ingress')

    def test_combined_pilot_builds_dedicated_configuration_and_pins_files(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            stock = scratch/'nftables.conf'
            stock.write_bytes(b'[Definition]\n')
            target = scratch/'candidate'
            result = combined.stage(target, stock, combined.DEFAULT_ROOT)
            raw = (target/'MANIFEST.json').read_bytes()
            self.assertEqual(result['manifest_sha256'], hashlib.sha256(raw).hexdigest())
            for name, value in json.loads(raw)['files'].items():
                self.assertEqual(hashlib.sha256((target/name).read_bytes()).hexdigest(), value)
            conf = (target/'conf/fail2ban.conf').read_text()
            self.assertIn('socket = /var/lib/f2b-combined-pilot/daemon.sock', conf)
            self.assertIn('dbfile = /var/lib/f2b-combined-pilot/native.sqlite3', conf)
            jail = (target/'conf/jail.conf').read_text()
            self.assertIn('[pilot-a-import]', jail)
            self.assertIn('table="f2b-combined-pilot"', jail)
            self.assertFalse(result['installed'])
            self.assertFalse((target/'profile.json').exists())
            with self.assertRaises(FileExistsError):
                combined.stage(target, stock, combined.DEFAULT_ROOT)

    def test_stage_is_deterministic_and_binds_both_managers_and_native_overlay(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = (Path(directory) / name for name in ('first', 'second'))
            package = builder.stage(first)
            self.assertEqual(package, builder.stage(second))
            self.assertFalse(package['execution_authorized'])
            pin = package['manifest_sha256']
            self.assertEqual(preflight.verify_bundle(first, pin), preflight.verify_bundle(second, pin))
            units = first / builder.SYSTEMD
            for manager in writer.NETWORK:
                drop_in = units / (manager + '.d') / writer.DROP_IN
                self.assertIn('Requires=' + writer.HOLD, drop_in.read_text())
            restore = (units/writer.RESTORE).read_text()
            self.assertIn('f2b-boot-native-overlay.service', restore)
            self.assertIn('f2b-import-boot.py restore', restore)
            self.assertIn('f2b-import-boot.py early', (units/writer.HOLD).read_text())
            with self.assertRaises(FileExistsError):
                builder.stage(first)

    def test_modified_unit_and_unexpected_payload_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'stage'
            pin = builder.stage(root)['manifest_sha256']
            path = root / builder.SYSTEMD / writer.HOLD
            original = path.read_bytes()
            path.write_bytes(original.replace(b' early', b' restore'))
            with self.assertRaisesRegex(ValueError, 'file manifest differs'):
                preflight.verify_bundle(root, pin)
            path.write_bytes(original)
            (root / 'unreviewed').write_text('unexpected')
            with self.assertRaisesRegex(ValueError, 'file manifest differs'):
                preflight.verify_bundle(root, pin)


class WriterUnitInventoryTests(unittest.TestCase):
    approved = ['cron.service enabled enabled', 'nftables.service enabled enabled',
                'sshd-vsock.socket generated -']

    def test_inventory_accepts_exact_rows_and_refuses_drift_with_differences(self):
        writer.verify_unit_inventory(self.approved, list(self.approved))
        changed = ['cron.service disabled enabled', 'extra.timer enabled enabled', self.approved[2]]
        with self.assertRaisesRegex(ValueError,
                                     r'cron\.service \(enabled enabled -> disabled enabled\).*'
                                     r'extra\.timer \(absent -> enabled enabled\).*'
                                     r'nftables\.service \(enabled enabled -> absent\)'):
            writer.verify_unit_inventory(self.approved, changed)

    def test_inventory_rejects_reordering_and_ambiguous_rows(self):
        with self.assertRaisesRegex(ValueError, 'unit order differs'):
            writer.verify_unit_inventory(self.approved, self.approved[::-1])
        for invalid in (self.approved + [self.approved[0]], ['cron.service enabled'],
                        ['cron.service enabled \n'], [writer.HOLD + ' static -']):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'inventory row'):
                writer.verify_unit_inventory(self.approved, invalid)

    def test_only_exact_inactive_untriggered_mesa_unit_is_optional(self):
        name = writer.MESA_MONITOR
        row = name + ' disabled enabled'
        data = b'reviewed unit file'
        facts = dict(LoadState='loaded', ActiveState='inactive', SubState='dead',
                     UnitFileState='disabled', UnitFilePreset='enabled',
                     FragmentPath=str(writer.MESA_MONITOR_FILE), DropInPaths='',
                     **dict.fromkeys(writer.MESA_MONITOR_REVERSE, ''))
        actual = [*self.approved, row]
        with patch.object(writer, 'MESA_MONITOR_PIN', writer.sha(data)), \
             patch.object(writer, 'unit_inventory', return_value=actual), \
             patch.object(writer, 'show', return_value=facts) as show:
            self.assertEqual(writer.reviewed_unit_inventory(lambda path: data), self.approved)
            show.assert_called_once()
            with self.assertRaisesRegex(ValueError, 'unit file changed'):
                writer.reviewed_unit_inventory(lambda path: b'changed unit file')

            for field, value in (('ActiveState', 'active'), ('DropInPaths', '/tmp/override.conf'),
                                 ('WantedBy', 'multi-user.target'), ('TriggeredBy', 'monitor.timer'),
                                 ('UpheldBy', 'other.service')):
                with self.subTest(field=field), patch.dict(facts, {field: value}):
                    with self.assertRaisesRegex(ValueError, 'different activation or dependencies'):
                        writer.reviewed_unit_inventory(lambda path: data)

            for unreviewed in (name + ' enabled enabled', 'another.service disabled enabled'):
                actual[-1] = unreviewed
                with self.subTest(unreviewed=unreviewed), self.assertRaisesRegex(ValueError, 'inventory changed'):
                    writer.verify_unit_inventory(self.approved, writer.reviewed_unit_inventory(lambda path: data))


class SavedWriterLayoutTests(unittest.TestCase):
    path = Path('/etc/nftables.d/docker-block.nft')
    snapshot = (
        b'# f2b-persistence-saved-at=1795785061.402247\n'
        b'table inet docker-block {\n'
        b'\tset docker-banned-ipv4 {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n'
        b'\t\ttimeout 604800s\n\t}\n'
        b'\tset docker-banned-ipv6 {\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n'
        b'\t\ttimeout 604800s\n\t}\n'
        b'\tset docker-blocked-ports {\n\t\ttype inet_service\n\t\telements = { 443 }\n\t}\n'
        b'\tchain prerouting {\n\t\tip saddr @docker-banned-ipv4 drop\n'
        b'\t\ttcp dport @docker-blocked-ports drop\n\t}\n}\n'
    )

    def with_members(self, first, second=b'2001:db8::/64 expires 8s'):
        boundary = b'\t\ttimeout 604800s\n'
        head, ipv6, tail = self.snapshot.split(boundary)
        return (head + boundary + b'\t\telements = { ' + first + b' }\n' +
                ipv6 + boundary + b'\t\telements = { ' + second + b' }\n' + tail)

    def test_saver_time_and_owned_members_do_not_change_pin(self):
        populated = self.with_members(b'192.0.2.18 timeout 20s expires 1s,\n\t\t\t192.0.2.20-192.0.2.21')
        populated = populated.replace(b'1795785061.402247', b'1795785121.123456')
        self.assertEqual(writer.saved_layout(self.path, populated), writer.saved_layout(self.path, self.snapshot))

    def test_pin_retains_scope_order_verdict_and_static_port_elements(self):
        expected = writer.saved_layout(self.path, self.snapshot)
        for original, changed in ((b'{ 443 }', b'{ 444 }'), (b'tcp dport', b'udp dport'),
                                  (b'drop', b'accept'), (b'timeout 604800s', b'timeout 1s'),
                                  (b'\t\tip saddr @docker-banned-ipv4 drop\n\t\ttcp dport @docker-blocked-ports drop',
                                   b'\t\ttcp dport @docker-blocked-ports drop\n\t\tip saddr @docker-banned-ipv4 drop')):
            with self.subTest(changed=changed):
                self.assertNotEqual(writer.saved_layout(self.path, self.snapshot.replace(original, changed)), expected)
        for addition in (b'flush ruleset\n', b'table inet foreign { }\n'):
            with self.assertRaisesRegex(ValueError, 'envelope'):
                writer.saved_layout(self.path, self.snapshot + addition)

    def test_unknown_element_clauses_and_cross_family_members_refused(self):
        for item in (b'2001:db8::1', b'192.0.2.18 comment "no"', b'192.0.2.18; flush ruleset',
                     b'192.0.2.18-192.0.2.1', b'192.0.2.18 # comment'):
            with self.subTest(item=item), self.assertRaises(ValueError):
                writer.saved_layout(self.path, self.with_members(item))


if __name__ == '__main__':
    unittest.main()
