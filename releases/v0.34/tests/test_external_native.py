import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo


SCRIPT = Path(__file__).resolve().parents[1] / 'tools/collect-external-native.py'
SPEC = importlib.util.spec_from_file_location('external_native', SCRIPT)
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)
UTC = ZoneInfo('UTC')
DATABASE = Path('/var/lib/fail2ban/fail2ban.sqlite3')
JAIL = 'fixture-ssh'
ADDRESS = '192.0.2.18'


class LocalResolverTests(unittest.TestCase):
    hosts = '127.0.0.1 localhost\n::1 localhost\n127.0.1.1 vm.example vm\n::1 vm.example vm\n'

    def test_requires_dual_stack_for_literal_localhost_and_hostname_aliases(self):
        nss = 'hosts: files mdns4_minimal [NOTFOUND=return] dns'
        names = collector.local_resolver_names(self.hosts, nss, 'vm')
        self.assertEqual(names['localhost'], ['127.0.0.1', '::1'])
        self.assertEqual(names['vm'], names['vm.example'])
        for changed, name in ((self.hosts.replace('::1 localhost', '::1 ip6-localhost'), 'localhost'),
                              (self.hosts.replace('::1 vm.example vm', '::1 vm.example'), 'vm')):
            with self.subTest(name=name), self.assertRaisesRegex(collector.Refused, 'IPv6 for '+name):
                collector.local_resolver_names(changed, nss, 'vm')

    def test_refuses_nonlocal_localhost_and_conditional_or_network_first_lookup(self):
        with self.assertRaisesRegex(collector.Refused, 'only to loopback'):
            collector.local_resolver_names(self.hosts.replace('::1 localhost', '2001:db8::1 localhost'),
                                           'hosts: files dns', 'vm')
        for nss in ('hosts: dns files', 'hosts: files [SUCCESS=continue] dns', 'hosts: files\nhosts: dns'):
            with self.subTest(nss=nss), self.assertRaisesRegex(collector.Refused, 'files-first'):
                collector.local_resolver_names(self.hosts, nss, 'vm')


def observed(line, zone=UTC):
    replies = {('get', 'dbfile'): str(DATABASE), ('status',): [('Jail list', JAIL)],
               ('get', JAIL, 'banip', '--with-time'): [line]}
    return collector.observe_runtime(lambda query: replies[tuple(query)], DATABASE, zone)


class NativeEvidenceTests(unittest.TestCase):
    def test_finite_runtime_and_sqlite_original_rounded_start(self):
        view = observed(ADDRESS + ' \t2024-03-01 00:00:00 + 60 = 2024-03-01 00:01:00')
        start = view[JAIL][ADDRESS]['start'] + 1
        data = {'bips': [(JAIL, ADDRESS, start, 60, 3, 'AB')], 'bans': []}
        self.assertEqual(collector.reconcile_native(view, data, start + 1), [
            dict(jail=JAIL, ip=ADDRESS, started_at=start, duration_seconds=60, count=3)])
        data['bips'] = [(JAIL, ADDRESS, start + 2, 60, 3, 'AB')]
        with self.assertRaisesRegex(collector.Refused, 'timestamps disagree'):
            collector.reconcile_native(view, data, start + 5)

    def test_expiry_using_the_wrong_zone_refused(self):
        line = ADDRESS + ' 2024-03-01 00:00:00 + 60 = 2024-03-01 00:01:00'
        right, wrong = observed(line), observed(line, ZoneInfo('Europe/Bratislava'))
        start = right[JAIL][ADDRESS]['start']
        data = {'bips': [(JAIL, ADDRESS, start, 60, 1, '')]}
        with self.assertRaisesRegex(collector.Refused, 'timestamps disagree'):
            collector.reconcile_native(wrong, data, start + 10)

    def test_rounded_native_start_waits_only_for_the_verified_next_second(self):
        view = observed(ADDRESS + ' 2024-03-01 00:00:00 + 60 = 2024-03-01 00:01:00')
        start = view[JAIL][ADDRESS]['start']
        now = start * 1_000_000_000 + 750_000_000
        data = {'bips': [(JAIL, ADDRESS, start + 1, 60, 1, '')]}
        with patch.object(collector.time, 'sleep') as wait:
            collector.wait_for_native_rounding(data, view, now)
            wait.assert_called_once_with(.25)
            wait.reset_mock()
            data['bips'][0] = (JAIL, ADDRESS, start + 5, 60, 1, '')
            collector.wait_for_native_rounding(data, view, now)
            wait.assert_not_called()
        with self.assertRaisesRegex(collector.Refused, 'start is in the future'):
            collector.reconcile_native(view, data, start + 1)

    def test_fold_and_gap_refused_instead_of_guessing(self):
        zone = ZoneInfo('Europe/Bratislava')
        for stamp in ('2024-10-27 02:30:00', '2024-03-31 02:30:00'):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(collector.Refused, 'Ambiguous or nonexistent'):
                collector.displayed_epoch(stamp, zone)

    def test_reconciles_finite_duration_crossing_forward_clock_change(self):
        view = observed(ADDRESS + ' 2024-03-31 01:59:30 + 60 = 2024-03-31 03:00:30',
                        ZoneInfo('Europe/Bratislava'))
        record = view[JAIL][ADDRESS]
        self.assertEqual(record['end'] - record['start'], 60)

    def test_permanent_requires_exact_native_and_runtime_sentinel(self):
        line = '2001:db8::18 2024-03-01 00:00:00 + -1 = 9999-12-31 23:59:59'
        view = observed(line)
        start = view[JAIL]['2001:db8::18']['start']
        self.assertIsNone(view[JAIL]['2001:db8::18']['end'])
        data = {'bips': [(JAIL, '2001:db8::18', start, -1, 1, '')]}
        self.assertEqual(collector.reconcile_native(view, data, start + 100)[0]['duration_seconds'], -1)
        with self.assertRaisesRegex(collector.Refused, 'permanent runtime expiry'):
            observed(line.replace('9999-', '2024-'))
        data['bips'].clear()
        with self.assertRaisesRegex(collector.Refused, 'no equivalent active SQLite'):
            collector.reconcile_native(view, data, start + 100)


def stock_fixture():
    table, chain = 'f2b-table', 'f2b-chain'
    document = {'nftables': [
        {'table': {'family': 'inet', 'name': table, 'handle': 1}},
        {'chain': {'family': 'inet', 'table': table, 'name': chain, 'type': 'filter',
                   'hook': 'input', 'prio': -1, 'policy': 'accept', 'handle': 1}},
    ]}
    for index, (name, ip, protocol, kind, code, port) in enumerate((
        ('addr-set-ssh', ADDRESS, 'ip', 'ipv4_addr', 'icmp', 22),
        ('addr-set-web', ADDRESS, 'ip', 'ipv4_addr', 'icmp', 443),
        ('addr6-set-web', '2001:db8::18', 'ip6', 'ipv6_addr', 'icmpv6', 443),
    )):
        document['nftables'].extend([
            {'set': {'family': 'inet', 'table': table, 'name': name, 'handle': 2 * index + 2,
                     'type': kind, 'elem': [ip]}},
            {'rule': {'family': 'inet', 'table': table, 'chain': chain, 'handle': 2 * index + 3, 'expr': [
                {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': port}},
                {'match': {'op': '==', 'left': {'payload': {'protocol': protocol, 'field': 'saddr'}}, 'right': '@' + name}},
                {'reject': {'type': code, 'expr': 'port-unreachable'}},
            ]}},
        ])
    runtime = {'ssh': {ADDRESS: {}}, 'web': {ADDRESS: {}, '2001:db8::18': {}}}
    declarations = {'ssh': ('tcp', (22,), 'reject-icmp-port-unreachable'),
                    'web': ('tcp', (443,), 'reject-icmp-port-unreachable')}
    return document, runtime, declarations


class StockFirewallTests(unittest.TestCase):
    def setUp(self):
        self.document, self.runtime, self.declarations = stock_fixture()

    def bind(self, document=None):
        return collector.stock_binding(document or self.document, self.runtime, self.declarations)

    def test_lazily_absent_ipv6_and_separate_ports_for_same_ip(self):
        scopes, fingerprint = self.bind()
        self.assertEqual(scopes['ssh']['ports'], [22])
        self.assertEqual(scopes['web']['ports'], [443])
        self.assertEqual(scopes['web']['verdict'], 'reject-icmp-port-unreachable')
        self.assertNotEqual(scopes['ssh']['policy_sha256'], scopes['web']['policy_sha256'])
        self.assertEqual(len(fingerprint), 64)
        self.runtime['ssh']['2001:db8::22'] = {}
        with self.assertRaisesRegex(collector.Refused, 'no stock kernel set'):
            self.bind()

    def test_loaded_kernel_verdict_must_match_and_hash_excludes_it(self):
        scopes, _ = self.bind()
        self.document['nftables'][3]['rule']['expr'][-1] = {'drop': None}
        with self.assertRaisesRegex(collector.Refused, 'selector or verdict'):
            self.bind()
        self.declarations['ssh'] = ('tcp', (22,), 'drop')
        changed, _ = self.bind()
        self.assertEqual(changed['ssh']['verdict'], 'drop')
        self.assertEqual(changed['ssh']['policy_sha256'], scopes['ssh']['policy_sha256'])

    def test_nonmatching_membership_and_extra_chain_refused(self):
        wrong = copy.deepcopy(self.document)
        wrong['nftables'][2]['set']['elem'] = ['192.0.2.19']
        with self.assertRaisesRegex(collector.Refused, 'membership disagree'):
            self.bind(wrong)
        self.document['nftables'].append({'chain': {'family':'ip', 'table':'unreviewed', 'name':'incoming',
                                                   'type':'filter', 'hook':'input', 'prio':-5, 'policy':'accept'}})
        with self.assertRaisesRegex(collector.Refused, 'Competing incoming'):
            self.bind()

    def test_overlapping_source_and_port_refused(self):
        self.declarations['web'] = ('tcp', (22,), 'reject-icmp-port-unreachable')
        with self.assertRaisesRegex(collector.Refused, 'Overlapping stock'):
            self.bind()

    def test_multiport_matches_exact_kernel_ports_and_refuses_partial_overlap(self):
        self.declarations['web'] = ('tcp', (80, 443), 'reject-icmp-port-unreachable')
        for index in (5, 7):
            self.document['nftables'][index]['rule']['expr'][0]['match']['right'] = {'set': [80, 443]}
        scopes, _ = self.bind()
        self.assertEqual(scopes['web']['ports'], [80, 443])
        self.document['nftables'][7]['rule']['expr'][0]['match']['right'] = {'set': [80, 443, 8443]}
        with self.assertRaisesRegex(collector.Refused, 'selector or verdict'):
            self.bind()
        self.declarations['ssh'] = ('tcp', (22, 443), 'reject-icmp-port-unreachable')
        with self.assertRaisesRegex(collector.Refused, 'Overlapping stock'):
            self.bind()

    def test_tcp_and_udp_at_same_address_and_port_are_distinct(self):
        self.declarations['web'] = ('udp', (22,), 'reject-icmp-port-unreachable')
        for index in (5, 7):
            match = self.document['nftables'][index]['rule']['expr'][0]['match']
            match['left']['payload']['protocol'] = 'udp'
            match['right'] = 22
        scopes, _ = self.bind()
        self.assertEqual(scopes['web']['protocol'], 'udp')
        self.assertNotEqual(scopes['web']['policy_sha256'], scopes['ssh']['policy_sha256'])
        match['left']['payload']['protocol'] = 'tcp'
        with self.assertRaisesRegex(collector.Refused, 'selector or verdict'):
            self.bind()

    def test_inclusive_port_range_matches_exact_membership(self):
        self.declarations['web'] = ('tcp', (80, 443, 444, 445), 'reject-icmp-port-unreachable')
        for index in (5, 7):
            self.document['nftables'][index]['rule']['expr'][0]['match']['right'] = {
                'set': [80, {'range': [443, 445]}],
            }
        scopes, _ = self.bind()
        self.assertEqual(scopes['web']['ports'], [80, 443, 444, 445])
        self.document['nftables'][7]['rule']['expr'][0]['match']['right']['set'][1]['range'][1] = 446
        with self.assertRaisesRegex(collector.Refused, 'selector or verdict'):
            self.bind()

    def test_invalid_overlapping_and_oversized_port_ranges_are_refused(self):
        for bounds in (((445, 443),), ((65535, 65536),), ((1, 65),), ((1, 64), (65, 65)),
                       ((443, 445), (445, 446)), ((True, 2),)):
            with self.subTest(bounds=bounds), self.assertRaises(collector.Refused):
                collector.expand_stock_ports(bounds)

    def test_allports_stays_protocol_specific_and_refuses_overlap(self):
        self.declarations['web'] = ('udp', None, 'reject-icmp-port-unreachable')
        for index in (5, 7):
            self.document['nftables'][index]['rule']['expr'][0] = {
                'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'udp'},
            }
        scopes, _ = self.bind()
        self.assertIsNone(scopes['web']['ports'])
        self.assertEqual(scopes['web']['protocol'], 'udp')
        self.declarations['web'] = ('tcp', None, 'reject-icmp-port-unreachable')
        with self.assertRaisesRegex(collector.Refused, 'Overlapping stock'):
            self.bind()

    def test_dormant_stock_table_is_refused_even_when_members_and_rules_match(self):
        self.document['nftables'][0]['table']['flags'] = ['dormant']
        with self.assertRaisesRegex(collector.Refused, 'Unreviewed stock table options'):
            self.bind()

    def test_maintenance_observation_requires_exact_drop_only_fence(self):
        table = collector.MAINTENANCE_TABLE
        fence = [{'table': dict(family='inet', name=table, handle=10)}]
        fence.extend({'chain': dict(family='inet', table=table, name=hook, type='filter',
                                    hook=hook, prio=-300, policy='drop', handle=index)}
                     for index, hook in enumerate(('input', 'forward'), 11))
        scopes, fingerprint = self.bind()
        self.document['nftables'].extend(fence)
        with self.assertRaisesRegex(collector.Refused, 'Competing incoming'):
            self.bind()
        observed, fenced = collector.stock_binding(self.document, self.runtime, self.declarations, maintenance=True)
        self.assertEqual(scopes, observed)
        self.assertNotEqual(fingerprint, fenced)
        self.document['nftables'].append({'rule': dict(family='inet', table=table, chain='input',
                                                     expr=[{'accept': None}])})
        with self.assertRaisesRegex(collector.Refused, 'maintenance chain or rule'):
            collector.stock_binding(self.document, self.runtime, self.declarations, maintenance=True)
        self.document['nftables'][-2:] = []
        with self.assertRaisesRegex(collector.Refused, 'Incomplete maintenance'):
            collector.stock_binding(self.document, self.runtime, self.declarations, maintenance=True)

    def test_tcp_reset_is_distinct_from_icmp_reject_on_both_families(self):
        original, _ = self.bind()
        self.declarations['web'] = ('tcp', (443,), 'reject-tcp-reset')
        for index in (5, 7):
            self.document['nftables'][index]['rule']['expr'][-1] = {'reject': {'type': 'tcp reset'}}
        scopes, _ = self.bind()
        self.assertEqual(scopes['web']['verdict'], 'reject-tcp-reset')
        self.assertEqual(scopes['web']['policy_sha256'], original['web']['policy_sha256'])
        self.document['nftables'][7]['rule']['expr'][-1] = {
            'reject': {'type': 'icmpv6', 'expr': 'port-unreachable'},
        }
        with self.assertRaisesRegex(collector.Refused, 'selector or verdict'):
            self.bind()
        self.declarations['web'] = ('udp', (443,), 'reject-tcp-reset')
        with self.assertRaisesRegex(collector.Refused, 'requires TCP'):
            self.bind()


if __name__ == '__main__':
    unittest.main()
