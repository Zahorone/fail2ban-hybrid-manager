"""Finite original-end decisions across independently observed boot identities."""
import copy
import importlib.util
from pathlib import Path
import unittest


def load(label):
    path = Path(__file__).resolve().parents[1] / 'scripts' / ('f2b-finite-' + label + '.py')
    spec = importlib.util.spec_from_file_location(label, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BootAuthority(unittest.TestCase):
    def setUp(self):
        self.boot = load('boot-authority')
        self.source = load('source')
        self.machine = 'a' * 32
        self.marker = 'b' * 64
        self.layout = 'c' * 64
        self.prior = dict(boot='11111111-1111-1111-1111-111111111111',time_namespace=1,
                          wall_ns=1000*10**9,boottime_ns=100*10**9)
        self.current = dict(boot='22222222-2222-2222-2222-222222222222',time_namespace=1,
                            wall_ns=1040*10**9,boottime_ns=25*10**9)
        self.native = dict(schema=1,history_sha256='d'*64,tickets=[
            dict(jail=jail,ip=ip,start=990,duration=end-990,end=end,count=1,data_sha256='e'*64)
            for jail,ip,end in [('manualblock','192.0.2.18',1020),('manualblock','2001:db8::18',1200),
                               ('peer','192.0.2.18',1150)]])
        self.runtime = {'manualblock':['192.0.2.18','2001:db8::18'], 'peer':['192.0.2.18']}
        self.capsule = self.source.join(self.native,self.native,self.runtime,self.runtime,
                                        self.prior,self.prior,8,8)
        self.sealed = self.boot.seal(self.machine,self.native,self.runtime,self.capsule,
                                     self.health(self.prior),self.marker,self.layout,source=self.source)

    def health(self, clock):
        return dict(synchronized=True,correction_ns=0,source_error_ns=20_000_000,clock=dict(clock))

    def plan(self, **changes):
        arguments = dict(sealed=self.sealed, sealed_sha256=self.source.digest(self.sealed),
                         machine=self.machine,native=self.native,observed=self.current,
                         health=self.health(self.current),marker_sha256=self.marker,
                         layout_sha256=self.layout,source=self.source)
        arguments.update(changes)
        return self.boot.plan(**arguments)

    def test_expired_manual_member_omitted_but_peer_union_retains_same_ip(self):
        result = self.plan()
        self.assertEqual(result['expired_members'], [('manualblock','192.0.2.18')])
        self.assertEqual(result['absolute_ends']['inet4']['manualblock'], {})
        self.assertEqual(result['absolute_ends']['inet4']['docker_union'], {'192.0.2.18':1150})
        self.assertEqual(result['absolute_ends']['inet6']['manualblock'], {'2001:db8::18':1200})
        self.assertFalse(result['kernel_write_authorized'])

    def test_wrong_machine_marker_layout_or_seal_refused(self):
        for field, value in [('machine','f'*32),('marker_sha256','f'*64),
                             ('layout_sha256','f'*64),('sealed_sha256','f'*64)]:
            with self.subTest(field=field), self.assertRaises(self.boot.Refused):
                self.plan(**{field:value})

    def test_changed_native_history_refused(self):
        with self.assertRaisesRegex(self.boot.Refused,'Closed native source'):
            self.plan(native=dict(self.native,history_sha256='f'*64))

    def test_same_boot_and_earlier_boot_inconsistent_with_capture(self):
        for current in (dict(self.current,boot=self.prior['boot']),
                        dict(self.current,boottime_ns=50*10**9)):
            with self.subTest(current=current), self.assertRaises(self.boot.Refused):
                self.plan(observed=current,health=self.health(current))

    def test_unhealthy_clock_and_bool_correction_refused(self):
        for health in (dict(self.health(self.current),synchronized=False),
                       dict(self.health(self.current),correction_ns=100000001),
                       dict(self.health(self.current),correction_ns=True),
                       dict(self.health(self.current),source_error_ns=0),
                       dict(self.health(self.current),source_error_ns=480_000_000,
                            correction_ns=50_000_000)):
            with self.subTest(health=health), self.assertRaises(self.boot.Refused):
                self.plan(health=health)

    def test_stale_step_or_foreign_clock_health_refused(self):
        for sample in (dict(self.current,time_namespace=2), self.prior,
                       dict(self.current,wall_ns=1034*10**9,boottime_ns=19*10**9),
                       dict(self.current,wall_ns=1039*10**9)):
            with self.subTest(sample=sample), self.assertRaises(self.boot.Refused):
                self.plan(health=self.health(sample))

    def test_end_in_wall_uncertainty_refuses_before_any_plan(self):
        observed = dict(self.current, wall_ns=1020*10**9+1, boottime_ns=5*10**9)
        with self.assertRaisesRegex(self.boot.Refused,'within clock uncertainty'):
            self.plan(observed=observed,health=self.health(observed))

    def test_seal_preserves_inputs_and_refuses_capsule_with_changed_deadline(self):
        original = copy.deepcopy((self.capsule,self.runtime,self.native))
        self.plan()
        self.assertEqual(original,(self.capsule,self.runtime,self.native))
        forged = copy.deepcopy(self.capsule)
        forged['absolute_ends']['inet4']['manualblock']['192.0.2.18'] += 10
        with self.assertRaisesRegex(self.boot.Refused,'Exact complete'):
            self.boot.seal(self.machine,self.native,self.runtime,forged,self.health(self.prior),
                           self.marker,self.layout,source=self.source)


if __name__ == '__main__':
    unittest.main()
