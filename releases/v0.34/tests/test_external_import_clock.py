import importlib.util
from pathlib import Path
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def load(filename):
    spec = importlib.util.spec_from_file_location(filename, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


chrony = load('f2b-import-clock.py')
authority = load('f2b-finite-boot-authority.py')
SOURCES = '^,*,192.0.2.18,2,10,377,50,-0.0005,-0.0005,0.016\n^,+,2001:db8::18,2,10,377,39,0,0,0.01\n'
TRACKING = '''Reference ID : C0000212 (192.0.2.18)
Stratum : 3
Ref time (UTC) : Fri Mar 01 00:00:00 2024
System time : 0.000001 seconds slow of NTP time
Root delay : 0.020 seconds
Root dispersion : 0.004 seconds
Leap status : Normal
'''
SAMPLE = dict(boot='00000000-0000-0000-0000-000000000001', time_namespace=1,
              boottime_ns=10**9, wall_ns=1709251300*10**9)
NTPDATA = '''Remote address : {ip} ({ref})
Remote port : 123
Mode : Server
Leap status : Normal
Authenticated : Yes
'''


class ChronyImportTests(unittest.TestCase):
    def health(self, reports=None, approved=None, tracking=TRACKING, **options):
        if reports is None:
            reports = {ip: NTPDATA.format(ip=ip, ref=reference)
                       for ip, reference in (('192.0.2.18', 'C0000212'), ('2001:db8::18', 'D1C0FFEE'))}
        if approved is None:
            approved = {(ip, 123) for ip in reports}
        return chrony.tracking_health(tracking, SAMPLE, chrony.selected_sources(SOURCES), reports, approved, **options)

    def test_real_tracking_format_yields_bounded_correction_and_uncertainty(self):
        health = self.health()
        self.assertEqual(health['correction_ns'], 1000)
        self.assertEqual(authority.verify_health(health, SAMPLE), 14_001_000)

    def test_boot_observer_rejects_a_reference_persisted_from_an_earlier_boot(self):
        with self.assertRaisesRegex(chrony.Refused, 'predates this boot'):
            self.health(current_boot=True)

    def test_combined_source_must_also_be_approved_and_authenticated(self):
        with self.assertRaisesRegex(chrony.Refused, 'unapproved or unauthenticated'):
            self.health(approved={('192.0.2.18', 123)})
        reports = {'192.0.2.18': NTPDATA.format(ip='192.0.2.18', ref='C0000212'),
                   '2001:db8::18': NTPDATA.format(ip='2001:db8::18', ref='D1C0FFEE').replace('Yes', 'No')}
        with self.assertRaisesRegex(chrony.Refused, 'unapproved or unauthenticated'):
            self.health(reports=reports)

    def test_clock_step_and_inconsistent_tracking_are_refused(self):
        for sources in (SOURCES.replace('377,50', '0,50'), SOURCES.replace('377,39', '377,1201')):
            with self.subTest(sources=sources), self.assertRaisesRegex(chrony.Refused, 'stale or unreachable'):
                chrony.selected_sources(sources)
        with self.assertRaisesRegex(chrony.Refused, 'tracking disagrees'):
            self.health(tracking=TRACKING.replace('(192.0.2.18)', '(192.0.2.19)'))
        health = self.health(tracking=TRACKING.replace('0.000001 seconds slow', '1.0 seconds slow'))
        with self.assertRaisesRegex(authority.Refused, 'not synchronized'):
            authority.verify_health(health, SAMPLE)
