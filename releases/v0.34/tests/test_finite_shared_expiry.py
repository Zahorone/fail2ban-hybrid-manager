"""Known expiry is selected receipt retirement, never unknown-member pruning."""
import copy,importlib.util,unittest
from pathlib import Path
import test_finite_shared_callback as fixture_module
from test_finite_shared_callback import C,S,P
spec=importlib.util.spec_from_file_location('expiry',Path(__file__).resolve().parents[1]/'scripts/f2b-finite-shared-expiry.py');E=importlib.util.module_from_spec(spec);spec.loader.exec_module(E)
class ExpiryTests(unittest.TestCase):
 def setUp(self):
  fixture=fixture_module.CallbackTests();fixture.setUp();self.doc=fixture.doc;self.state=fixture.state
 def remove(self,version=4):
  name=S.NAMES[version==6];next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==name)['elem']=[]
 def view(self,now=2000):return E.view(self.doc,self.state,now,shared=S,base=P,profile=C)
 def plan(self,now=2000,ip='192.0.2.18',op='unban',end=None,**extra):
  opts=dict(shared=S,base=P,profile=C,captured_generation=4,pending=False);opts.update(extra)
  return E.plan(self.doc,self.state,op,ip,end,now,**opts)
 def age_v6(self,now):
  e=next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==S.NAMES[1])['elem'][0]['elem'];e['expires']=3000-now
 def test_known_due_absent_retired_without_nft_delete(self):
  self.remove();self.age_v6(2000);p=self.plan();self.assertEqual(p['transaction'],{'nftables':[]});self.assertEqual(p['original_end'],2000);self.assertTrue(p['natural_expiry']);self.assertFalse(p['execution_authorized'])
 def test_no_early_pruning(self):
  self.remove();self.age_v6(1999)
  with self.assertRaises(E.Refused):self.plan(now=1999)
 def test_due_present_refused(self):
  self.age_v6(2000)
  with self.assertRaises(E.Refused):self.plan()
 def test_checks_classify_but_do_not_modify(self):
  self.remove();self.age_v6(2000);saved=copy.deepcopy((self.doc,self.state));v=self.view();self.assertEqual(v['due'][S.NAMES[0]],{'192.0.2.18':2000});self.assertEqual(saved,(self.doc,self.state))
 def test_two_queued_expiries_selected_one_only(self):
  self.remove();self.remove(6);p=self.plan(now=3001);self.assertEqual(p['next_ends'][S.NAMES[1]],{'2001:db8::18':3000})
 def test_ipv6_selected_expiry(self):
  self.remove();self.remove(6);p=self.plan(now=3001,ip='2001:db8::18');self.assertEqual(p['next_ends'][S.NAMES[0]],{'192.0.2.18':2000})
 def test_unknown_member_never_pruned(self):
  self.remove();self.age_v6(2000);next(r['set'] for r in self.doc['nftables'] if 'set' in r)['elem']=[{'elem':dict(val='192.0.2.99',expires=100)}]
  with self.assertRaises(E.Refused):self.plan()
 def test_pending_and_stale_refuse(self):
  self.remove();self.age_v6(2000)
  for opts in (dict(pending=True),dict(captured_generation=5)):
   with self.assertRaises(E.Refused):self.plan(**opts)
 def test_no_expired_reban_before_retirement(self):
  self.remove();self.age_v6(2000)
  with self.assertRaises(E.Refused):self.plan(op='ban',end=2594000)
 def test_unrelated_fresh_ban_keeps_queued_receipt(self):
  self.remove();self.age_v6(2000);p=self.plan(ip='192.0.2.39',op='ban',end=2594000);self.assertEqual(p['next_ends'][S.NAMES[0]]['192.0.2.18'],2000);self.assertFalse(p['natural_expiry'])
 def test_unrelated_explicit_unban_keeps_queued_receipt(self):
  self.remove();self.age_v6(2000);p=self.plan(ip='2001:db8::18');self.assertEqual(p['next_ends'][S.NAMES[0]],{'192.0.2.18':2000})
 def test_wrong_active_end_refused(self):
  self.remove();self.age_v6(2000);self.state['ends'][S.NAMES[1]]['2001:db8::18']=4000
  with self.assertRaises(E.Refused):self.plan()
 def test_finite_member_receipt_not_permanent(self):
  self.remove();self.age_v6(2000);self.state['ends'][S.NAMES[0]]['192.0.2.18']=-1
  with self.assertRaises(E.Refused):self.plan()
 def test_foreign_scope_drift_refused(self):
  self.remove();self.age_v6(2000);next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and 'comment' in r['rule'])['comment']='changed'
  with self.assertRaises(E.Refused):self.plan()
 def zero(self,ip='192.0.2.18',remaining=0):
  next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==S.NAMES[0])['elem']=[{'elem':dict(val=ip,expires=remaining)}];self.age_v6(2000)
 def test_known_zero_is_pending_not_absent(self):
  self.zero();saved=copy.deepcopy((self.doc,self.state))
  with self.assertRaises(E.ObservationPending):self.plan()
  self.assertEqual(saved,(self.doc,self.state))
 def test_unknown_zero_is_not_transient(self):
  self.zero(ip='192.0.2.99')
  with self.assertRaises(E.Refused) as caught:self.plan()
  self.assertNotIsInstance(caught.exception,E.ObservationPending)
 def test_far_future_zero_not_transient(self):
  self.zero();self.state['ends'][S.NAMES[0]]['192.0.2.18']=2002
  with self.assertRaises(E.Refused) as caught:self.plan()
  self.assertNotIsInstance(caught.exception,E.ObservationPending)
 def test_duplicate_zero_not_transient(self):
  self.zero();next(r['set'] for r in self.doc['nftables'] if 'set' in r)['elem'].append({'elem':dict(val='192.0.2.18',expires=0)})
  with self.assertRaises(E.Refused) as caught:self.plan()
  self.assertNotIsInstance(caught.exception,E.ObservationPending)
 def test_zero_does_not_mask_unknown_later_member(self):
  self.zero();next(r['set'] for r in self.doc['nftables'] if 'set' in r)['elem'].append({'elem':dict(val='192.0.2.99',expires=1)})
  with self.assertRaises(E.Refused) as caught:self.plan()
  self.assertNotIsInstance(caught.exception,E.ObservationPending)
 def test_negative_or_boolean_ttl_refused(self):
  for remaining in (-1,False):
   self.zero(remaining=remaining)
   with self.assertRaises(E.Refused) as caught:self.plan()
   self.assertNotIsInstance(caught.exception,E.ObservationPending)
 def test_known_zero_then_absent_still_requires_selected_plan(self):
  self.zero()
  with self.assertRaises(E.ObservationPending):self.view()
  self.remove();v=self.view();self.assertIn('192.0.2.18',self.state['ends'][S.NAMES[0]]);p=self.plan();self.assertTrue(p['natural_expiry']);self.assertNotIn('192.0.2.18',p['next_ends'][S.NAMES[0]])
 def test_zero_does_not_mask_unknown_other_family(self):
  self.zero();next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==S.NAMES[1])['elem'].append({'elem':dict(val='2001:db8::99',expires=1)})
  with self.assertRaises(E.Refused) as caught:self.plan()
  self.assertNotIsInstance(caught.exception,E.ObservationPending)
if __name__=='__main__':unittest.main()
