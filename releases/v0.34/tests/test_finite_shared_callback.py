"""Separate shared callback contract, frozen layout and finite expiry decisions."""
import copy,importlib.util
from pathlib import Path
import unittest
from test_finite_shared import M as S,J,P,fixture,apply
spec=importlib.util.spec_from_file_location('shared_callback',Path(__file__).resolve().parents[1]/'scripts/f2b-finite-shared-callback.py');C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
class CallbackTests(unittest.TestCase):
 def setUp(self):
  before,stopped,source=fixture();self.source=source;plan=S.plan(before,stopped,source,1000,source_module=J,source_digest=S.digest(source),current_source_digest=S.digest(source),generation=1,captured_generation=1);self.doc=apply(stopped,plan['transaction'])
  for r in self.doc['nftables']:
   for e in r.get('set',{}).get('elem',[]):e['elem']['expires']=e['elem'].pop('timeout')
  self.state=dict(generation=4,ends=plan['ends'],binding=C.enroll(self.doc,shared=S))
 def plan(self,op='ban',ip='192.0.2.39',end=2593000,**kw):
  options=dict(shared=S,base=P,captured_generation=4,pending=False);options.update(kw);return C.plan(self.doc,self.state,op,ip,end,1000,**options)
 def test_fresh30d_only_one_target_element(self):
  selected=P.select_ticket('192.0.2.39',P.DAYS30,1000,0,None,1000);p=self.plan(end=selected['end']);self.assertEqual(len(p['transaction']['nftables']),1);self.assertEqual(p['next_ends'][S.NAMES[0]]['192.0.2.39'],2593000);self.assertFalse(p['execution_authorized'])
 def test_ipv6_selected_set(self):self.assertIn('f2b-manualblock-v6',str(self.plan(ip='2001:db8::39')['transaction']))
 def test_original_restored_end_not_callback_time(self):
  chosen=P.select_ticket('192.0.2.18',1100,999,1,self.source,1000);self.assertEqual(chosen['end'],2000);self.assertEqual(self.plan(ip='192.0.2.18',end=chosen['end'])['transaction']['nftables'],[])
 def test_no_ttl_refresh(self):self.assertEqual(self.plan(ip='192.0.2.18',end=2000)['transaction']['nftables'],[])
 def test_native_reban_rewrite_refused(self):
  with self.assertRaises(C.Refused):self.plan(ip='192.0.2.18',end=2100)
 def test_unban_changes_member_not_references(self):
  p=self.plan(op='unban',ip='192.0.2.18',end=None);self.assertEqual(p['transaction']['nftables'],[{'delete':{'element':dict(family='inet',table=S.TABLE,name=S.NAMES[0],elem=['192.0.2.18'])}}]);self.assertNotIn('192.0.2.18',p['next_ends'][S.NAMES[0]])
 def test_unknown_current_member_refused(self):
  next(r['set'] for r in self.doc['nftables'] if 'set' in r)['elem'].append({'elem':dict(val='192.0.2.99',expires=100)})
  with self.assertRaises(C.Refused):self.plan()
 def test_wrong_end_refused(self):
  self.state['ends'][S.NAMES[0]]['192.0.2.18']=3000
  with self.assertRaises(C.Refused):self.plan()
 def test_pending_or_stale_generation_refused(self):
  for options in (dict(pending=True),dict(captured_generation=5)):
   with self.assertRaises(C.Refused):self.plan(**options)
 def test_foreign_policy_change_refused(self):
  next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and 'comment' in r['rule'])['comment']='changed'
  with self.assertRaises(C.Refused):self.plan()
 def test_shared_port_change_refused(self):
  next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and r['rule']['chain']=='f2b-forward' and S.refs(r['rule']['expr']))['expr'][1]['match']['right']=80
  with self.assertRaises(S.Refused):self.plan()
 def test_old_pair_stays_strict(self):
  with self.assertRaises(P.Refused):P.scope(self.doc,'native',4)
 def test_natural_missing_expiry_not_silently_pruned(self):
  next(r['set'] for r in self.doc['nftables'] if 'set' in r)['elem']=[]
  with self.assertRaises(C.Refused):self.plan(op='unban',ip='192.0.2.18',end=None)
 def test_inputs_unchanged(self):
  saved=copy.deepcopy((self.doc,self.state));self.plan();self.assertEqual(saved,(self.doc,self.state))
 def test_fixed_template_metadata_and_refusals(self):
  p=C.render('/private/own test',base=P);self.assertEqual(p['jail_policy'],P.jail_policy());self.assertIn('<time> <restored>',p['callbacks']['actionban']);self.assertIn('refuse-repair',p['callbacks']['actionrepair']);self.assertFalse(p['natural_expiry_qualified']);self.assertFalse(p['installation_authorized'])
 def test_unsafe_template_root_refused(self):
  with self.assertRaises(P.Refused):C.render('/private/<ip>',base=P)
if __name__=='__main__':unittest.main()
