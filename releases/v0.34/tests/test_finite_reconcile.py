"""Complete-source mapped reconciliation, no unknown pruning or stale commit."""
import copy,importlib.util
from pathlib import Path
import unittest
from test_finite_pair import M as P,fixture
S=importlib.util.spec_from_file_location('finite_source',Path(__file__).resolve().parents[1]/'scripts/f2b-finite-source.py');J=importlib.util.module_from_spec(S);S.loader.exec_module(J)
class ReconcileTests(unittest.TestCase):
 def setUp(self):
  self.now=1000;self.ip='192.0.2.18';self.doc={'nftables':[]};self.state=dict(generation=17,ends={},scopes={})
  for role in ('native','docker'):
   for version in (4,6):
    rows=fixture(version,role,{self.ip:3000} if version==4 else {})['nftables'];self.doc['nftables']+=rows
    key=role+str(version);self.state['ends'][key]={self.ip:3000} if version==4 else {}
  # Fixtures repeat chain/table rows per family; real rulesets contain one each.
  dedup=[];seen=set()
  for row in self.doc['nftables']:
   if 'table' in row or 'chain' in row:
    v=row.get('table',row.get('chain'));key=(next(iter(row)),v.get('family'),v.get('table'),v.get('name'))
    if key in seen:continue
    seen.add(key)
   dedup.append(row)
  self.doc['nftables']=dedup
  for role in ('native','docker'):
   for version in (4,6):self.state['scopes'][role+str(version)]=P.scope(self.doc,role,version)
  self.native=dict(schema=1,history_sha256='a'*64,tickets=[dict(jail='manualblock',ip=self.ip,start=900,duration=1100,end=2000,count=1,data_sha256='b'*64)])
  self.runtime={'manualblock':[self.ip],'peer':[]};self.clock=dict(boot='d1d519e8-437e-452c-99c9-ca5fec5ea9f2',time_namespace=4026531834,wall_ns=1000*10**9,boottime_ns=300*10**9)
 def plan(self,**kw):
  capsule=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,17,17)
  defaults=dict(join=J,pending=False);defaults.update(kw)
  return P.reconcile(self.doc,self.state,capsule,self.native,self.runtime,self.clock,**defaults)
 def test_shortens_to_remaining_original_end_not_now_plus_duration(self):
  p=self.plan();self.assertEqual(len(p['transaction']['nftables']),4);self.assertEqual(p['next_ends']['docker4'][self.ip],2000)
  self.assertEqual(p['transaction']['nftables'][-1]['add']['element']['elem'][0]['elem']['timeout'],1000)
  self.assertFalse(p['execution_authorized'])
 def test_known_last_union_member_is_removed_from_complete_inactive_source(self):
  self.runtime['manualblock']=[];p=self.plan();self.assertEqual(p['verified_scoped_removals'],2);self.assertEqual(p['next_ends']['docker4'],{})
 def test_same_ip_remaining_peer_longer_end_is_retained(self):
  t=copy.deepcopy(self.native['tickets'][0]);t.update(jail='peer',duration=2100,end=3000);self.native['tickets'].append(t);self.runtime['peer']=[self.ip]
  p=self.plan();self.assertEqual(p['next_ends']['docker4'][self.ip],3000);self.assertEqual(len(p['transaction']['nftables']),2)
 def test_unknown_kernel_member_refuses_not_pruned(self):
  self.state['ends']['docker4']={}
  with self.assertRaises(P.Refused):self.plan()
 def test_changed_generation_refuses(self):
  self.state['generation']=18
  with self.assertRaises(P.Refused):self.plan()
 def test_pending_blocks_before_plan(self):
  with self.assertRaises(P.Refused):self.plan(pending=True)
 def test_stale_clock_and_epoch_step_refuse(self):
  cap=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,17,17)
  for clock in (dict(self.clock,boottime_ns=306*10**9,wall_ns=1006*10**9),dict(self.clock,wall_ns=1005*10**9)):
   with self.subTest(clock=clock),self.assertRaises(P.Refused):P.reconcile(self.doc,self.state,cap,self.native,self.runtime,clock,join=J,pending=False)
 def test_foreign_scope_and_original_documents_preserved(self):
  before=copy.deepcopy((self.doc,self.state,self.native));self.plan();self.assertEqual(before,(self.doc,self.state,self.native))
 def test_no_ttl_refresh_when_original_ends_already_match(self):
  self.native['tickets'][0].update(duration=2100,end=3000);self.assertEqual(self.plan()['transaction'],{'nftables':[]})
if __name__=='__main__':unittest.main()
