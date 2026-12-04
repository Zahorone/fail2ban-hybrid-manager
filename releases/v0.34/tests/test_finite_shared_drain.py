"""A complete native drain must never become a union flush or lifecycle grant."""
import copy, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_finite_shared_union as F
from test_finite_shared_union import load, U, E, C, S, J, P
D=load('shared-drain')
class DrainTests(unittest.TestCase):
 def setUp(self):
  f=F.UnionTests();f.setUp();self.f=f
  self.cap=J.join(f.native,f.native,f.runtime,f.runtime,f.clock,f.clock,4,4)
  self.state=dict(generation=4,binding=f.native_state['binding'],ends={S.NAMES[v==6]:self.cap['absolute_ends']['inet'+str(v)]['manualblock'] for v in (4,6)})
  f.set_members(self.state['ends'])
 def plan(self,**overrides):
  f=self.f;args=dict(document=f.doc,state=self.state,receipt=f.previous,capsule=self.cap,native=f.native,runtime=f.runtime,clock=f.clock,binding=f.binding,union=U,join=J,shared=S,base=P,profile=C,expiry=E,pending=False);args.update(overrides);return D.plan(**args)
 def test_only_selected_native_singletons(self):
  plan=self.plan();self.assertEqual(plan['transaction']['nftables'],[{'delete':{'element':dict(family='inet',table=S.TABLE,name=n,elem=[ip])}} for n,ip in zip(S.NAMES,('192.0.2.18','2001:db8::18'))]);self.assertEqual(plan['preserved_union_ends'],self.f.previous['ends']);self.assertFalse(plan['execution_authorized']);self.assertFalse(plan['ordinary_stop_or_restart_authorized'])
 def test_inputs_and_original_ends_preserved(self):
  before=copy.deepcopy((self.f.doc,self.state,self.f.previous,self.f.native,self.cap));plan=self.plan();self.assertEqual(before,(self.f.doc,self.state,self.f.previous,self.f.native,self.cap));self.assertEqual(plan['original_native_ends'],self.state['ends'])
 def test_no_pending_or_missing_receipt(self):
  for opts in (dict(pending=True),dict(receipt=None)):
   with self.assertRaises(D.Refused):self.plan(**opts)
 def test_stale_generation(self):
  with self.assertRaises(U.Refused):self.plan(state=dict(self.state,generation=5))
 def test_stale_clock(self):
  for row in self.f.doc['nftables']:
   for item in row.get('set',{}).get('elem',[]):item['elem']['expires']-=6
  with self.assertRaises(U.Refused):self.plan(clock=dict(self.f.clock,boottime_ns=306*10**9,wall_ns=1006*10**9))
 def test_source_changed(self):
  native=dict(self.f.native,history_sha256='c'*64)
  with self.assertRaises(U.Refused):self.plan(native=native)
 def test_unknown_native_member(self):
  self.f.set_members({S.NAMES[0]:{'192.0.2.18':2000,'192.0.2.99':2000}})
  with self.assertRaises(E.Refused):self.plan()
 def test_unknown_union_member(self):
  self.f.set_members({U.NAMES[0]:dict(self.f.previous['ends'][U.NAMES[0]],**{'192.0.2.99':2000})})
  with self.assertRaises(E.Refused):self.plan()
 def test_union_needs_shortening_not_implicitly_repaired(self):
  self.f.runtime['peer'].remove('192.0.2.18');self.cap=J.join(self.f.native,self.f.native,self.f.runtime,self.f.runtime,self.f.clock,self.f.clock,4,4)
  with self.assertRaises(D.Refused):self.plan()
 def test_foreign_policy_change(self):
  next(r['rule'] for r in self.f.doc['nftables'] if 'rule' in r and 'comment' in r['rule'])['comment']='changed'
  with self.assertRaises(U.Refused):self.plan()
 def test_wrong_native_end(self):
  self.state['ends'][S.NAMES[0]]['192.0.2.18']+=100
  with self.assertRaises(E.Refused):self.plan()
if __name__=='__main__':unittest.main()
