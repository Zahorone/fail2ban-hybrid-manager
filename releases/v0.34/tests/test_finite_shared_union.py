"""Complete original-source union decisions with independently enrolled scopes."""
import copy,importlib.util,unittest
from pathlib import Path
import test_finite_shared_callback as F
from test_finite_shared import M as S,J,P
ROOT=Path(__file__).resolve().parents[1]
def load(name):
 spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/('f2b-finite-'+name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
U=load('shared-union');E=load('shared-expiry');C=F.C
class UnionTests(unittest.TestCase):
 def setUp(self):
  f=F.CallbackTests();f.setUp();self.doc=f.doc;self.native_state=f.state
  rows=[{'table':dict(family='inet',name=U.TABLE,handle=100)},{'chain':dict(family='inet',table=U.TABLE,name='docker-forward',type='filter',hook='forward',prio=0,handle=101)}]
  for version,name,handle in ((4,U.NAMES[0],102),(6,U.NAMES[1],104)):
   rows += [{'set':dict(family='inet',table=U.TABLE,name=name,type='ipv4_addr' if version==4 else 'ipv6_addr',flags=['timeout'],timeout=P.DAYS30,handle=handle,elem=[])},{'rule':dict(family='inet',table=U.TABLE,chain='docker-forward',expr=U.docker_shape(version,name),handle=handle+1)}]
  self.doc['nftables']+=rows;self.binding=U.enroll(self.doc,shared=S,base=P,profile=C)
  self.native=dict(schema=1,history_sha256='a'*64,tickets=[])
  for jail,ip,end in [('manualblock','192.0.2.18',2000),('manualblock','2001:db8::18',2000),('peer','192.0.2.18',3000),('peer','2001:db8::18',4000),('peer','192.0.2.31',5000)]:self.native['tickets'].append(dict(jail=jail,ip=ip,start=900,duration=end-900,end=end,count=1,data_sha256='b'*64))
  self.runtime={'manualblock':['192.0.2.18','2001:db8::18'],'peer':['192.0.2.18','2001:db8::18','192.0.2.31']};self.clock=dict(boot='d1d519e8-437e-452c-99c9-ca5fec5ea9f2',time_namespace=1,wall_ns=1000*10**9,boottime_ns=300*10**9)
  old=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,3,3);self.previous=dict(generation=4,binding=self.binding,ends=U.desired(old),native=copy.deepcopy(self.native),runtime=copy.deepcopy(self.runtime),capsule=old)
  self.set_members(self.previous['ends'])
 def set_members(self,ends):
  now=self.clock['wall_ns']/1e9
  for name,ips in ends.items():next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==name)['elem']=[{'elem':dict(val=ip,expires=end-now)} for ip,end in ips.items()]
 def plan(self,previous='default',generation=4,clock=None,**extra):
  cap=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,generation,generation)
  return U.reconcile(self.doc,self.previous if previous=='default' else previous,cap,self.native,self.runtime,clock or self.clock,generation,self.binding,join=J,shared=S,base=P,profile=C,expiry=E,pending=extra.get('pending',False))
 def test_maximum_original_peer_end_idempotent(self):
  p=self.plan();self.assertEqual(p['transaction'],{'nftables':[]});self.assertEqual(p['next_ends'][U.NAMES[0]]['192.0.2.18'],3000);self.assertFalse(p['execution_authorized'])
 def test_removed_long_peer_shortens_to_original_manual_end(self):
  self.runtime['peer'].remove('192.0.2.18');p=self.plan();self.assertEqual(len(p['transaction']['nftables']),2);self.assertEqual(p['next_ends'][U.NAMES[0]]['192.0.2.18'],2000);self.assertEqual(p['transaction']['nftables'][1]['add']['element']['elem'][0]['elem']['timeout'],1000)
 def test_manual_expiry_keeps_peer_union(self):
  self.runtime['manualblock']=[];p=self.plan();self.assertEqual(p['transaction'],{'nftables':[]});self.assertIn('192.0.2.18',p['next_ends'][U.NAMES[0]])
 def test_last_known_active_member_explicit_removal(self):
  self.runtime['manualblock'].remove('192.0.2.18');self.runtime['peer'].remove('192.0.2.18');p=self.plan();self.assertEqual(p['verified_member_removals'],1);self.assertNotIn('192.0.2.18',p['next_ends'][U.NAMES[0]])
 def test_unknown_member_never_pruned(self):
  next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==U.NAMES[0])['elem'].append({'elem':dict(val='192.0.2.99',expires=10)})
  with self.assertRaises(E.Refused):self.plan()
 def test_no_previous_receipt_cannot_adopt_existing(self):
  with self.assertRaises(E.Refused):self.plan(previous=None)
 def test_empty_initial_targets_use_actual_source(self):
  self.set_members({name:{} for name in U.NAMES});p=self.plan(previous=None);self.assertEqual(len(p['transaction']['nftables']),3)
 def test_forged_previous_membership_refused(self):
  self.previous['ends'][U.NAMES[0]]['192.0.2.18']=3500
  with self.assertRaises(U.Refused):self.plan()
 def test_foreign_layout_change_refused(self):
  next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and 'comment' in r['rule'])['comment']='changed'
  with self.assertRaises(U.Refused):self.plan()
 def test_wrong_docker_port_refused(self):
  next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and r['rule']['table']==U.TABLE)['expr'][1]['match']['right']=80
  with self.assertRaises(U.Refused):self.plan()
 def test_pending_refuses_before_planning(self):
  with self.assertRaises(U.Refused):self.plan(pending=True)
 def test_stale_capsule_clock_refused(self):
  for clock in (dict(self.clock,boottime_ns=306*10**9,wall_ns=1006*10**9),dict(self.clock,wall_ns=1005*10**9)):
   with self.assertRaises(U.Refused):self.plan(clock=clock)
 def test_native_projection_requires_full_scope(self):
  d=U.project(self.doc,self.binding,shared=S,base=P,profile=C);C.validate(d,self.native_state,1000,shared=S,base=P);self.assertNotIn('docker-block',str(d))
 def test_original_native_contract_not_relaxed(self):
  with self.assertRaises(P.Refused):P.scope(self.doc,'native',4)
  with self.assertRaises(C.Refused):C.validate(self.doc,self.native_state,1000,shared=S,base=P)
 def test_natural_absence_known_from_previous_only(self):
  self.previous['runtime']['peer'].remove('192.0.2.18');old=self.previous['capsule'];old=J.join(self.previous['native'],self.previous['native'],self.previous['runtime'],self.previous['runtime'],old['captured_clock'],old['observed_clock'],3,3);self.previous['capsule']=old;self.previous['ends']=U.desired(old)
  self.clock=dict(self.clock,wall_ns=2100*10**9,boottime_ns=1400*10**9);self.runtime['manualblock']=[];self.runtime['peer'].remove('192.0.2.18');ends=copy.deepcopy(self.previous['ends']);ends[U.NAMES[0]].pop('192.0.2.18');self.set_members(ends);p=self.plan();self.assertEqual(p['known_natural_expiries_retired'],1);self.assertEqual(p['transaction'],{'nftables':[]})
 def test_inputs_remain_unchanged(self):
  snapshot=copy.deepcopy((self.doc,self.previous,self.native,self.runtime));self.plan();self.assertEqual(snapshot,(self.doc,self.previous,self.native,self.runtime))
 def test_generation_changed_after_capture_refused(self):
  cap=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,4,4)
  with self.assertRaises(U.Refused):U.reconcile(self.doc,self.previous,cap,self.native,self.runtime,self.clock,5,self.binding,join=J,shared=S,base=P,profile=C,expiry=E,pending=False)
 def test_source_changed_after_capsule_refused(self):
  cap=J.join(self.native,self.native,self.runtime,self.runtime,self.clock,self.clock,4,4);self.native['history_sha256']='c'*64
  with self.assertRaises(U.Refused):U.reconcile(self.doc,self.previous,cap,self.native,self.runtime,self.clock,4,self.binding,join=J,shared=S,base=P,profile=C,expiry=E,pending=False)
 def test_permanent_ticket_never_coerced(self):
  self.native['tickets'][0].update(duration=-1,end=899)
  with self.assertRaises(J.Refused):self.plan()
 def test_missing_live_known_member_refused(self):
  item=next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==U.NAMES[0]);item['elem']=[e for e in item['elem'] if e['elem']['val']!='192.0.2.18']
  with self.assertRaises(U.Refused):self.plan()
 def test_known_zero_union_sample_not_treated_absent(self):
  self.clock=dict(self.clock,wall_ns=2999500000000,boottime_ns=2299500000000);self.runtime['manualblock']=[];self.set_members(self.previous['ends'])
  item=next(r['set'] for r in self.doc['nftables'] if 'set' in r and r['set']['name']==U.NAMES[0]);next(e['elem'] for e in item['elem'] if e['elem']['val']=='192.0.2.18')['expires']=0
  with self.assertRaises(E.ObservationPending):self.plan()
 def implicit_docker(self):
  for row in self.doc['nftables']:
   if 'rule' in row and row['rule']['table']==U.TABLE:row['rule']['expr']=row['rule']['expr'][1:]
 def first_docker_rule(self):return next(r['rule'] for r in self.doc['nftables'] if 'rule' in r and r['rule']['table']==U.TABLE)
 def test_kernel_three_expression_tcp443_both_families(self):
  self.implicit_docker();snapshot=copy.deepcopy(self.doc);binding=U.enroll(self.doc,shared=S,base=P,profile=C);self.assertEqual(self.doc,snapshot);self.assertEqual(binding['layout']['nftables'][-1]['rule']['expr'],snapshot['nftables'][-1]['rule']['expr'])
 def test_kernel_form_first_source_plan(self):
  self.implicit_docker();self.set_members({name:{} for name in U.NAMES});self.binding=U.enroll(self.doc,shared=S,base=P,profile=C);p=self.plan(previous=None);self.assertEqual(len(p['transaction']['nftables']),3)
 def test_implicit_non443_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'][0]['match']['right']=80
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
 def test_implicit_udp_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'][0]['match']['left']['payload']['protocol']='udp'
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
 def test_implicit_accept_instead_drop_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'][-1]={'accept':None}
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
 def test_implicit_wrong_family_set_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'][1]['match']['right']='@docker-banned-ipv6'
  with self.assertRaises(P.Refused) as caught:U.enroll(self.doc,shared=S,base=P,profile=C)
  self.assertEqual(str(caught.exception),'Existing bounded enforcement references')
 def test_implicit_extra_expression_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'].append({'counter':{'packets':0,'bytes':0}})
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
 def test_implicit_missing_port_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'].pop(0)
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
 def test_implicit_inequality_refused(self):
  self.implicit_docker();self.first_docker_rule()['expr'][0]['match']['op']='!='
  with self.assertRaises(U.Refused):U.enroll(self.doc,shared=S,base=P,profile=C)
if __name__=='__main__':unittest.main()
