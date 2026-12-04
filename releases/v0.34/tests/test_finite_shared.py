"""Shared reference preservation and compatible recovery; no live authority."""
import copy,importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
def load(name):
 s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/('f2b-finite-'+name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
M=load('shared');J=load('source');P=load('pair')
def fixture():
 rows=[{'table':dict(family='inet',name=M.TABLE,handle=1)}];handle=2
 for version,name in ((4,M.NAMES[0]),(6,M.NAMES[1])):
  rows.append({'set':dict(family='inet',table=M.TABLE,name=name,type='ipv4_addr' if version==4 else 'ipv6_addr',handle=handle,flags=['interval','timeout'],timeout=M.DAYS7,**{'auto-merge':True},elem=[])});handle+=1
 for chain,hook in (('f2b-input','input'),('f2b-forward','forward')):
  rows.append({'chain':dict(family='inet',table=M.TABLE,name=chain,type='filter',hook=hook,prio=-1,handle=handle)});handle+=1
  for version,name in ((4,M.NAMES[0]),(6,M.NAMES[1])):
   rows.append({'rule':dict(family='inet',table=M.TABLE,chain=chain,expr=M.shape(version,chain),handle=handle)});handle+=1
   rows.append({'rule':dict(family='inet',table=M.TABLE,chain=chain,
       expr=[{'match':dict(left={'meta':{'key':'nfproto'}},op='==',right='ipv'+str(version))},{'accept':None}],
       handle=handle,comment='foreign-'+str(version))});handle+=1
 before={'nftables':rows}
 for r in rows:
  if 'set' in r:r['set']['elem']=['192.0.2.18' if r['set']['name']==M.NAMES[0] else '2001:db8::18']
 stopped=copy.deepcopy(before)
 for r in stopped['nftables']:
  if 'set' in r:r['set']['elem']=[]
 stopped=copy.deepcopy(stopped);stopped['nftables']=[r for r in stopped['nftables'] if not ('rule' in r and r['rule']['chain']=='f2b-input' and M.refs(r['rule']['expr']))]
 source=dict(schema=1,history_sha256='a'*64,tickets=[dict(jail='manualblock',ip=ip,start=900,duration=duration,end=900+duration,count=1,data_sha256='b'*64) for ip,duration in [('192.0.2.18',1100),('2001:db8::18',2100)]])
 return before,stopped,source

def apply(doc,transaction):
 d=copy.deepcopy(doc);rows=d['nftables'];handle=max(v.get('handle',0) for r in rows for v in r.values())+1
 for c in transaction['nftables']:
  verb,content=next(iter(c.items()));kind,value=next(iter(content.items()));v=copy.deepcopy(value)
  if verb=='delete':
   key='handle' if kind=='rule' else 'name';found=[r for r in rows if kind in r and r[kind].get(key)==v[key] and r[kind].get('table')==v['table']];assert len(found)==1;rows.remove(found[0])
  elif kind=='element':next(r['set'] for r in rows if 'set' in r and r['set']['name']==v['name']).setdefault('elem',[]).extend(v['elem'])
  else:
   anchor=v.pop('handle',None);v['handle']=handle;handle+=1;row={kind:v}
   if verb=='insert':
    index=next(i for i,r in enumerate(rows) if 'rule' in r and r['rule']['handle']==anchor);rows.insert(index,row)
   else:rows.append(row)
 return d

class SharedTests(unittest.TestCase):
 def setUp(self):self.before,self.stopped,self.source=fixture()
 def plan(self,**kw):
  opts=dict(source_module=J,source_digest=M.digest(self.source),current_source_digest=M.digest(self.source),generation=17,captured_generation=17);opts.update(kw);return M.plan(self.before,self.stopped,self.source,1000,**opts)
 def converted(self):return apply(self.stopped,self.plan()['transaction'])
 def test_forward_original_ends_and_foreign_anchor_order(self):
  p=self.plan();d=apply(self.stopped,p['transaction']);M.verify_converted_layout(self.before,d,'converted');self.assertEqual(p['ends'][M.NAMES[0]],{'192.0.2.18':2000});self.assertFalse(p['execution_authorized']);self.assertFalse(p['target_activation_authorized'])
 def test_recovery_keeps_finite_singletons_original_ends_and_order(self):
  converted=self.converted();self.stopped=converted;p=self.plan(mode='recovery');d=apply(converted,p['transaction']);M.verify_converted_layout(self.before,d,'recovery');self.assertEqual(p['ends'][M.NAMES[1]]['2001:db8::18'],3000);self.assertFalse(p['old_writer_restart_authorized'])
 def test_pair_still_refuses_forward_scope(self):
  with self.assertRaises(P.Refused):P.scope(self.converted(),'native',4)
 def test_forward_accept_before_ipv6_drop_refuses_before_planning(self):
  rule=next(r['rule'] for r in self.before['nftables'] if 'rule' in r and
            r['rule']['chain']=='f2b-forward' and r['rule'].get('comment')=='foreign-4')
  rule['expr']=[{'accept':None}]
  before=copy.deepcopy((self.before,self.stopped))
  with self.assertRaisesRegex(M.Refused,rf'IPv6 .*f2b-forward: preceding rule handle {rule["handle"]}'):
   self.plan()
  self.assertEqual(before,(self.before,self.stopped))
 def test_unknown_predecessor_refuses(self):
  rule=next(r['rule'] for r in self.before['nftables'] if 'rule' in r and
            r['rule'].get('comment')=='foreign-4')
  rule['expr']=[{'jump':{'target':'unreviewed'}}]
  with self.assertRaisesRegex(M.Refused,'IPv6 .*f2b-input'):
   self.plan()
 def test_unknown_original_member_refuses_before_deletion(self):
  next(r['set'] for r in self.before['nftables'] if 'set' in r)['elem'].append('192.0.2.99')
  with self.assertRaises(M.Refused):self.plan()
 def test_merged_prefix_refuses_no_inferred_native_members(self):
  next(r['set'] for r in self.before['nftables'] if 'set' in r)['elem']=[{'prefix':{'addr':'192.0.2.18','len':31}}]
  with self.assertRaises(M.Refused):self.plan()
 def test_canonical_singleton_prefix_is_accepted(self):
  next(r['set'] for r in self.before['nftables'] if 'set' in r)['elem']=[{'prefix':{'addr':'192.0.2.18','len':32}}];self.plan()
 def test_changed_generation_refuses(self):
  with self.assertRaises(M.Refused):self.plan(generation=18)
 def test_changed_native_source_refuses(self):
  with self.assertRaises(M.Refused):self.plan(current_source_digest='c'*64)
 def test_mutation_is_not_performed_on_inputs(self):
  before=copy.deepcopy((self.before,self.stopped,self.source));self.plan();self.assertEqual(before,(self.before,self.stopped,self.source))
 def test_missing_shared_forward_reference_refuses(self):
  self.stopped['nftables']=[r for r in self.stopped['nftables'] if not ('rule' in r and M.refs(r['rule']['expr']))]
  with self.assertRaises(M.Refused):self.plan()
 def test_extra_reference_or_port_change_refuses(self):
  for extra in (False,True):
   self.setUp();r=next(r['rule'] for r in self.stopped['nftables'] if 'rule' in r and M.refs(r['rule']['expr']))
   if extra:v=copy.deepcopy(r);v['handle']=999;self.stopped['nftables'].append({'rule':v})
   else:r['expr'][1]['match']['right']=80
   with self.assertRaises(M.Refused):self.plan()
 def test_foreign_rule_handle_change_refuses(self):
  next(r['rule'] for r in self.stopped['nftables'] if 'rule' in r and 'comment' in r['rule'])['handle']=555
  with self.assertRaises(M.Refused):self.plan()
 def test_unobserved_flush_refuses(self):
  next(r['set'] for r in self.stopped['nftables'] if 'set' in r)['elem']=['192.0.2.18']
  with self.assertRaises(M.Refused):self.plan()
 def test_changed_legacy_definition_refuses(self):
  next(r['set'] for r in self.stopped['nftables'] if 'set' in r)['timeout']=M.DAYS30
  with self.assertRaises(M.Refused):self.plan()
 def test_permanent_source_refuses_no_coercion(self):
  self.source['tickets'][0]['duration']=-1
  with self.assertRaises(J.Refused):self.plan()
 def test_expired_source_not_renewed(self):
  self.source['tickets'][0].update(duration=50,end=950);self.assertEqual(self.plan()['ends'][M.NAMES[0]],{})
 def test_recovery_foreign_order_drift_refuses(self):
  d=self.converted();rules=[i for i,r in enumerate(d['nftables']) if 'rule' in r and r['rule']['chain']=='f2b-forward'];d['nftables'][rules[0]],d['nftables'][rules[1]]=d['nftables'][rules[1]],d['nftables'][rules[0]];self.stopped=d
  with self.assertRaises(M.Refused):self.plan(mode='recovery')
if __name__=='__main__':unittest.main()
