"""Selected TCP/native and Docker original-end adapter/refusal contracts."""
import copy
import importlib.util
from pathlib import Path
import shlex
import unittest

SPEC=importlib.util.spec_from_file_location('pair',Path(__file__).resolve().parents[1]/'scripts/f2b-finite-pair.py')
M=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(M)


def fixture(version=4, role='native', ips=None):
    f,t,n=M.target(role,version)
    chain='f2b-input' if role=='native' else 'container-filter'
    expr=M.rule_shape(version,n) if role=='native' else [dict(match=dict(op='==',left=dict(payload=dict(protocol='ip6' if version==6 else 'ip',field='saddr')),right='@'+n)),dict(drop=None)]
    return {'nftables':[{'metainfo':{'json_schema_version':1}},
        {'table':dict(family=f,name=t,handle=1)},
        {'chain':dict(family=f,table=t,name=chain,type='filter',hook='input' if role=='native' else 'forward',prio=-1,handle=2)},
        {'set':dict(family=f,table=t,name=n,type='ipv4_addr' if version==4 else 'ipv6_addr',flags=['timeout'],timeout=M.DAYS30,handle=3,elem=[{'elem':dict(val=ip,expires=end-1000)} for ip,end in (ips or {}).items()])},
        {'rule':dict(family=f,table=t,chain=chain,handle=4,expr=expr)},
        {'rule':dict(family=f,table=t,chain=chain,handle=5,expr=[dict(accept=None)],comment='foreign')}]}


class PairTests(unittest.TestCase):
    def setUp(self):
        self.now=1000;self.ip='192.0.2.18'
        self.original={'schema':1,'history_sha256':'a'*64,'tickets':[dict(jail='manualblock',ip=self.ip,start=900,duration=M.MAX_FINITE,end=900+M.MAX_FINITE,count=1,data_sha256='b'*64)]}

    def chosen(self):return M.select_ticket(self.ip,M.DAYS30,999,1,self.original,self.now)

    def plan(self,doc=None,role='native',op='ban',ip=None,end=2000,known=None,**changes):
        ip=ip or self.ip;doc=doc or fixture(M.address(ip),role,known)
        kw=dict(frozen_scope=M.scope(doc,role,M.address(ip)),generation=17,captured_generation=17,pending=False)
        kw.update(changes)
        return M.plan(doc,role,op,ip,end,known or {},self.now,**kw)

    def test_restored_keeps_original_annual_end_not_callback_time_plus_policy(self):
        t=self.chosen();self.assertEqual(t['end'],900+M.MAX_FINITE);self.assertEqual(t['source'],'ORIGINAL_NATIVE_ROW');self.assertNotEqual(t['end'],self.now+M.DAYS30)

    def test_new_30d_uses_ticket_time_not_execution_time(self):
        t=M.select_ticket(self.ip,M.DAYS30,995,0,None,self.now);self.assertEqual(t['end'],995+M.DAYS30)

    def test_fractional_fresh_timestamp_matches_native_int_round(self):
        for started, expected in ((995.314,995),(995.517,996),(994.5,994),(995.5,996)):
            for ip in (self.ip,'2001:db8::18'):
                with self.subTest(started=started,ip=ip):
                    t=M.select_ticket(ip,M.DAYS30,started,0,None,self.now)
                    self.assertEqual(t['start'],expected);self.assertEqual(t['end'],expected+M.DAYS30)
                    self.assertEqual(t['callback_start'],started)
                    self.assertEqual(t['timestamp_encoding'],'FAIL2BAN_INT_ROUND_SECONDS')

    def test_rounding_cannot_resurrect_expired_native_end(self):
        with self.assertRaises(M.Refused):M.select_ticket(self.ip,M.DAYS30,995.4,0,None,995+M.DAYS30+.2)

    def test_fresh_other_policy_or_untrusted_snapshot_refused(self):
        for duration,original in ((M.MAX_FINITE,None),(M.DAYS30,self.original),(-1,None)):
            with self.subTest(duration=duration),self.assertRaises(M.Refused):M.select_ticket(self.ip,duration,995,0,original,self.now)

    def test_missing_wrong_jail_duplicate_and_changed_original_refuse(self):
        for kind in ('missing','jail','duplicate','end','permanent'):
            source=copy.deepcopy(self.original)
            if kind=='missing':source=None
            elif kind=='jail':source['tickets'][0]['jail']='peer'
            elif kind=='duplicate':source['tickets']*=2
            elif kind=='end':source['tickets'][0]['end']+=1
            else:source['tickets'][0]['duration']=-1
            with self.subTest(kind=kind),self.assertRaises(M.Refused):M.select_ticket(self.ip,M.DAYS30,999,1,source,self.now)

    def test_future_expired_and_bool_metadata_refuse(self):
        for args in ((self.ip,M.DAYS30,1002,0,None,1000),(self.ip,M.DAYS30,0,0,None,M.DAYS30+1),(self.ip,True,999,0,None,1000),(self.ip,M.DAYS30,999,True,None,1000)):
            with self.subTest(args=args),self.assertRaises(M.Refused):M.select_ticket(*args)

    def test_both_families_tcp_scope_and_remaining_ttl(self):
        for ip in (self.ip,'2001:db8::18'):
            doc=fixture(M.address(ip));before=copy.deepcopy(doc);p=self.plan(doc=doc,ip=ip,end=2000)
            self.assertEqual(p['transaction']['nftables'][0]['add']['element']['elem'][0]['elem']['timeout'],1000);self.assertEqual(doc,before)
            self.assertFalse(p['execution_authorized']);self.assertTrue(p['requires_durable_admission'])

    def test_tcp_string_set_and_number_normalizations(self):
        for right in (6,'tcp',{'set':['tcp']}):
            doc=fixture();doc['nftables'][4]['rule']['expr'][0]['match']['right']=right
            self.assertTrue(self.plan(doc=doc)['transaction']['nftables'])

    def test_udp_all_protocol_and_forward_broadening_refuse(self):
        for kind in ('udp','all','forward','second-reference'):
            doc=fixture()
            if kind=='udp':doc['nftables'][4]['rule']['expr'][0]['match']['right']=17
            elif kind=='all':doc['nftables'][4]['rule']['expr'].pop(0)
            elif kind=='forward':doc['nftables'][2]['chain']['hook']='forward'
            else:doc['nftables'].append(copy.deepcopy(doc['nftables'][4]))
            with self.subTest(kind=kind),self.assertRaises(M.Refused):self.plan(doc=doc)

    def test_legacy_automerge_or_default7d_refuse_without_conversion(self):
        for field,value in (('flags',['interval','timeout']),('auto-merge',True),('timeout',604800)):
            doc=fixture();doc['nftables'][3]['set'][field]=value
            with self.subTest(field=field),self.assertRaises(M.Refused):self.plan(doc=doc)

    def test_stale_generation_pending_and_wrong_binding_refuse(self):
        for change in ({'generation':18},{'generation':True},{'pending':True},{'binding':'0'*64}):
            with self.subTest(change=change),self.assertRaises(M.Refused):self.plan(**change)

    def test_changed_rule_handle_or_foreign_scope_refuses(self):
        doc=fixture();frozen=M.scope(doc,'native',4);doc['nftables'][4]['rule']['handle']=44
        with self.assertRaises(M.Refused):self.plan(doc=doc,frozen_scope=frozen)

    def test_unknown_member_or_bad_original_expiry_refuse_no_auto_repair(self):
        doc=fixture(ips={self.ip:2000})
        for known in ({},{self.ip:2100}):
            with self.subTest(known=known),self.assertRaises(M.Refused):self.plan(doc=doc,known=known)

    def test_existing_native_same_end_is_noop_and_does_not_refresh(self):
        p=self.plan(known={self.ip:2000});self.assertEqual(p['transaction'],{'nftables':[]})
        with self.assertRaises(M.Refused):self.plan(known={self.ip:2000},end=2100)

    def test_docker_shorter_manual_ticket_keeps_longer_peer_end(self):
        p=self.plan(role='docker',known={self.ip:3000},end=2000);self.assertEqual(p['canonical_end'],3000);self.assertEqual(p['transaction'],{'nftables':[]})

    def test_docker_longer_ticket_uses_one_delete_add_batch(self):
        p=self.plan(role='docker',known={self.ip:2000},end=3000);self.assertEqual(len(p['transaction']['nftables']),2);self.assertIn('delete',p['transaction']['nftables'][0]);self.assertEqual(p['canonical_end'],3000)

    def test_docker_unban_defers_no_blind_shared_member_delete(self):
        p=self.plan(role='docker',op='unban',known={self.ip:3000},end=None);self.assertEqual(p['transaction'],{'nftables':[]});self.assertTrue(p['needs_independent_union_reconciliation'])

    def test_native_unban_removes_only_selected_known_member(self):
        peer='192.0.2.19';p=self.plan(op='unban',end=None,known={self.ip:3000,peer:4000});self.assertEqual(p['transaction']['nftables'][0]['delete']['element']['elem'],[self.ip])

    def test_expired_subsecond_and_cidr_refuse(self):
        for ip,end in ((self.ip,999),(self.ip,1000.5),('192.0.2.0/24',2000)):
            with self.subTest(ip=ip,end=end),self.assertRaises(M.Refused):self.plan(ip=ip,end=end)

    def test_planning_never_changes_foreign_rules_handles_or_input_document(self):
        doc=fixture(ips={'192.0.2.19':3000});before=copy.deepcopy(doc);p=self.plan(doc=doc,known={'192.0.2.19':3000});self.assertEqual(doc,before)
        self.assertEqual(set(p['transaction']['nftables'][0]),{'add'});self.assertIn('element',p['transaction']['nftables'][0]['add'])

    def test_generated_pair_names_and_metadata_have_no_caller_command(self):
        root="/tmp/profile space; $(touch NEVER) 'quote'";p=M.render_pair(root)
        self.assertEqual(set(p['actions']),{'nftables-allports','docker-sync-hook'})
        for name,action in p['actions'].items():
            cb=action['callbacks'];self.assertEqual(set(cb),set(M.METHODS));words=shlex.split(cb['actionban']);self.assertEqual(words[4],root+'/finite-pair-callback.py');self.assertEqual(words[-4:],['<ip>','<bantime>','<time>','<restored>']);self.assertTrue(cb['actionrepair'].endswith(' refuse-repair'));self.assertFalse(p['installation_authorized'])

    def test_generated_pair_root_interpolation_and_traversal_refuse(self):
        for root in ('/','//tmp/a','/tmp/a/../b','/tmp/<ip>','/tmp/%(name)s','/tmp/a\nnext'):
            with self.subTest(root=root),self.assertRaises(M.Refused):M.render_pair(root)

    def test_restore_cap_is_separate_from_fixed_new_policy(self):
        p=M.jail_policy()
        self.assertEqual(p['bantime'],str(M.DAYS30));self.assertEqual(p['bantime.maxtime'],str(M.MAX_FINITE))
        self.assertEqual(p['bantime.increment'],'true');self.assertEqual(p['bantime.multipliers'],'1')
        self.assertEqual(p['bantime.factor'],'1');self.assertEqual(p['bantime.rndtime'],'0')
        self.assertEqual(p['bantime.overalljails'],'false')
        self.assertEqual(M.render_pair('/tmp/fixed-profile')['jail_policy'],p)

    def test_policy_result_is_independent_data(self):
        first=M.jail_policy();first['bantime.maxtime']='-1'
        self.assertEqual(M.jail_policy()['bantime.maxtime'],str(M.MAX_FINITE))

    def test_finite_policy_preflight_preserves_active_end_without_start_grant(self):
        before=copy.deepcopy(self.original);p=M.preflight_policy(self.original,self.now)
        self.assertEqual(p['active_original_ends'],{self.ip:900+M.MAX_FINITE})
        self.assertEqual(p['required_jail_policy'],M.jail_policy());self.assertEqual(self.original,before)
        self.assertFalse(p['runtime_start_authorized']);self.assertFalse(p['permanent_coercion_authorized'])

    def test_permanent_unknown_or_over_cap_source_refuses_before_start(self):
        for duration in (-1,-2,M.MAX_FINITE+1):
            source=copy.deepcopy(self.original);source['tickets'][0].update(duration=duration,end=900+duration)
            with self.subTest(duration=duration),self.assertRaises(M.Refused):M.preflight_policy(source,self.now)

    def test_preflight_does_not_restart_expired_lifetime_and_refuses_future(self):
        p=M.preflight_policy(self.original,900+M.MAX_FINITE+1)
        self.assertEqual(p['active_original_ends'],{});self.assertEqual(p['expired_original_ips'],[self.ip])
        with self.assertRaises(M.Refused):M.preflight_policy(self.original,800)

if __name__=='__main__':unittest.main()
