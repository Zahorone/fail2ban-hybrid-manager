"""Pure explicit shared-native callback contract; no IO, execution or install.

This separate prototype does not relax the ordinary INPUT-only pair adapter.
Only prepared two-set INPUT TCP / FORWARD TCP443 scopes are enrolled. Complete
lifecycle, natural expiry, persistence and production ingress are unqualified.
"""
import copy
import hashlib
import json
import math
import shlex
from pathlib import PurePosixPath

CONTRACT = 'private-shared-native-input-tcp-forward-tcp443-v1'


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(value):
    return hashlib.sha256((json.dumps(value,sort_keys=True,separators=(',', ':'),allow_nan=False)+'\n').encode()).hexdigest()


def enroll(document, *, shared):
    shared.require_reachable(document, 'converted')
    return dict(contract=CONTRACT, layout=shared.layout(document))


def validate(document, state, now, *, shared, base):
    need(type(state) is dict and set(state) == {'generation', 'ends', 'binding'} and
         type(state['generation']) is int and state['generation'] >= 0 and base.number(now),
         'Typed explicit shared state')
    need(enroll(document,shared=shared) == state['binding'], 'Exact enrolled shared and foreign layout')
    need(type(state['ends']) is dict and set(state['ends']) == set(shared.NAMES), 'Two complete original target memberships')
    for version, name in ((4,shared.NAMES[0]),(6,shared.NAMES[1])):
        known=state['ends'][name]; current=base.members(document,'native',version)
        need(type(known) is dict and set(known) == set(current), 'No unknown shared member adoption/removal')
        for ip,end in known.items():
            need(base.address(ip)==version and base.number(end) and 0 < end-now <= base.MAX_FINITE and
                 abs(now+current[ip]-end)<=base.TOLERANCE, 'Original shared finite end; no implicit repair/expiry adoption')
    return True


def plan(document, state, operation, ip, chosen_end, now, *, shared, base,
         captured_generation, pending):
    need(type(pending) is bool and not pending and type(captured_generation) is int and
         captured_generation == state.get('generation'), 'Shared original generation and no uncertainty')
    validate(document,state,now,shared=shared,base=base)
    version=base.address(ip); name=shared.NAMES[version==6]; known=state['ends'][name]
    need(operation in ('ban','unban'), 'Only selected shared native element effects')
    commands=[]; next_ends=copy.deepcopy(state['ends'])
    target=dict(family='inet',table=shared.TABLE,name=name)
    if operation=='ban':
        need(base.number(chosen_end) and 0 < chosen_end-now <= base.MAX_FINITE,
             'Original restored/fresh finite callback end')
        if ip in known:
            need(known[ip] == chosen_end, 'No shared refresh/reban lifetime rewrite')
        else:
            ttl=math.floor(chosen_end-now);need(ttl>0,'No subsecond renewal')
            commands.append({'add':{'element':dict(target,elem=[{'elem':dict(val=ip,timeout=ttl)}])}})
            next_ends[name][ip]=chosen_end
    else:
        need(chosen_end is None, 'Unban cannot choose a lifetime')
        if ip in known:
            commands.append({'delete':{'element':dict(target,elem=[ip])}})
            next_ends[name].pop(ip)
    return dict(transaction={'nftables':commands}, next_ends=next_ends,
                expected_generation=state['generation'], contract=CONTRACT,
                binding_sha256=digest(state['binding']), operation=operation, ip=ip,
                original_end=chosen_end, one_atomic_batch_required=True,
                execution_authorized=False, installation_authorized=False,
                production_writer_exclusion_proven=False, release_acceptance=False)


def render(root, *, base):
    base.render_pair(root)  # Reuse exact literal-root validation, never its scope.
    prefix='exec '+shlex.join(['/usr/bin/python3','-I','-B',str(PurePosixPath(root)/'shared-native-callback.py')])
    callbacks=dict(actionstart='',actioncheck=prefix+' check',
        actionban=prefix+' ban <ip> <bantime> <time> <restored>',
        actionunban=prefix+' unban <ip> <time>',
        actionflush=prefix+' refuse-lifecycle',actionstop=prefix+' refuse-lifecycle',
        actionrepair=prefix+' refuse-repair')
    return dict(contract=CONTRACT,action_name='f2b-shared-native-v1',callbacks=callbacks,
        definition='[Definition]\n'+'\n'.join(k+' = '+v for k,v in callbacks.items())+'\n[Init]\ntimeout = 15\n',
        jail_policy=base.jail_policy(), lifecycle_implemented=False,
        natural_expiry_qualified=False, qualified_persistence_integrated=False,
        installation_authorized=False, release_acceptance=False)
