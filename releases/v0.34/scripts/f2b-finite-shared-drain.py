"""Pure development planner for a coordinator-only prepared native member drain.

The caller supplies an independently witnessed original owner and a complete,
current native/runtime source. This module grants no execution, installation,
ordinary stop/restart, or deletion of Docker union membership.
"""
import copy

class Refused(ValueError):
    pass

def need(ok, message):
    if not ok:
        raise Refused(message)

def plan(document, state, receipt, capsule, native, runtime, clock, binding, *,
         union, join, shared, base, profile, expiry, pending):
    need(type(pending) is bool and not pending, 'No unresolved prior effect')
    observed = expiry.view(union.project(document, binding, shared=shared, base=base,
                                         profile=profile), state, clock['wall_ns']/1e9,
                           shared=shared, base=base, profile=profile)
    need(not any(observed['due'].values()), 'Drain requires all selected finite members still active')
    need(receipt is not None, 'Previously verified complete union receipt required')
    expected = {shared.NAMES[v == 6]: capsule['absolute_ends']['inet'+str(v)]['manualblock']
                for v in (4, 6)}
    need(state['ends'] == expected, 'Complete native membership and original ends match source')
    check = union.reconcile(document, receipt, capsule, native, runtime, clock,
                            state['generation'], binding, join=join, shared=shared,
                            base=base, profile=profile, expiry=expiry, pending=False)
    need(not check['transaction']['nftables'] and not check['known_natural_expiries_retired'],
         'Union must already agree; drain cannot repair or retire it')
    commands = []
    for name in shared.NAMES:
        for ip in sorted(state['ends'][name]):
            commands.append({'delete': {'element': dict(family='inet', table=shared.TABLE,
                                                        name=name, elem=[ip])}})
    return dict(transaction={'nftables': commands}, expected_generation=state['generation'],
                next_ends={name: {} for name in shared.NAMES},
                original_native_ends=copy.deepcopy(state['ends']),
                preserved_union_ends=copy.deepcopy(receipt['ends']),
                source_sha256=join.digest(capsule), binding_sha256=join.digest(binding),
                one_atomic_batch_required=True, intentional_native_protection_gap=True,
                ordinary_stop_or_restart_authorized=False, execution_authorized=False,
                installation_authorized=False, release_acceptance=False)
