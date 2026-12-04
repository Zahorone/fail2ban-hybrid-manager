"""Pure known-expiry decisions for the private shared contract; no IO/install.

A missing known member is tolerable only after its recorded absolute end.
Checks never prune it. Only its selected unban callback consumes that receipt.
Unknown members, early loss and expired-but-present members remain refusals.
"""
import copy


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


class ObservationPending(Refused):
    """Typed known zero TTL is inconclusive; never treat it as absent."""


def known_members(document, name, version, known, now, *, shared, base):
    selected = [row['set'] for row in document['nftables'] if 'set' in row and
                (row['set'].get('family'), row['set'].get('table'), row['set'].get('name')) ==
                ('inet', shared.TABLE, name)]
    need(len(selected) == 1 and type(known) is dict, 'One typed known expiry source')
    seen = {}
    zero = False
    for raw in selected[0].get('elem', []):
        need(type(raw) is dict and set(raw) == {'elem'} and type(raw['elem']) is dict,
             'Typed singleton expiry member')
        elem = raw['elem']; ip = elem.get('val'); remaining = elem.get('expires')
        need(base.address(ip) == version and ip not in seen and base.number(remaining),
             'Canonical unique nonnegative expiry sample')
        seen[ip] = remaining
        need(ip in known, 'Unknown member cannot be pruned or adopted')
        if remaining == 0:
            end = known[ip]
            need(base.number(end) and end > 0 and abs(end - now) <= 1,
                 'Zero TTL requires known end within one-second boundary')
            zero = True
    return seen, zero


def view(document, state, now, *, shared, base, profile):
    need(type(state) is dict and set(state) == {'generation', 'ends', 'binding'} and
         type(state['generation']) is int and state['generation'] >= 0 and base.number(now),
         'Typed known-expiry state and clock')
    need(profile.enroll(document, shared=shared) == state['binding'], 'Exact shared layout at expiry')
    need(type(state['ends']) is dict and set(state['ends']) == set(shared.NAMES), 'Complete known memberships')
    current_by_name = {}
    zero_seen = False
    for version, name in ((4, shared.NAMES[0]), (6, shared.NAMES[1])):
        members, zero = known_members(document, name, version, state['ends'][name], now,
                                      shared=shared, base=base)
        current_by_name[name] = members
        zero_seen = zero_seen or zero
    if zero_seen:
        raise ObservationPending('Known zero-TTL sample requires fresh observation')
    active = copy.deepcopy(state)
    due = {name: {} for name in shared.NAMES}
    for version, name in ((4, shared.NAMES[0]), (6, shared.NAMES[1])):
        known = state['ends'][name]
        current = current_by_name[name]
        need(type(known) is dict and set(current) <= set(known), 'Unknown member cannot be pruned or adopted')
        for ip, end in known.items():
            need(base.address(ip) == version and base.number(end) and end > 0, 'Original finite end and singleton')
            if end <= now:
                need(ip not in current, 'Due member still present; no forced expiry deletion')
                due[name][ip] = end
                active['ends'][name].pop(ip)
            else:
                need(ip in current and end - now <= base.MAX_FINITE and
                     abs(now + current[ip] - end) <= base.TOLERANCE,
                     'Unexpired original member missing or wrong end')
    profile.validate(document, active, now, shared=shared, base=base)
    return dict(active=active, due=due)


def plan(document, state, operation, ip, chosen_end, now, *, shared, base,
         profile, captured_generation, pending):
    need(type(pending) is bool and not pending and type(captured_generation) is int and
         captured_generation == state.get('generation'), 'Original generation and no pending uncertainty')
    observed = view(document, state, now, shared=shared, base=base, profile=profile)
    name = shared.NAMES[base.address(ip) == 6]
    if operation == 'unban' and ip in observed['due'][name]:
        need(chosen_end is None, 'Expiry cannot choose a new lifetime')
        next_ends = copy.deepcopy(state['ends'])
        original_end = next_ends[name].pop(ip)
        return dict(transaction={'nftables': []}, next_ends=next_ends,
                    expected_generation=state['generation'], operation='unban', ip=ip,
                    original_end=original_end, natural_expiry=True,
                    kernel_already_absent=True, execution_authorized=False,
                    installation_authorized=False, release_acceptance=False)
    # Ordinary selected effects preserve every other queued expiry receipt.
    result = profile.plan(document, observed['active'], operation, ip, chosen_end, now,
                          shared=shared, base=base, captured_generation=captured_generation,
                          pending=pending)
    for target, members in observed['due'].items():
        for member, end in members.items():
            need(not (operation == 'ban' and member == ip and target == name),
                 'Expired receipt requires its unban completion before reban')
            result['next_ends'][target][member] = end
    result['natural_expiry'] = False
    return result
