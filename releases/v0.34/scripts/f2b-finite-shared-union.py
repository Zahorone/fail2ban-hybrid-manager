"""Pure explicit native-shared/Docker union scope and finite reconciliation.

No IO or execution. Fresh complete runtime membership selects original SQLite
ends. Only membership from a prior verified source receipt may be removed.
"""
import copy

CONTRACT = 'private-shared-native-and-docker-forward-tcp443-v1'
TABLE = 'docker-block'
NAMES = ('docker-banned-ipv4', 'docker-banned-ipv6')


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def native_document(document):
    """Projection is usable only after independent complete enrollment equality."""
    out = copy.deepcopy(document)
    out['nftables'] = [row for row in out['nftables'] if not any(
        type(value) is dict and value.get('family') == 'inet' and
        (value.get('table') == TABLE or kind == 'table' and value.get('name') == TABLE)
        for kind, value in row.items())]
    return out


def docker_shape(version, name):
    return [dict(match=dict(op='==', left=dict(meta=dict(key='l4proto')), right=6)),
            dict(match=dict(op='==', left=dict(payload=dict(protocol='tcp', field='dport')), right=443)),
            dict(match=dict(op='==', left=dict(payload=dict(protocol='ip6' if version == 6 else 'ip', field='saddr')), right='@'+name)),
            dict(drop=None)]


def enroll(document, *, shared, base, profile):
    profile.enroll(native_document(document), shared=shared)
    for version, name in ((4, NAMES[0]), (6, NAMES[1])):
        scope = base.scope(document, 'docker', version)
        need(len(scope['rules']) == 1 and len(scope['chains']) == 1, 'One explicit Docker family reference')
        rule = scope['rules'][0]; chain = scope['chains'][0]
        expr = copy.deepcopy(rule['expr'])
        # nft may omit the redundant meta l4proto selector: the exact tcp
        # dport443 payload/source/drop suffix already enforces the same scope.
        if expr == docker_shape(version, name)[1:]:
            expr.insert(0, docker_shape(version, name)[0])
        need(type(expr) is list and expr and expr[0].get('match', {}).get('right') in (6, 'tcp'),
             'Explicit Docker TCP selector')
        expr[0]['match']['right'] = 6
        need(rule['chain'] == 'docker-forward' and expr == docker_shape(version, name) and
             chain['name'] == 'docker-forward' and chain['type'] == 'filter' and
             chain['hook'] == 'forward' and chain['prio'] == 0,
             'Explicit private Docker FORWARD TCP443 scope only')
    layout = copy.deepcopy(document)
    selected = {('inet', shared.TABLE, name) for name in shared.NAMES} | {('inet', TABLE, name) for name in NAMES}
    for row in layout['nftables']:
        if 'metainfo' in row:
            row['metainfo'] = {}
        item = row.get('set')
        if item is not None and tuple(item.get(k) for k in ('family', 'table', 'name')) in selected:
            item.pop('elem', None)
    return dict(contract=CONTRACT, layout=layout)


def project(document, binding, *, shared, base, profile):
    need(enroll(document, shared=shared, base=base, profile=profile) == binding,
         'Complete four-target enrollment/foreign policy remains exact')
    return native_document(document)


def desired(capsule):
    return {name: copy.deepcopy(capsule['absolute_ends']['inet'+str(version)]['docker_union'])
            for version, name in ((4, NAMES[0]), (6, NAMES[1]))}


def reconcile(document, previous, capsule, native, runtime, clock, generation, binding, *,
              join, shared, base, profile, expiry, pending):
    need(type(pending) is bool and not pending and type(generation) is int and generation >= 0,
         'Typed current generation without uncertainty')
    project(document, binding, shared=shared, base=base, profile=profile)
    need(join.join(native, native, runtime, runtime, capsule['captured_clock'],
                   capsule['observed_clock'], capsule['generation'], capsule['generation']) == capsule,
         'Complete source capsule exactly reconstructed')
    observed = capsule['observed_clock']
    need(generation == capsule['generation'] and type(clock) is dict and set(clock) == set(observed) and
         clock['boot'] == observed['boot'] and clock['time_namespace'] == observed['time_namespace'] and
         all(type(clock[k]) is int and clock[k] >= 0 for k in ('wall_ns', 'boottime_ns', 'time_namespace')),
         'Original source generation/clock domain')
    elapsed = clock['boottime_ns'] - observed['boottime_ns']
    need(0 <= elapsed and clock['boottime_ns'] <= capsule['valid_until_boottime_ns'] and
         abs(clock['wall_ns'] - observed['wall_ns'] - elapsed) <= 1_000_000_000,
         'Fresh original ends; no stale/stepped source')
    if previous is None:
        known = {name: {} for name in NAMES}
    else:
        need(type(previous) is dict and set(previous) == {'generation','binding','ends','native','runtime','capsule'} and
             previous['binding'] == binding and type(previous['generation']) is int and
             previous['generation'] in (previous['capsule']['generation'], previous['capsule']['generation']+1) and
             previous['generation'] <= generation, 'Prior completed union receipt and exact scope')
        old = previous['capsule']
        need(join.join(previous['native'], previous['native'], previous['runtime'], previous['runtime'],
                       old['captured_clock'], old['observed_clock'], old['generation'], old['generation']) == old and
             old['observed_clock']['boot'] == observed['boot'] and
             old['observed_clock']['time_namespace'] == observed['time_namespace'] and
             previous['ends'] == desired(old), 'Prior known membership comes from complete original source')
        known = previous['ends']
    now = clock['wall_ns']/1e9; wanted = desired(capsule); commands = []; removals = 0; expired = 0
    # This proxy changes only the typed element source, not native scope admission.
    docker = type('DockerTable', (), {'TABLE': TABLE})
    for version, name in ((4, NAMES[0]), (6, NAMES[1])):
        current, zero = expiry.known_members(document, name, version, known[name], now, shared=docker, base=base)
        if zero:
            raise expiry.ObservationPending('Known union zero-TTL sample requires fresh source/read')
        for ip, end in known[name].items():
            need(base.address(ip) == version and base.number(end) and end > 0, 'Original known union member')
            if end <= now:
                need(ip not in current, 'Expired union member still present; no guessed deletion')
            else:
                need(ip in current and abs(now+current[ip]-end) <= base.TOLERANCE,
                     'Previously verified union member/end lost')
        target = dict(family='inet', table=TABLE, name=name)
        for ip in sorted(set(known[name])-set(wanted[name])):
            if ip in current:
                commands.append({'delete': {'element': dict(target, elem=[ip])}}); removals += 1
            else:
                need(known[name][ip] <= now, 'Only naturally expired known absence may retire')
                expired += 1
        for ip, end in sorted(wanted[name].items()):
            need(base.address(ip) == version and base.number(end) and 0 < end-now <= base.MAX_FINITE,
                 'Original remaining peer maximum, not a fresh duration')
            if ip in current and known[name][ip] == end:
                continue
            if ip in current:
                commands.append({'delete': {'element': dict(target, elem=[ip])}})
            ttl = int(end-now); need(ttl > 0, 'No subsecond/expired union renewal')
            commands.append({'add': {'element': dict(target, elem=[{'elem': dict(val=ip, timeout=ttl)}])}})
    return dict(transaction={'nftables': commands}, next_ends=wanted,
                verified_member_removals=removals, known_natural_expiries_retired=expired,
                expected_generation=generation, source_sha256=join.digest(capsule),
                one_atomic_batch_required=True, execution_authorized=False,
                installation_authorized=False, production_writer_exclusion_proven=False,
                release_acceptance=False)
