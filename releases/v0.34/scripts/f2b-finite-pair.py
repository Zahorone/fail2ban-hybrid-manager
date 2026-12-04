#!/usr/bin/env python3
"""Pure selected manualblock/Docker callback adapter. No execution or install.

Planning inputs need independent source/peer/admission enrollment. A valid plan
is data, not permission to write. Legacy set conversion and lifecycle repair
are deliberately unsupported.
"""
import copy
import hashlib
import ipaddress
import json
import math
from pathlib import PurePosixPath
import re
import shlex

BINDING = '59e9a9e53ec67ded2c245d5b515f3253ae3637b2bd592643cd554240b61173a6'
DAYS30 = 2592000
MAX_FINITE = 31557600
TOLERANCE = 5
METHODS = ('actionstart', 'actioncheck', 'actionban', 'actionunban',
           'actionflush', 'actionstop', 'actionrepair')


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False) + '\n').encode()).hexdigest()


def address(value):
    need(type(value) is str, 'Text singleton address')
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise Refused('Canonical singleton address; CIDR unsupported') from exc
    need(str(parsed) == value, 'Canonical singleton address')
    return parsed.version


def number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def original_tickets(original):
    """Validate the bounded finite source before starting a selected target."""
    need(type(original) is dict and set(original) == {'schema', 'tickets', 'history_sha256'} and
         type(original['schema']) is int and original['schema'] == 1 and
         type(original['history_sha256']) is str and
         re.fullmatch('[a-f0-9]{64}', original['history_sha256']) and
         type(original['tickets']) is list and len(original['tickets']) <= 128,
         'Original finite source required; no restored timestamp fallback')
    rows = {}
    for t in original['tickets']:
        need(type(t) is dict and set(t) == {'jail', 'ip', 'start', 'duration', 'end', 'count', 'data_sha256'},
             'Exact original ticket fields')
        address(t['ip'])
        need(type(t['jail']) is str and re.fullmatch('[A-Za-z0-9_.:-]{1,128}', t['jail']) and
             all(type(t[k]) is int for k in ('start', 'duration', 'end', 'count')) and
             t['start'] >= 0 and 0 < t['duration'] <= MAX_FINITE and
             t['end'] == t['start'] + t['duration'] and t['count'] >= 1 and
             type(t['data_sha256']) is str and re.fullmatch('[a-f0-9]{64}', t['data_sha256']),
             'Original finite arithmetic/history; permanent migration is separate')
        key = (t['jail'], t['ip'])
        need(key not in rows, 'Unique original scoped ticket')
        rows[key] = t
    return rows


def select_ticket(ip, duration, started, restored, original, now):
    """Preserve closed original finite authority; fresh callbacks use ticket time."""
    address(ip)
    need(type(duration) is int and 0 < duration <= MAX_FINITE and
         number(started) and number(now) and type(restored) is int and restored in (0, 1),
         'Typed finite callback metadata')
    if not restored:
        need(original is None and duration == DAYS30 and started <= now + 1 and
             started + duration > now, 'Fresh selected policy and actual ticket timestamp')
        # Fail2Ban 1.1.0 persists timeofban as int(round(ticket.getTime())).
        # Match that canonical native end without discarding callback evidence.
        canonical_start = int(round(started))
        need(canonical_start <= now + 1 and canonical_start + duration > now,
             'Unexpired native quantized fresh timestamp')
        return dict(start=canonical_start, duration=duration, end=canonical_start + duration,
                    source='FRESH_ACTUAL_CALLBACK_TIMESTAMP', callback_start=started,
                    timestamp_encoding='FAIL2BAN_INT_ROUND_SECONDS')
    rows = original_tickets(original)
    t = rows.get(('manualblock', ip))
    need(t is not None and t['start'] <= now + 1 and t['end'] > now and
         duration <= t['duration'], 'Matching unexpired original manualblock ticket')
    return dict(start=t['start'], duration=t['duration'], end=t['end'],
                source='ORIGINAL_NATIVE_ROW')


def target(role, version):
    need(role in ('native', 'docker') and type(version) is int and version in (4, 6),
         'Fixed selected role/family')
    return ('inet', 'fail2ban-filter', 'f2b-manualblock' + ('-v6' if version == 6 else '')) if role == 'native' else (
        'inet', 'docker-block', 'docker-banned-ipv' + str(version))


def referenced(value, name):
    if type(value) is str:
        return value == '@' + name
    if type(value) is list:
        return any(referenced(v, name) for v in value)
    if type(value) is dict:
        return any(referenced(v, name) for v in value.values())
    return False


def rule_shape(version, name):
    return [dict(match=dict(op='==', left=dict(meta=dict(key='l4proto')), right=6)),
            dict(match=dict(op='==', left=dict(payload=dict(protocol='ip6' if version == 6 else 'ip', field='saddr')),
                            right='@' + name)), dict(drop=None)]


def scope(document, role, version):
    """Freeze existing references; native mapping permits INPUT/TCP only."""
    family, table, name = target(role, version)
    need(type(document) is dict and set(document) == {'nftables'} and type(document['nftables']) is list,
         'Typed kernel document')
    rows = document['nftables']
    selected = [r['set'] for r in rows if type(r) is dict and 'set' in r and
                tuple(r['set'].get(k) for k in ('family', 'table', 'name')) == (family, table, name)]
    need(len(selected) == 1, 'One exact existing target; no implicit creation/conversion')
    definition = copy.deepcopy(selected[0]);definition.pop('elem', None)
    need(definition.get('type') == ('ipv4_addr' if version == 4 else 'ipv6_addr') and
         definition.get('flags') == ['timeout'] and definition.get('timeout') == DAYS30 and
         not definition.get('auto-merge', False), 'Converted timed singleton target only')
    refs = [copy.deepcopy(r['rule']) for r in rows if 'rule' in r and referenced(r['rule'].get('expr'), name)]
    need(refs and all(r.get('family') == family and r.get('table') == table and
                     type(r.get('handle')) is int for r in refs), 'Existing bounded enforcement references')
    chains = []
    for chain in sorted({r.get('chain') for r in refs}):
        selected_chains = [r['chain'] for r in rows if 'chain' in r and
                           (r['chain'].get('family'), r['chain'].get('table'), r['chain'].get('name')) ==
                           (family, table, chain)]
        need(len(selected_chains) == 1, 'One existing referenced chain')
        chains.append(copy.deepcopy(selected_chains[0]))
    if role == 'native':
        need(len(refs) == 1 and refs[0].get('chain') == 'f2b-input' and len(chains) == 1 and
             chains[0].get('type') == 'filter' and chains[0].get('hook') == 'input' and
             chains[0].get('prio') == -1, 'Original INPUT hook; no implicit FORWARD expansion')
        expr = copy.deepcopy(refs[0].get('expr'))
        need(type(expr) is list and len(expr) == 3, 'Exact TCP/source/drop scope')
        match = expr[0].get('match', {})
        right = match.get('right')
        need(type(right) is int and right == 6 or type(right) is str and right == 'tcp' or
             type(right) is dict and right == {'set': ['tcp']}, 'TCP only; UDP/all-protocol expansion refused')
        expr[0]['match']['right'] = 6
        need(expr == rule_shape(version, name), 'Original family/source/drop selectors')
    return dict(target=[family, table, name], definition=definition, rules=refs, chains=chains)


def members(document, role, version):
    f, t, n = target(role, version)
    selected = [r['set'] for r in document['nftables'] if 'set' in r and
                tuple(r['set'].get(k) for k in ('family', 'table', 'name')) == (f, t, n)]
    need(len(selected) == 1, 'One exact member source')
    result = {}
    for item in selected[0].get('elem', []):
        need(type(item) is dict and set(item) == {'elem'} and type(item['elem']) is dict,
             'Typed singleton element')
        element = item['elem'];ip = element.get('val');expires = element.get('expires')
        need(address(ip) == version and ip not in result and number(expires) and expires > 0,
             'Canonical unique finite member')
        result[ip] = expires
    return result


def plan(document, role, operation, ip, chosen_end, known_ends, now, *,
         frozen_scope, generation, captured_generation, pending, binding=BINDING):
    """Only selected element effects. Admission and evidence are caller duties."""
    version = address(ip)
    need(binding == BINDING and type(generation) is int and generation >= 0 and
         type(captured_generation) is int and generation == captured_generation and
         type(pending) is bool and not pending and number(now), 'Enrolled binding, fresh generation and no uncertainty')
    need(operation in ('ban', 'unban') and scope(document, role, version) == frozen_scope,
         'Exact frozen selected scope and supported element operation')
    current = members(document, role, version)
    need(type(known_ends) is dict and set(current) == set(known_ends),
         'Complete independently verified previous membership; no unknown adoption/pruning')
    for member_ip, end in known_ends.items():
        need(address(member_ip) == version and number(end) and 0 < end - now <= MAX_FINITE and
             abs(now + current[member_ip] - end) <= TOLERANCE, 'Original finite kernel end disagrees; no automatic repair')
    family, table, name = target(role, version);commands = [];desired = None
    if operation == 'ban':
        need(number(chosen_end) and 0 < chosen_end - now <= MAX_FINITE, 'Selected unexpired original callback end')
        desired = max(known_ends.get(ip, chosen_end), chosen_end) if role == 'docker' else chosen_end
        if role == 'native' and ip in known_ends:
            need(known_ends[ip] == chosen_end, 'Native refresh/reban requires separate authority')
        if ip not in current or abs(now + current[ip] - desired) > TOLERANCE:
            if ip in current:
                commands.append({'delete': {'element': dict(family=family, table=table, name=name, elem=[ip])}})
            remaining = math.floor(desired - now)
            need(remaining > 0, 'No expired/subsecond lifetime or fresh TTL')
            commands.append({'add': {'element': dict(family=family, table=table, name=name,
                elem=[{'elem': dict(val=ip, timeout=remaining)}])}})
    else:
        need(chosen_end is None, 'Unban cannot supply a replacement expiry')
        if role == 'native' and ip in current:
            commands.append({'delete': {'element': dict(family=family, table=table, name=name, elem=[ip])}})
    return dict(transaction={'nftables': commands}, role=role, operation=operation,
                ip=ip, canonical_end=desired, deferred_union_unban=(role == 'docker' and operation == 'unban'),
                needs_independent_union_reconciliation=(role == 'docker' and operation == 'unban'),
                binding_map_sha256=binding, scope_sha256=digest(frozen_scope),
                expected_generation=generation, one_atomic_batch_required=True,
                requires_durable_admission=True, execution_authorized=False,
                production_writer_exclusion_proven=False, release_acceptance=False)


def render_pair(root):
    """Render fixed role templates, never execute a caller-supplied command."""
    need(type(root) is str and root.startswith('/') and not root.startswith('//') and
         str(PurePosixPath(root)) == root and root != '/' and len(root.encode()) <= 1024 and
         all(part not in ('.', '..') for part in root.split('/')) and
         not any(c in root for c in ('\\', '%', '#', '<', '>')) and
         all(32 <= ord(c) != 127 for c in root), 'Canonical literal private profile root')
    result = {}
    for role, action in (('native', 'nftables-allports'), ('docker', 'docker-sync-hook')):
        prefix = 'exec ' + shlex.join(['/usr/bin/python3', '-I', '-B', str(PurePosixPath(root) / 'finite-pair-callback.py'), role])
        callbacks = dict(actionstart='', actioncheck=prefix + ' check',
            actionban=prefix + ' ban <ip> <bantime> <time> <restored>',
            actionunban=prefix + ' unban <ip> <time>', actionflush=prefix + ' refuse-lifecycle',
            actionstop=prefix + ' refuse-lifecycle', actionrepair=prefix + ' refuse-repair')
        result[action] = dict(role=role, callbacks=callbacks,
            definition='[Definition]\n' + '\n'.join(k + ' = ' + callbacks[k] for k in METHODS) + '\n[Init]\ntimeout = 15\n')
    return dict(binding_map_sha256=BINDING, actions=result, requires_prepared_converted_sets=True,
                jail_policy=jail_policy(),
                lifecycle_start_stop_repair_implemented=False, installation_authorized=False)


def jail_policy():
    """Keep original finite restore timers; all fresh durations stay fixed 30d.

    Fail2Ban 1.1.0 uses the jail default as restore cap/search window unless
    incremental mode is enabled. A unit multiplier/factor disables escalation
    while a separate finite maximum permits restoration of original long bans.
    This is a selected development profile, not an installed config change.
    """
    return {'bantime': str(DAYS30), 'bantime.increment': 'true',
            'bantime.multipliers': '1', 'bantime.factor': '1',
            'bantime.maxtime': str(MAX_FINITE), 'bantime.rndtime': '0',
            'bantime.overalljails': 'false'}


def preflight_policy(original, now):
    """Data-only finite preflight; never authorize permanent coercion/start."""
    need(number(now), 'Finite preflight epoch')
    rows = original_tickets(original)
    need(all(t['start'] <= now + 1 for t in rows.values()),
         'Future source ticket; no implicit clock correction')
    selected = [t for (jail, _), t in rows.items() if jail == 'manualblock']
    return dict(source_sha256=digest(original), history_sha256=original['history_sha256'],
                active_original_ends={t['ip']: t['end'] for t in selected if t['end'] > now},
                expired_original_ips=sorted(t['ip'] for t in selected if t['end'] <= now),
                required_jail_policy=jail_policy(), permanent_coercion_authorized=False,
                runtime_start_authorized=False, release_acceptance=False)


def reconcile(document, state, capsule, native, runtime, clock, *, join,
              pending, binding=BINDING):
    """Plan a complete fresh-source sync, including only previously known removals.

    Caller must capture API outside admission/runtime locks, then revalidate
    generation and clock inside the exclusive writer section. No IO here.
    """
    need(binding == BINDING and type(pending) is bool and not pending and
         type(state) is dict and set(state) == {'generation', 'ends', 'scopes'},
         'Bound selected state and no uncertainty')
    need(join.join(native, native, runtime, runtime, capsule['captured_clock'],
                   capsule['observed_clock'], capsule['generation'], capsule['generation']) == capsule,
         'Exact complete active/original source capsule')
    generation = state['generation'];observed = capsule['observed_clock']
    need(type(generation) is int and generation == capsule['generation'] and
         type(clock) is dict and set(clock) == set(observed) and
         clock['boot'] == observed['boot'] and clock['time_namespace'] == observed['time_namespace'] and
         all(type(clock[k]) is int and clock[k] >= 0 for k in ('wall_ns', 'boottime_ns', 'time_namespace')),
         'Fresh generation and original boot/time namespace')
    elapsed = clock['boottime_ns'] - observed['boottime_ns']
    need(elapsed >= 0 and clock['boottime_ns'] <= capsule['valid_until_boottime_ns'] and
         abs(clock['wall_ns'] - observed['wall_ns'] - elapsed) <= 1000000000,
         'Fresh physical source without epoch step')
    keys = {role + str(version) for role in ('native', 'docker') for version in (4, 6)}
    need(type(state['ends']) is dict and type(state['scopes']) is dict and
         set(state['ends']) == set(state['scopes']) == keys, 'Four exact tracked target scopes')
    now = clock['wall_ns'] / 1000000000;commands = [];desired_all = {};removed = 0
    for role in ('native', 'docker'):
        for version in (4, 6):
            key = role + str(version);f, t, name = target(role, version)
            need(scope(document, role, version) == state['scopes'][key], 'Frozen scope/rule order retained')
            current = members(document, role, version);known = state['ends'][key]
            need(type(known) is dict and set(current) == set(known), 'No unknown membership adoption or broad pruning')
            for ip, end in known.items():
                need(address(ip) == version and number(end) and end > now and
                     abs(now + current[ip] - end) <= TOLERANCE, 'Previously verified original membership/expiry')
            desired = capsule['absolute_ends']['inet' + str(version)]['manualblock' if role == 'native' else 'docker_union']
            desired_all[key] = copy.deepcopy(desired)
            for ip in sorted(set(current) - set(desired)):
                commands.append({'delete': {'element': dict(family=f, table=t, name=name, elem=[ip])}})
                removed += 1
            for ip, end in sorted(desired.items()):
                need(address(ip) == version and number(end) and 0 < end - now <= MAX_FINITE,
                     'Original unexpired finite desired end')
                if ip in current and abs(now + current[ip] - end) <= TOLERANCE:
                    continue
                if ip in current:
                    commands.append({'delete': {'element': dict(family=f, table=t, name=name, elem=[ip])}})
                remaining = math.floor(end - now);need(remaining > 0, 'No expired/subsecond fresh lifetime')
                commands.append({'add': {'element': dict(family=f, table=t, name=name,
                    elem=[{'elem': dict(val=ip, timeout=remaining)}])}})
    return dict(transaction={'nftables': commands}, next_ends=desired_all,
                verified_scoped_removals=removed, source_sha256=digest(capsule),
                expected_generation=generation, binding_map_sha256=binding,
                one_atomic_batch_required=True, execution_authorized=False,
                production_writer_exclusion_proven=False, release_acceptance=False)
