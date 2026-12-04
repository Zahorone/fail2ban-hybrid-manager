"""Private finite-only source join for original expiry decisions.

Runtime supplies active membership, SQLite supplies canonical original ends.
This module issues no grant, performs no IO and produces no kernel commands.
All writer/ingress exclusion and commit-time revalidation remain external gates.
"""
import copy
import hashlib
import ipaddress
import json
import re


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()).hexdigest()


def canonical_ip(value):
    need(type(value) is str, 'Canonical singleton address')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise Refused('No invalid IP, CIDR or range')
    need(str(address) == value, 'Canonical address required')
    return address


def validate_snapshot(snapshot):
    need(type(snapshot) is dict and set(snapshot) == {'schema', 'tickets', 'history_sha256'} and type(snapshot['schema']) is int and snapshot['schema'] == 1, 'Exact original native snapshot')
    need(type(snapshot['history_sha256']) is str and re.fullmatch('[0-9a-f]{64}', snapshot['history_sha256']), 'Original native history digest')
    need(type(snapshot['tickets']) is list and len(snapshot['tickets']) <= 128, 'Private bounded native source')
    indexed = {}
    for ticket in snapshot['tickets']:
        need(type(ticket) is dict and set(ticket) == {'jail', 'ip', 'start', 'duration', 'end', 'count', 'data_sha256'}, 'Exact original ticket fields')
        jail = ticket['jail']
        need(type(jail) is str and re.fullmatch('[A-Za-z0-9_.:-]{1,128}', jail), 'Original jail identity')
        canonical_ip(ticket['ip'])
        need(all(type(ticket[k]) is int for k in ('start', 'duration', 'end', 'count')) and ticket['start'] >= 0 and 0 < ticket['duration'] <= 31557600 and ticket['end'] == ticket['start'] + ticket['duration'] and ticket['count'] >= 1, 'Finite original policy arithmetic; permanent migration is separate')
        need(type(ticket['data_sha256']) is str and re.fullmatch('[0-9a-f]{64}', ticket['data_sha256']), 'Original ticket data digest')
        key = (jail, ticket['ip'])
        need(key not in indexed, 'Unique original native ticket')
        indexed[key] = ticket
    return indexed


def validate_membership(runtime):
    need(type(runtime) is dict and 0 < len(runtime) <= 64, 'Bounded explicit runtime jail membership')
    count = 0
    for jail, addresses in runtime.items():
        need(type(jail) is str and re.fullmatch('[A-Za-z0-9_.:-]{1,128}', jail), 'Runtime jail identity')
        need(type(addresses) is list and len(addresses) <= 128, 'Typed active membership, not runtime timestamps')
        need(all(type(address) is str for address in addresses), 'Typed runtime addresses')
        need(len(set(addresses)) == len(addresses), 'Unique runtime members')
        for address in addresses:
            canonical_ip(address)
        count += len(addresses)
    need(count <= 256, 'Private active membership bound')


def join(native_before, native_after, runtime_before, runtime_after, clock_before, clock_after, generation_before, generation_after):
    # Validate before testing equality: True must never pass as integer schema,
    # epoch, generation or duration because of Python's bool/int equivalence.
    originals = validate_snapshot(native_before)
    validate_snapshot(native_after)
    validate_membership(runtime_before)
    validate_membership(runtime_after)
    need(native_before == native_after, 'Native ticket/history changed between observations')
    need(runtime_before == runtime_after, 'Active membership changed between observations')
    for clock in (clock_before, clock_after):
        need(type(clock) is dict and set(clock) == {'boot', 'time_namespace', 'wall_ns', 'boottime_ns'}, 'Explicit epoch/BOOTTIME clock domain')
        need(type(clock['boot']) is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', clock['boot']), 'Boot identity')
        need(all(type(clock[k]) is int and clock[k] >= 0 for k in ('time_namespace', 'wall_ns', 'boottime_ns')), 'Integral clock samples')
    need(clock_before['boot'] == clock_after['boot'] and clock_before['time_namespace'] == clock_after['time_namespace'], 'Same boot/time namespace')
    elapsed = clock_after['boottime_ns'] - clock_before['boottime_ns']
    need(0 <= elapsed <= 5_000_000_000 and abs(clock_after['wall_ns'] - clock_before['wall_ns'] - elapsed) <= 1_000_000_000, 'Bounded source observation without epoch step')
    need(type(generation_before) is int and type(generation_after) is int and generation_before >= 0 and generation_before == generation_after, 'Unchanged explicit source generation')
    maps = {family: {'docker_union': {}, 'manualblock': {}, 'recidive': {}} for family in ('inet4', 'inet6')}
    used = []
    for jail, addresses in sorted(runtime_before.items()):
        for ip in sorted(addresses):
            need((jail, ip) in originals, 'Active runtime ticket lacks original native source; no fresh TTL')
            ticket = originals[(jail, ip)]
            need(ticket['start'] * 1_000_000_000 <= clock_after['wall_ns'] + 1_000_000_000, 'Original active start is in the future')
            need(ticket['end'] * 1_000_000_000 > clock_after['wall_ns'], 'Runtime active but native original end expired; no guessed replacement')
            family = 'inet4' if canonical_ip(ip).version == 4 else 'inet6'
            end = ticket['end']
            maps[family]['docker_union'][ip] = max(maps[family]['docker_union'].get(ip, 0), end)
            if jail in ('manualblock', 'recidive'):
                maps[family][jail][ip] = end
            used.append(copy.deepcopy(ticket))
    return dict(schema=1, scope='PRIVATE_FINITE_ORIGINAL_EXPIRY_JOIN_ONLY', absolute_ends=maps,
                active_original_tickets=used, native_snapshot_sha256=digest(native_before),
                runtime_membership_sha256=digest(runtime_before), captured_clock=copy.deepcopy(clock_before), observed_clock=copy.deepcopy(clock_after),
                generation=generation_after, valid_until_boottime_ns=clock_before['boottime_ns'] + 5_000_000_000, commit_revalidation_required=True, native_history_sha256=native_before['history_sha256'],
                runtime_timestamps_used=False, original_finite_ends_preserved=True,
                execution_authorized=False, kernel_write_authorized=False,
                production_writer_exclusion_proven=False, permanent_bans_supported=False)
