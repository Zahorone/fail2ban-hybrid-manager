#!/usr/bin/env python3
"""Produce or verify a data-only migration plan from reviewed external evidence."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


DAYS_365 = 365 * 24 * 60 * 60
LAST_EPOCH = 253402300799
IDENTIFIER = re.compile(r'[A-Za-z0-9_.:-]{1,128}')
SHA256 = re.compile(r'[0-9a-f]{64}')
INSTANCE_NONCE = re.compile(r'[0-9a-f]{32}')
BOOT_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
SCHEMA = 2
CURRENT_MAX_AGE_SECONDS = 30
REJECT_VERDICTS = ('reject-icmp-port-unreachable', 'reject-tcp-reset')
MAX_IMPORT_TTL = 31_557_600
NANOSECOND = 1_000_000_000


class Refused(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def exact(value, fields, label):
    need(type(value) is dict and value.keys() == set(fields.split()), 'Unexpected ' + label + ' fields')


def identifier(value):
    return type(value) is str and IDENTIFIER.fullmatch(value) is not None


def epoch(value):
    return type(value) is int and 0 <= value <= LAST_EPOCH


def canonical_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def address(value):
    need(type(value) is str, 'Expected a single IP address')
    parsed = ipaddress.ip_address(value)
    need(str(parsed) == value and '%' not in value, 'Expected canonical unscoped IP address')
    return parsed


def scope(value):
    exact(value, 'hook protocol ports policy_sha256 verdict', 'enforcement scope')
    need(value['hook'] in ('input', 'forward') and value['protocol'] in ('tcp', 'udp', 'all') and
         type(value['policy_sha256']) is str and SHA256.fullmatch(value['policy_sha256']),
         'Unsupported or unpinned enforcement scope')
    need(value['verdict'] in ('drop', *REJECT_VERDICTS) and
         (value['verdict'] != 'reject-tcp-reset' or value['protocol'] == 'tcp'),
         'Unsupported or unknown enforcement verdict')
    ports = value['ports']
    if ports is not None:
        need(value['protocol'] != 'all' and type(ports) is list and bool(ports) and
             all(type(port) is int and 1 <= port <= 65535 for port in ports) and ports == sorted(set(ports)),
             'Expected a canonical TCP/UDP port list')


def source_tickets(source):
    exact(source, 'schema source_id captured_at native_history_sha256 jails tickets', 'inventory')
    need(type(source['schema']) is int and source['schema'] == SCHEMA and
         identifier(source['source_id']) and epoch(source['captured_at']) and
         type(source['native_history_sha256']) is str and SHA256.fullmatch(source['native_history_sha256']),
         'Invalid inventory identity, UTC capture epoch or native history digest')
    jails = source['jails']
    need(type(jails) is dict and bool(jails) and all(identifier(name) for name in jails), 'Expected source jail scopes')
    for value in jails.values():
        scope(value)
    indexed = {}
    need(type(source['tickets']) is list, 'Expected normalized native tickets')
    for ticket in source['tickets']:
        exact(ticket, 'jail ip started_at duration_seconds count', 'ticket')
        jail, ip = ticket['jail'], ticket['ip']
        need(identifier(jail) and jail in jails, 'Ticket source jail has no reviewed scope')
        address(ip)
        start, duration = ticket['started_at'], ticket['duration_seconds']
        need(epoch(start) and start <= source['captured_at'], 'Invalid or future native start for ' + jail + '/' + ip)
        need(type(duration) is int and (duration == -1 or (duration > 0 and epoch(start + duration))),
             'Unknown or invalid native lifetime for ' + jail + '/' + ip)
        need(type(ticket['count']) is int and ticket['count'] > 0, 'Unknown native ticket count')
        key = (jail, ip)
        need(key not in indexed, 'Duplicate native ticket for ' + jail + '/' + ip)
        indexed[key] = ticket
    return indexed


def reviewed_targets(source, review, tickets):
    exact(review, 'schema migration_id migration_epoch source_sha256 jails retain_permanent', 'review')
    need(type(review['schema']) is int and review['schema'] == SCHEMA and identifier(review['migration_id']) and
         epoch(review['migration_epoch']) and source['captured_at'] <= review['migration_epoch'] and
         review['source_sha256'] == digest(source), 'Review does not bind this source and migration epoch')
    targets = review['jails']
    need(type(targets) is dict and targets.keys() == source['jails'].keys(), 'Expected one reviewed mapping per source jail')
    for jail, target in targets.items():
        exact(target, 'target_jail scope supports_permanent verdict_change_reference', 'target mapping')
        original_scope = source['jails'][jail]
        target_scope = target['scope']
        scope(target_scope)
        need(identifier(target['target_jail']) and type(target['supports_permanent']) is bool and
             all(value == target_scope[key] for key, value in original_scope.items() if key != 'verdict'),
             'Target enforcement scope differs for ' + jail)
        from_verdict, to_verdict = original_scope['verdict'], target_scope['verdict']
        reference = target['verdict_change_reference']
        if from_verdict == to_verdict:
            need(reference is None, 'Unused verdict change approval for ' + jail)
        else:
            need(from_verdict in REJECT_VERDICTS and to_verdict == 'drop' and identifier(reference),
                 'Verdict change requires explicit approval for REJECT to DROP in ' + jail)
    approvals = {}
    need(type(review['retain_permanent']) is list, 'Expected explicit per-ticket permanent decisions')
    for approval in review['retain_permanent']:
        exact(approval, 'jail ip reference', 'retention decision')
        jail, ip = approval['jail'], approval['ip']
        need(identifier(jail) and identifier(approval['reference']), 'Invalid retention decision identity')
        address(ip)
        key = (jail, ip)
        need(key in tickets and tickets[key]['duration_seconds'] == -1 and key not in approvals,
             'Duplicate, stale or out-of-scope permanent retention decision')
        need(targets[jail]['supports_permanent'], 'Target cannot retain approved permanent ban for ' + jail + '/' + ip)
        approvals[key] = approval['reference']
    return targets, approvals


def build_plan(source, review):
    tickets = source_tickets(source)
    targets, approvals = reviewed_targets(source, review, tickets)
    migration_epoch = review['migration_epoch']
    entries = []
    destinations = set()
    for (jail, ip), ticket in sorted(tickets.items()):
        scope_id = source['jails'][jail]
        target = targets[jail]
        permanent = ticket['duration_seconds'] == -1
        reference = approvals.get((jail, ip))
        original_end = None if permanent else ticket['started_at'] + ticket['duration_seconds']
        if permanent:
            decision = 'retain_permanent' if reference else 'convert_to_365_days'
            end = None if reference else migration_epoch + DAYS_365
            need(end is None or epoch(end), 'Converted deadline exceeds supported UTC range')
        else:
            decision = 'preserve_finite' if original_end > migration_epoch else 'skip_expired'
            end = original_end if decision == 'preserve_finite' else None
        if decision != 'skip_expired':
            key = (target['target_jail'], ip)
            need(key not in destinations, 'Multiple source tickets collide at target ' + key[0] + '/' + ip)
            destinations.add(key)
        entries.append(dict(source_ticket_id=digest([source['source_id'], ticket, scope_id]), source_jail=jail,
                            ip=ip, family=address(ip).version, scope=scope_id, target_jail=target['target_jail'],
                            target_scope=target['scope'], verdict_change_reference=target['verdict_change_reference'],
                            source_started_at=ticket['started_at'], source_duration_seconds=ticket['duration_seconds'],
                            source_count=ticket['count'],
                            source_permanent=permanent, source_expires_at=original_end, decision=decision,
                            retention_reference=reference, target_expires_at=end))
    return dict(schema=SCHEMA, status='EXTERNAL_MIGRATION_PREVIEW', migration_id=review['migration_id'],
                migration_epoch=migration_epoch, source_id=source['source_id'],
                source_sha256=digest(source), native_history_sha256=source['native_history_sha256'],
                review_sha256=digest(review), entries=entries,
                execution_authorized=False)


def verify_current(source, plan, current, now):
    tickets = source_tickets(current)
    captured = current['captured_at']
    need(plan['migration_epoch'] <= captured <= now and now - captured <= CURRENT_MAX_AGE_SECONDS,
         'Current inventory is stale, future-dated, or predates the migration epoch')
    need(current['source_id'] == source['source_id'], 'Current source identity differs')
    need(current['jails'] == source['jails'], 'Current source jail scopes or verdicts differ')
    need(current['native_history_sha256'] == source['native_history_sha256'], 'Current native history differs')
    expected = {
        (ticket['jail'], ticket['ip']): ticket for ticket in source['tickets']
        if ticket['duration_seconds'] == -1 or ticket['started_at'] + ticket['duration_seconds'] > captured
    }
    need(tickets == expected, 'Current active tickets differ')
    need(all(entry['target_expires_at'] is None or now < entry['target_expires_at'] for entry in plan['entries']),
         'Planned finite expiry has passed since review')


def import_selector(target_scope):
    protocol, ports = target_scope['protocol'], target_scope['ports']
    expected_digest = digest(dict(families=[4, 6], chain_type='filter', hook='input',
                                  priority=-1, policy='accept', protocol=protocol,
                                  ports=ports, source_match='saddr'))
    need(target_scope['hook'] == 'input' and protocol in ('tcp', 'udp') and
         (ports is None or len(ports) <= 64) and target_scope['policy_sha256'] == expected_digest,
         'Import target requires an exact supported stock INPUT scope')
    return transport_selector(protocol, ports)


def transport_selector(protocol, ports):
    if ports is None:
        return dict(op='==', left=dict(meta=dict(key='l4proto')), right=protocol)
    return dict(op='==', left=dict(payload=dict(protocol=protocol, field='dport')),
                right=ports[0] if len(ports) == 1 else {'set': ports})


def import_verdict(verdict, version):
    if verdict == 'drop':
        return {'drop': None}
    if verdict == 'reject-tcp-reset':
        return {'reject': {'type': 'tcp reset'}}
    return {'reject': {'type': 'icmp' if version == 4 else 'icmpv6', 'expr': 'port-unreachable'}}


def build_import_target(source, review, original_plan, closed_history_sha256, now_ns):
    """Build one unsubmitted batch for dedicated stock-scope imports."""
    plan = build_plan(source, review)
    payload = canonical_bytes(plan)
    need(original_plan == payload, 'Import requires the exact reviewed plan')
    need(closed_history_sha256 == plan['native_history_sha256'], 'Closed source history differs')
    need(type(now_ns) is int and plan['migration_epoch'] <= now_ns // NANOSECOND <= LAST_EPOCH,
         'Invalid import materialization time')
    return materialize_import(plan, review, now_ns, ())


def import_set_name(jail, version):
    return f'import{version}_' + digest(jail)[:24]


def materialize_import(plan, review, now_ns, expired_ticket_ids):
    targets = list(review['jails'].values())
    need(len({target['target_jail'] for target in targets}) == len(targets),
         'Dedicated import requires one source per target jail')
    table = import_table(plan)
    location = dict(family='inet', table=table)
    chain = 'input'
    commands = [
        {'create': {'table': dict(family='inet', name=table)}},
        {'add': {'chain': dict(location, name=chain, type='filter', hook='input', prio=-1, policy='accept')}},
    ]
    sets = {}
    for target in sorted(targets, key=lambda mapping: mapping['target_jail']):
        jail = target['target_jail']
        target_scope = target['scope']
        selector = import_selector(target_scope)
        for version, protocol in ((4, 'ip'), (6, 'ip6')):
            name = import_set_name(jail, version)
            sets[jail, version] = name
            commands.append({'add': {'set': dict(location, name=name, type=f'ipv{version}_addr', flags=['timeout'])}})
            source_match = dict(op='==', left=dict(payload=dict(protocol=protocol, field='saddr')), right='@' + name)
            commands.append({'add': {'rule': dict(location, chain=chain, expr=[
                {'match': selector}, {'match': source_match}, import_verdict(target_scope['verdict'], version),
            ])}})

    matches = {}
    members = []
    for entry in plan['entries']:
        if entry['decision'] == 'skip_expired' or entry['source_ticket_id'] in expired_ticket_ids:
            continue
        ip, end = entry['ip'], entry['target_expires_at']
        scope = entry['target_scope']
        ports = None if scope['ports'] is None else set(scope['ports'])
        previous_scopes = matches.setdefault((ip, scope['protocol']), [])
        need(all(previous is not None and ports is not None and previous.isdisjoint(ports)
                 for previous in previous_scopes), 'Overlapping active import scopes for ' + ip)
        previous_scopes.append(ports)
        if end is None:
            element = ip
        else:
            remaining = (end * NANOSECOND - now_ns) // NANOSECOND
            need(0 < remaining <= MAX_IMPORT_TTL, 'Import deadline passed or exceeds supported lifetime: ' + ip)
            element = {'elem': dict(val=ip, timeout=remaining)}
        name = sets[entry['target_jail'], entry['family']]
        commands.append({'add': {'element': dict(location, name=name, elem=[element])}})
        members.append(dict(source_ticket_id=entry['source_ticket_id'], set_name=name, ip=ip, expires_at=end))
    return dict(table=table, plan_sha256=digest(plan),
                closed_native_history_sha256=plan['native_history_sha256'], members=members,
                materialized_at_ns=now_ns, transaction={'nftables': commands}, execution_authorized=False)


def seal_import(source, review, original_plan, closed_history_sha256, machine, observed, health, *, boot_authority):
    """Capture only immutable input data after independent target verification."""
    need(type(machine) is str and re.fullmatch('[0-9a-f]{32}', machine), 'Canonical machine identity')
    observed = boot_authority.clock(observed)
    uncertainty = boot_authority.verify_health(health, observed)
    target = build_import_target(source, review, original_plan, closed_history_sha256,
                                 observed['wall_ns'] + uncertainty)
    # Round-trip the validated data so callers cannot later mutate the sealed object by alias.
    return json.loads(canonical_bytes(dict(schema=1, machine=machine, source=source, review=review,
        plan_sha256=target['plan_sha256'], table=target['table'], closed_history_sha256=closed_history_sha256,
        activated_clock=observed, activated_health=health)))


def import_table(plan):
    return 'f2b-import-' + digest([plan['source_id'], plan['migration_id']])[:24]


def verified_import_seal(sealed, trusted_digest, machine):
    need(type(trusted_digest) is str and SHA256.fullmatch(trusted_digest) and digest(sealed) == trusted_digest,
         'Import seal differs from trusted digest')
    exact(sealed, 'schema machine source review plan_sha256 table closed_history_sha256 activated_clock activated_health',
          'import seal')
    need(type(sealed['schema']) is int and sealed['schema'] == 1 and machine == sealed['machine'],
         'Import seal belongs to a different schema or machine')
    plan = build_plan(sealed['source'], sealed['review'])
    need(digest(plan) == sealed['plan_sha256'] and plan['native_history_sha256'] == sealed['closed_history_sha256']
         and sealed['table'] == import_table(plan), 'Sealed plan, table or closed source history differs')
    return plan


def daemon_instance(value):
    return (type(value) is list and len(value) == 2 and type(value[0]) is int and value[0] > 1
            and type(value[1]) is str and INSTANCE_NONCE.fullmatch(value[1]) is not None)


def build_import_adoption_approval(sealed, seal_pin, *, machine, boot, successor,
                                   request, dispatch, native_receipt):
    """Describe a single import-only handoff to a successor on the same boot."""
    plan = verified_import_seal(sealed, seal_pin, machine)
    need(type(machine) is str and INSTANCE_NONCE.fullmatch(machine) and
         type(boot) is str and BOOT_ID.fullmatch(boot), 'Invalid adoption machine or boot')
    exact(request, 'instance expected selected target_jail ip seal_sha256 boot', 'combined unban request')
    predecessor = request['instance']
    need(daemon_instance(predecessor) and daemon_instance(successor) and predecessor[0] != successor[0],
         'Adoption requires distinct daemon instances')
    need(request['boot'] == boot and request['seal_sha256'] == seal_pin,
         'Combined unban belongs to a different boot or seal')
    identity = request['expected']
    need(type(identity) is list and len(identity) == 3 and type(identity[0]) in (int, float) and
         0 <= identity[0] <= LAST_EPOCH and type(identity[1]) is int and
         (identity[1] == -1 or identity[1] > 0) and type(identity[2]) is int and identity[2] > 0,
         'Invalid original native ticket identity')
    selected = request['selected']
    checked_retirements(plan, (selected,))
    entry = next(item for item in plan['entries'] if item['source_ticket_id'] == selected)
    need((request['target_jail'], request['ip']) == (entry['target_jail'], entry['ip']),
         'Combined unban jail or address differs from the sealed ticket')
    need(canonical_bytes(dispatch) == canonical_bytes(request), 'Native dispatch differs from the request')
    expected_receipt = dict(request=request, outcome='NATIVE_ABSENCE_VERIFIED')
    need(canonical_bytes(native_receipt) == canonical_bytes(expected_receipt),
         'Native effect lacks a verified receipt for the request')
    return dict(schema=1, kind='explicit-import-adoption', machine=machine, boot=boot,
                predecessor=list(predecessor), successor=list(successor),
                request_sha256=digest(request), native_receipt_sha256=digest(native_receipt),
                selected=selected, seal_sha256=seal_pin)


def verify_import_adoption_approval(approval, approval_pin, sealed, seal_pin, **evidence):
    """Check data binding. The caller must still check the live daemon and policy."""
    need(type(approval_pin) is str and SHA256.fullmatch(approval_pin) and digest(approval) == approval_pin,
         'Import adoption approval differs from its pinned digest')
    expected = build_import_adoption_approval(sealed, seal_pin, **evidence)
    need(canonical_bytes(approval) == canonical_bytes(expected),
         'Import adoption approval does not bind the current successor and evidence')
    return expected


def verify_restored_native_ticket(native, runtime, now):
    """Bind the stock v1.1.0 restoration increment to the original finite ticket."""
    exact(native, 'jail ip started_at duration_seconds count', 'closed native ticket')
    exact(runtime, 'jail ip started_at duration_seconds count restored', 'restored runtime ticket')
    need(identifier(native['jail']) and str(address(native['ip'])) == native['ip'] and
         epoch(native['started_at']) and type(native['duration_seconds']) is int and
         native['duration_seconds'] > 0 and type(native['count']) is int and native['count'] > 0,
         'Expected original finite native ticket')
    end = native['started_at'] + native['duration_seconds']
    need(epoch(now) and epoch(end) and native['started_at'] <= now < end,
         'Original native ticket is not active')
    need(runtime['restored'] is True and type(runtime['count']) is int and
         type(runtime['started_at']) in (int, float) and type(runtime['duration_seconds']) is int and
         all(runtime[key] == native[key] for key in ('jail', 'ip', 'started_at', 'duration_seconds')) and
         runtime['count'] == native['count'] + 1,
         'Restored runtime ticket differs from its original finite authority')
    return [runtime['started_at'], runtime['duration_seconds'], runtime['count']]


def build_import_boot_hold(sealed, trusted_digest, machine, time_endpoints, pinned_time_digest):
    """Plan a pre-clock INPUT hold with only pinned reply exceptions."""
    plan = verified_import_seal(sealed, trusted_digest, machine)
    need(type(time_endpoints) is list and len(time_endpoints) <= 32 and type(pinned_time_digest) is str and
         SHA256.fullmatch(pinned_time_digest) and digest(time_endpoints) == pinned_time_digest,
         'Boot time endpoints differ from the trusted approval')

    table = import_table(plan).replace('f2b-import-', 'f2b-import-hold-', 1)
    location = dict(family='inet', table=table)
    chain = 'input'
    commands = [
        {'create': {'table': dict(family='inet', name=table)}},
        # Conntrack has already classified packets at this priority.
        {'add': {'chain': dict(location, name=chain, type='filter', hook='input', prio=-10, policy='accept')}},
    ]
    endpoints = set()
    for endpoint in time_endpoints:
        exact(endpoint, 'ip protocol port', 'time endpoint')
        ip = address(endpoint['ip'])
        protocol, port = endpoint['protocol'], endpoint['port']
        need(not ip.is_multicast and not ip.is_unspecified and protocol in ('tcp', 'udp') and
             type(port) is int and 1 <= port <= 65535, 'Invalid boot time endpoint')
        key = (str(ip), protocol, port)
        need(key not in endpoints, 'Duplicate boot time endpoint')
        endpoints.add(key)
        family = 'ip' if ip.version == 4 else 'ip6'
        expressions = [
            {'match': dict(op='==', left=dict(ct=dict(key='direction')), right='reply')},
            {'match': dict(op='==', left=dict(ct=dict(key='state')), right='established')},
            {'match': dict(op='==', left=dict(payload=dict(protocol=family, field='saddr')), right=str(ip))},
            {'match': dict(op='==', left=dict(payload=dict(protocol=protocol, field='sport')), right=port)},
            {'accept': None},
        ]
        commands.append({'add': {'rule': dict(location, chain=chain, expr=expressions)}})

    selectors = {}
    for mapping in sealed['review']['jails'].values():
        scope = mapping['scope']
        import_selector(scope)
        protocol, ports = scope['protocol'], scope['ports']
        if ports is None:
            selectors[protocol] = None
        elif protocol not in selectors:
            selectors[protocol] = set(ports)
        elif selectors[protocol] is not None:
            selectors[protocol].update(ports)
    for protocol, ports in sorted(selectors.items()):
        selector = transport_selector(protocol, None if ports is None else sorted(ports))
        commands.append({'add': {'rule': dict(location, chain=chain, expr=[{'match': selector}, {'drop': None}])}})

    return dict(table=table, import_table=sealed['table'], import_seal_sha256=trusted_digest,
                time_endpoints_sha256=pinned_time_digest, transaction={'nftables': commands},
                execution_authorized=False)


def build_ingress_boot_hold(sealed, trusted_digest, machine, reviewed_ingress, ingress_digest):
    """Preview a separate TCP hold on explicitly reviewed pre-DNAT destinations."""
    plan = verified_import_seal(sealed, trusted_digest, machine)
    need(type(reviewed_ingress) is list and 0 < len(reviewed_ingress) <= 64 and
         type(ingress_digest) is str and SHA256.fullmatch(ingress_digest) and
         digest(reviewed_ingress) == ingress_digest, 'Ingress routes differ from the trusted review')
    approved_ports = set()
    for mapping in sealed['review']['jails'].values():
        target = mapping['scope']
        import_selector(target)
        if target['protocol'] == 'tcp' and target['ports'] is not None:
            approved_ports.update(target['ports'])

    routes = []
    for entry in reviewed_ingress:
        exact(entry, 'interface destination port', 'ingress route')
        interface = entry['interface']
        need(type(interface) is str and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', interface),
             'Expected an exact Linux interface name')
        destination = address(entry['destination'])
        need(not (destination.is_unspecified or destination.is_multicast or destination.is_loopback),
             'Expected a unicast ingress destination')
        port = entry['port']
        need(type(port) is int and port in approved_ports, 'Ingress TCP port is outside the sealed scope')
        routes.append((interface, destination.version, int(destination), str(destination), port))
    need(len(set(routes)) == len(routes), 'Duplicate ingress route')

    table = import_table(plan).replace('f2b-import-', 'f2b-import-ingress-', 1)
    location = dict(family='inet', table=table)
    chain = 'pre_dnat'
    commands = [
        {'create': {'table': dict(family='inet', name=table)}},
        {'add': {'chain': dict(location, name=chain, type='filter', hook='prerouting',
                              prio=-110, policy='accept')}},
    ]
    for interface, version, _, destination, port in sorted(routes):
        family = 'ip' if version == 4 else 'ip6'
        selectors = [
            dict(op='==', left=dict(meta=dict(key='iifname')), right=interface),
            dict(op='==', left=dict(payload=dict(protocol=family, field='daddr')), right=destination),
            transport_selector('tcp', [port]),
        ]
        commands.append({'add': {'rule': dict(location, chain=chain,
                                             expr=[{'match': selector} for selector in selectors] + [{'drop': None}])}})
    return dict(table=table, import_table=sealed['table'], import_seal_sha256=trusted_digest,
                ingress_sha256=ingress_digest, transaction={'nftables': commands}, execution_authorized=False)


def verify_import_boot_hold(document, hold):
    """Audit a fresh kernel observation against a locally rebuilt hold."""
    exact(document, 'nftables', 'nftables document')
    need(type(document['nftables']) is list, 'Expected nftables object list')
    expected = [next(iter(command.values())) for command in hold['transaction']['nftables']]
    observed = []
    for row in document['nftables']:
        need(type(row) is dict and len(row) == 1, 'Malformed nftables row')
        kind, obj = next(iter(row.items()))
        need(type(obj) is dict, 'Malformed nftables object')
        if obj.get('family') == 'inet' and obj.get('name' if kind == 'table' else 'table') == hold['table']:
            need(type(obj.get('handle')) is int and obj['handle'] > 0, 'Missing kernel hold object identity')
            observed.append(row)
    shape = [{kind: {key: value for key, value in obj.items() if key != 'handle'}}
             for row in observed for kind, obj in row.items()]
    need(shape == expected, 'Boot hold is missing or differs from the approved policy')
    return digest(observed)


def restore_import(sealed, trusted_digest, machine, observed, health, *, boot_authority, retired_ticket_ids=()):
    """Rebuild an accepted import for an empty target after a later boot."""
    plan = verified_import_seal(sealed, trusted_digest, machine)
    prior = boot_authority.clock(sealed['activated_clock'])
    prior_uncertainty = boot_authority.verify_health(sealed['activated_health'], prior)
    observed = boot_authority.clock(observed)
    uncertainty = boot_authority.verify_health(health, observed)
    now = observed['wall_ns']
    need(observed['boot'] != prior['boot'] and
         now - observed['boottime_ns'] - uncertainty > prior['wall_ns'] + prior_uncertainty,
         'A later boot than the sealed import is required')

    output = materialize_active_import(plan, sealed['review'], now, uncertainty,
                                       retired_ticket_ids=retired_ticket_ids)
    return dict(output, clock_uncertainty_ns=uncertainty, commit_revalidation_required=True)


def restore_ingress_import(sealed, trusted_digest, machine, reviewed_ingress, ingress_digest,
                           observed, health, *, boot_authority, retired_ticket_ids=()):
    """Preview a verified cold target sharing the original per-jail timed sets."""
    hold = build_ingress_boot_hold(sealed, trusted_digest, machine, reviewed_ingress, ingress_digest)
    target = restore_import(sealed, trusted_digest, machine, observed, health,
                            boot_authority=boot_authority, retired_ticket_ids=retired_ticket_ids)
    return with_ingress_target(target, sealed['review'], hold)


def ingress_drop_mappings(review, transport):
    port = transport['match']['right']
    mappings = [mapping for mapping in review['jails'].values()
                if mapping['scope']['protocol'] == 'tcp' and mapping['scope']['ports'] is not None
                and port in mapping['scope']['ports']]
    need(mappings and all(mapping['scope']['verdict'] == 'drop' for mapping in mappings),
         'Ingress recovery requires an explicitly reviewed TCP drop scope')
    return sorted(mappings, key=lambda item: item['target_jail'])


def with_ingress_hold(hold, review, ingress):
    """Keep both boot holds under one audited table and one release."""
    _, chain, *rules = ingress['transaction']['nftables']
    table, input_chain, *input_rules = hold['transaction']['nftables']
    # nft lists chain declarations before any rules in a multi-chain table.
    pre_dnat = dict(chain['add']['chain'], table=hold['table'])
    commands = [table, input_chain, {'add': {'chain': pre_dnat}}, *input_rules]
    for command in input_rules:
        rule = command['add']['rule']
        if rule['expr'][-1] == {'accept': None}:
            commands.append({'add': {'rule': dict(rule, chain=pre_dnat['name'])}})
    for command in rules:
        rule = command['add']['rule']
        ingress_drop_mappings(review, rule['expr'][2])
        commands.append({'add': {'rule': dict(rule, table=hold['table'])}})
    return dict(hold, ingress_sha256=ingress['ingress_sha256'], transaction={'nftables': commands})


def with_ingress_target(target, review, ingress):
    _, chain_command, *route_commands = ingress['transaction']['nftables']
    chain = dict(chain_command['add']['chain'], table=target['table'])
    commands = [{'add': {'chain': chain}}]
    for command in route_commands:
        route = command['add']['rule']
        interface, destination, transport, _ = route['expr']
        protocol = destination['match']['left']['payload']['protocol']
        version = 4 if protocol == 'ip' else 6
        for mapping in ingress_drop_mappings(review, transport):
            name = import_set_name(mapping['target_jail'], version)
            source = dict(op='==', left=dict(payload=dict(protocol=protocol, field='saddr')), right='@' + name)
            rule = dict(route, table=target['table'],
                        expr=[interface, destination, transport, {'match': source}, {'drop': None}])
            commands.append({'add': {'rule': rule}})
    return dict(target, ingress_sha256=ingress['ingress_sha256'],
                transaction={'nftables': target['transaction']['nftables'] + commands})


def checked_retirements(plan, ticket_ids):
    ids = list(ticket_ids)
    known = {entry['source_ticket_id'] for entry in plan['entries'] if entry['decision'] != 'skip_expired'}
    need(all(type(ticket_id) is str and ticket_id in known for ticket_id in ids) and
         len(set(ids)) == len(ids), 'Unknown or duplicate retired import ticket')
    return frozenset(ids)


def materialize_active_import(plan, review, now, uncertainty, *, retired_ticket_ids=()):
    """Materialize only known active members for either audit or cold restore."""
    expired = set()
    retired = checked_retirements(plan, retired_ticket_ids)
    for entry in plan['entries']:
        end = entry['target_expires_at']
        if end is None or entry['source_ticket_id'] in retired:
            continue
        delta = end * NANOSECOND - now
        need(abs(delta) > uncertainty, 'Import deadline falls within clock uncertainty')
        if delta < 0:
            expired.add(entry['source_ticket_id'])
    output = materialize_import(plan, review, now + uncertainty, expired | retired)
    return dict(output, expired_ticket_ids=sorted(expired), retired_ticket_ids=sorted(retired))


def unique_object(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), 'Duplicate JSON field')
    return result


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def publish(path, payload):
    # Publish only after the complete plan has reached disk. Linking refuses
    # existing output, including symlinks, without exposing partial bytes.
    with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
        staged.write(payload)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def adoption_cli(argv):
    parser = argparse.ArgumentParser(description='Prepare or explicitly approve a read-only adoption decision')
    parser.add_argument('mode', choices=('prepare-adoption', 'approve-adoption'))
    parser.add_argument('seal', type=Path)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--seal-sha256', required=True)
    parser.add_argument('--prepared', type=Path)
    parser.add_argument('--approve-sha256')
    args = parser.parse_args(argv)
    approve = args.mode == 'approve-adoption'
    supplied = args.prepared is not None, args.approve_sha256 is not None
    if supplied != (approve, approve):
        parser.error('Provide both --prepared and --approve-sha256 only for approve-adoption')
    try:
        sealed = load(args.seal)
        evidence = load(args.evidence)
        exact(evidence, 'machine boot successor request dispatch native_receipt', 'adoption evidence')
        decision = build_import_adoption_approval(sealed, args.seal_sha256, **evidence)
        preparation = dict(schema=1, kind='prepared-import-adoption', decision=decision)
        if approve:
            need(args.approve_sha256 == digest(preparation), 'Approval token differs from the current preparation')
            need(args.prepared.read_bytes() == canonical_bytes(preparation), 'Prepared approval bytes changed')
        artifact = decision if approve else preparation
        publish(args.output, canonical_bytes(artifact))
        print(json.dumps(dict(status='IMPORT_ADOPTION_APPROVED' if approve else 'IMPORT_ADOPTION_PREPARED',
                              artifact_sha256=digest(artifact), execution_authorized=False)))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('Import adoption refused: ' + str(exc), file=sys.stderr)
        return 2


def ingress_preview_cli(argv):
    parser = argparse.ArgumentParser(description='Preview an exact TCP ingress hold before DNAT')
    parser.add_argument('seal', type=Path)
    parser.add_argument('ingress', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--machine', required=True)
    parser.add_argument('--seal-sha256', required=True)
    parser.add_argument('--ingress-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        artifact = build_ingress_boot_hold(load(args.seal), args.seal_sha256, args.machine,
                                           load(args.ingress), args.ingress_sha256)
        publish(args.output, canonical_bytes(artifact))
        print(json.dumps(dict(status='INGRESS_BOOT_HOLD_PREVIEW', artifact_sha256=digest(artifact),
                              execution_authorized=False)))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print('Ingress boot hold preview refused: ' + str(exc), file=sys.stderr)
        return 2


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'preview-ingress-hold':
        return ingress_preview_cli(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] in ('prepare-adoption', 'approve-adoption'):
        return adoption_cli(sys.argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('create', 'verify', 'verify-current'))
    parser.add_argument('inventory', type=Path)
    parser.add_argument('review', type=Path)
    parser.add_argument('plan', type=Path)
    parser.add_argument('current', type=Path, nargs='?', help='Fresh source inventory for verify-current')
    args = parser.parse_args()
    if (args.mode == 'verify-current') != (args.current is not None):
        parser.error('Provide the current inventory only with verify-current')
    try:
        source = load(args.inventory)
        plan = build_plan(source, load(args.review))
        expected = canonical_bytes(plan)
        receipt = dict(status='CREATED' if args.mode == 'create' else 'VERIFIED',
                       plan_sha256=hashlib.sha256(expected).hexdigest())
        if args.mode == 'create':
            publish(args.plan, expected)
        else:
            need(args.plan.read_bytes() == expected, 'Recorded plan disagrees with original inventory and review')
        if args.mode == 'verify-current':
            current = load(args.current)
            verify_current(source, plan, current, time.time_ns() // 1_000_000_000)
            receipt.update(status='CURRENT_SOURCE_VERIFIED', current_inventory_sha256=digest(current),
                           captured_at=current['captured_at'], execution_authorized=False)
        print(json.dumps(receipt))
        return 0
    except (ValueError, OSError) as exc:
        print('Migration preview refused: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
