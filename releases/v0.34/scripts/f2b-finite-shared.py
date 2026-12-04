"""Development-only two-set shared native conversion planner; no execution.

Only the fixed INPUT TCP / FORWARD TCP443 fixture qualifies. Source closure,
original owner, freshness and kernel submission need independent caller proof.
Recovery retains singleton timeouts and original ends, never unsafe auto-merge
or authority to restart the old writer. The ordinary pair adapter stays strict.
"""
import copy
import hashlib
import ipaddress
import json
import math

TABLE = 'fail2ban-filter'
NAMES = ('f2b-manualblock', 'f2b-manualblock-v6')
DAYS30 = 2592000
DAYS7 = 604800


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False) + '\n').encode()).hexdigest()


def refs(value):
    if type(value) is str:
        return {value[1:]} if value in {'@' + n for n in NAMES} else set()
    if type(value) is dict:
        value = list(value.values())
    if type(value) is list:
        return set().union(*(refs(v) for v in value))
    return set()


def shape(version, chain):
    name = NAMES[version == 6]
    expressions = [{'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 6}}]
    if chain == 'f2b-forward':
        expressions.append({'match': {'op': '==', 'left': {'payload': {
            'protocol': 'tcp', 'field': 'dport'}}, 'right': 443}})
    expressions.extend([{'match': {'op': '==', 'left': {'payload': {
        'protocol': 'ip6' if version == 6 else 'ip', 'field': 'saddr'}}, 'right': '@' + name}}, {'drop': None}])
    return expressions


def inspect(document, mode):
    need(type(document) is dict and set(document) == {'nftables'} and
         type(document['nftables']) is list and len(document['nftables']) <= 512,
         'Bounded exact shared source document')
    need(mode in ('legacy', 'converted', 'recovery'), 'Fixed shared definition mode')
    definitions, owned, chains = {}, {}, {}
    for row in document['nftables']:
        need(type(row) is dict and len(row) == 1, 'Typed ruleset row')
        if 'set' in row and row['set'].get('name') in NAMES:
            s = row['set']; name = s['name']; version = 4 if name == NAMES[0] else 6
            need(name not in definitions and s.get('family') == 'inet' and s.get('table') == TABLE,
                 'One exact native shared definition')
            need(set(s) <= {'family', 'table', 'name', 'type', 'handle', 'flags', 'timeout', 'auto-merge', 'elem'} and
                 s.get('type') == ('ipv4_addr' if version == 4 else 'ipv6_addr') and
                 type(s.get('handle')) is int and s['handle'] > 0,
                 'Known singleton type/definition metadata')
            need(set(s.get('flags', [])) == ({'interval', 'timeout'} if mode == 'legacy' else {'timeout'}) and
                 s.get('timeout') == (DAYS30 if mode == 'converted' else DAYS7) and
                 s.get('auto-merge', False) is (mode == 'legacy'), 'Exact source/compatible definition')
            definitions[name] = copy.deepcopy(s)
        if 'chain' in row and (row['chain'].get('family'), row['chain'].get('table')) == ('inet', TABLE):
            c = row['chain']; name = c.get('name')
            if name in ('f2b-input', 'f2b-forward'):
                need(name not in chains and c.get('type') == 'filter' and c.get('hook') ==
                     ('input' if name == 'f2b-input' else 'forward') and c.get('prio') == -1,
                     'Original shared INPUT/FORWARD hooks')
                chains[name] = copy.deepcopy(c)
        if 'rule' in row:
            r = row['rule']; selected = refs(r.get('expr'))
            if not selected:
                continue
            need(len(selected) == 1 and r.get('family') == 'inet' and r.get('table') == TABLE and
                 r.get('chain') in ('f2b-input', 'f2b-forward') and
                 set(r) <= {'family', 'table', 'chain', 'handle', 'expr'} and
                 type(r.get('handle')) is int and r['handle'] > 0, 'Only four known scoped references')
            name = next(iter(selected)); chain = r['chain']; expr = copy.deepcopy(r['expr'])
            if chain == 'f2b-forward' and type(expr) is list and len(expr) == 3:
                expr.insert(0, shape(4 if name == NAMES[0] else 6, chain)[0])
            need(type(expr) is list and expr and expr[0].get('match', {}).get('right') in (6, 'tcp'),
                 'Explicit original TCP selector')
            expr[0]['match']['right'] = 6
            need(expr == shape(4 if name == NAMES[0] else 6, chain) and (name, chain) not in owned,
                 'Exact family/TCP443/reference/order, no duplicate or broadened scope')
            owned[name, chain] = copy.deepcopy(r)
    need(set(definitions) == set(NAMES) and set(chains) == {'f2b-input', 'f2b-forward'},
         'Both original shared sets and chains')
    return definitions, owned


def layout(document):
    """Preserve foreign values/handles/order, ignore selected elements only."""
    out = copy.deepcopy(document)
    for row in out['nftables']:
        if 'metainfo' in row:
            row['metainfo'] = {}
        if 'set' in row and (row['set'].get('family'), row['set'].get('table'), row['set'].get('name')) in {
                ('inet', TABLE, n) for n in NAMES}:
            row['set'].pop('elem', None)
    return out


def require_reachable(document, mode):
    """Refuse a managed drop preceded by an unproven rule in its own chain."""
    _, owned = inspect(document, mode)
    need(set(owned) == {(name, chain) for name in NAMES
                       for chain in ('f2b-input', 'f2b-forward')},
         'Complete managed references required for reachability')
    for (name, chain), target in owned.items():
        version = 4 if name == NAMES[0] else 6
        other = owned[NAMES[version == 4], chain]
        disjoint_families = ('ipv6', 10) if version == 4 else ('ipv4', 2)
        for row in document['nftables']:
            rule = row.get('rule')
            if not rule or (rule.get('family'), rule.get('table'), rule.get('chain')) != ('inet', TABLE, chain):
                continue
            if rule == target:
                break
            if rule == other:
                continue
            expressions = rule.get('expr')
            # An exact family match followed by a verdict cannot affect the
            # opposite family. Leave all other foreign forms for review.
            if type(expressions) is list and len(expressions) == 2:
                match, verdict = expressions
                if any(match == {'match': {'left': {'meta': {'key': 'nfproto'}},
                                            'op': '==', 'right': value}}
                       for value in disjoint_families) and verdict in ({'accept': None}, {'drop': None}):
                    continue
            raise Refused(f'IPv{version} managed drop reachability unproven in '
                          f'inet {TABLE} {chain}: preceding rule handle {rule.get("handle")!r}')


def drained(before, stopped):
    definitions, owned = inspect(before, 'legacy')
    need(set(owned) == {(n, c) for n in NAMES for c in ('f2b-input', 'f2b-forward')},
         'Complete original shared references')
    after_defs, after_owned = inspect(stopped, 'legacy')
    need(set(after_owned) == {(n, 'f2b-forward') for n in NAMES}, 'Only source INPUT teardown allowed')
    need(all(not s.get('elem') for s in after_defs.values()), 'Selected native flush must be observed')
    removed = {r['handle'] for (n, c), r in owned.items() if c == 'f2b-input'}
    expected = {'nftables': [r for r in before['nftables'] if not ('rule' in r and
                r['rule'].get('family') == 'inet' and r['rule'].get('table') == TABLE and
                r['rule'].get('chain') == 'f2b-input' and r['rule'].get('handle') in removed)]}
    need(layout(expected) == layout(stopped), 'Unexpected structure, foreign membership or rule-order change during stop')
    return definitions, owned


def members(document, name):
    definition = next(r['set'] for r in document['nftables'] if 'set' in r and
                      (r['set'].get('family'),r['set'].get('table'),r['set'].get('name')) == ('inet',TABLE,name))
    result = set()
    for raw in definition.get('elem', []):
        value = raw
        if type(value) is dict and set(value) == {'elem'}:
            value = value['elem']; need(type(value) is dict and 'val' in value, 'Typed source element')
            value = value['val']
        if type(value) is dict and set(value) == {'prefix'}:
            prefix = value['prefix']; need(type(prefix) is dict and set(prefix) == {'addr','len'} and
                prefix['len'] == (128 if name == NAMES[1] else 32), 'Singleton prefix only; no merged range adoption')
            value = prefix['addr']
        need(type(value) is str, 'Canonical source singleton, no interval/range inference')
        address = ipaddress.ip_address(value)
        need(str(address) == value and address.version == (6 if name == NAMES[1] else 4) and value not in result,
             'Unique canonical selected source membership')
        result.add(value)
    return result


def plan(before, current, source, now, *, source_module, source_digest,
         current_source_digest, generation, captured_generation, mode='forward'):
    need(type(now) in (int, float) and math.isfinite(now) and now >= 0 and
         type(generation) is int and generation >= 0 and type(captured_generation) is int and
         generation == captured_generation and source_digest == current_source_digest == digest(source),
         'Fresh unchanged closed native source/generation required')
    indexed = source_module.validate_snapshot(source)
    need(mode in ('forward', 'recovery'), 'Explicit forward or compatible kernel recovery')
    for version,name in ((4,NAMES[0]),(6,NAMES[1])):
        known = {ip:t for (jail,ip),t in indexed.items() if jail == 'manualblock' and
                 ipaddress.ip_address(ip).version == version}
        active = {ip for ip,t in known.items() if t['end'] > now}
        actual = members(before if mode == 'forward' else current, name)
        need(active <= actual <= set(known) if mode == 'forward' else actual == active,
             'No unknown selected member deletion or missing active native source')

    require_reachable(before, 'legacy')
    _, original_rules = inspect(before, 'legacy')
    need(set(original_rules) == {(n, c) for n in NAMES for c in ('f2b-input', 'f2b-forward')},
         'Complete original reference ownership')
    if mode == 'forward':
        drained(before, current)
        _, surviving = inspect(current, 'legacy')
    else:
        _, surviving = inspect(current, 'converted')
        need(set(surviving) == set(original_rules), 'Complete converted references before recovery')
        # Check exact foreign policy and ordered selected selectors, allowing
        # only new selected handles and timed definitions from forward conversion.
        verify_converted_layout(before, current, 'converted')
    commands = [{'delete': {'rule': {k: r[k] for k in ('family', 'table', 'chain', 'handle')}}}
                for r in surviving.values()]
    ends = {}
    for version, name in ((4, NAMES[0]), (6, NAMES[1])):
        scope = dict(family='inet', table=TABLE, name=name)
        commands.extend([{'delete': {'set': scope}}, {'add': {'set': dict(scope,
            type='ipv4_addr' if version == 4 else 'ipv6_addr', flags=['timeout'],
            timeout=DAYS30 if mode == 'forward' else DAYS7)}}])
        ends[name] = {}
        for (jail, ip), t in indexed.items():
            need(t['start'] <= now + 1, 'No future native ticket')
            if jail != 'manualblock' or ipaddress.ip_address(ip).version != version or t['end'] <= now:
                continue
            ttl = math.floor(t['end'] - now)
            need(ttl > 0, 'No subsecond fresh TTL or renewal')
            commands.append({'add': {'element': dict(scope, elem=[{'elem': dict(val=ip, timeout=ttl)}])}})
            ends[name][ip] = t['end']
    for chain in ('f2b-input', 'f2b-forward'):
        rules = [r['rule'] for r in before['nftables'] if 'rule' in r and
                 (r['rule'].get('family'), r['rule'].get('table'), r['rule'].get('chain')) == ('inet', TABLE, chain)]
        selected = {r['handle'] for r in original_rules.values() if r['chain'] == chain}
        for i, r in enumerate(rules):
            if r['handle'] not in selected:
                continue
            new = {k: copy.deepcopy(r[k]) for k in ('family', 'table', 'chain', 'expr')}
            anchor = next((v['handle'] for v in rules[i + 1:] if v['handle'] not in selected), None)
            commands.append({'add': {'rule': new}} if anchor is None else
                            {'insert': {'rule': dict(new, handle=anchor)}})
    return dict(transaction={'nftables': commands}, ends=ends, source_sha256=source_digest,
                expected_generation=generation, mode=mode, execution_authorized=False,
                target_activation_authorized=False, old_writer_restart_authorized=False,
                recovery_retains_singleton_timeouts=True)


def verify_converted_layout(before, current, mode):
    """Only selected definition/handle changes; all foreign values stay exact."""
    require_reachable(before, 'legacy')
    require_reachable(current, mode)
    _, old = inspect(before, 'legacy'); _, new = inspect(current, mode)
    need(set(old) == set(new), 'All original references restored')
    def normalized(document):
        d = layout(document)
        for row in d['nftables']:
            if 'set' in row and row['set'].get('table') == TABLE and row['set'].get('name') in NAMES:
                s = row['set']; row['set'] = {k: v for k, v in s.items() if k not in ('handle', 'flags', 'timeout', 'auto-merge')}
            if 'rule' in row and refs(row['rule'].get('expr')):
                row['rule'].pop('handle', None)
        # Definition position in a table may change when recreated. The order
        # of rules within each chain remains significant and is kept below.
        definitions = [r for r in d['nftables'] if 'set' in r]
        others = [r for r in d['nftables'] if 'set' not in r and 'rule' not in r]
        rules = [r for r in d['nftables'] if 'rule' in r]
        return dict(definitions=sorted(definitions, key=lambda r:json.dumps(r,sort_keys=True)),
                    others=others, chains={c:[r for r in rules if
                    (r['rule'].get('family'),r['rule'].get('table'),r['rule'].get('chain'))==c]
                    for c in {(r['rule'].get('family'),r['rule'].get('table'),r['rule'].get('chain')) for r in rules}})
    need(normalized(before) == normalized(current), 'Foreign policy/handles or original chain rule order changed')
