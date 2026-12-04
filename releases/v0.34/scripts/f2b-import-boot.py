#!/usr/bin/python3
"""Early hold and verified import restore for the explicit lab boot package."""
from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


PROGRAM = Path('/usr/local/libexec/f2b-import-boot')
STATE = Path('/etc/f2b-import-boot')
RUNTIME = Path('/run/f2b-import-boot')
NFT = '/usr/sbin/nft'
NS = 1_000_000_000
WAIT_SECONDS = 90
COMMIT_SECONDS = 2
MAX_FILE = 16 * 1024 * 1024
RETIREMENTS = 'retirements.json'


class Refused(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def protected(path, *, directory=False):
    need(path.is_absolute() and '..' not in path.parts, 'Expected an absolute protected path')
    for parent in path.parents:
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'Untrusted parent directory: ' + str(parent))
    info = path.lstat()
    need((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode) and info.st_uid == 0 and
         not info.st_mode & 0o022 and (directory or info.st_nlink == 1), 'Untrusted path: ' + str(path))
    return info


def protected_bytes(path):
    info = protected(path)
    with path.open('rb') as stream:
        need(os.path.samestat(info, os.fstat(stream.fileno())), 'Protected file replaced: ' + str(path))
        value = stream.read(MAX_FILE + 1)
        last = os.fstat(stream.fileno())
    need(len(value) == info.st_size <= MAX_FILE and info.st_mtime_ns == last.st_mtime_ns and
         info.st_ctime_ns == last.st_ctime_ns and os.path.samestat(last, protected(path)),
         'Protected file changed during read: ' + str(path))
    return value


def load_module(directory, filename):
    path = directory / filename
    source = protected_bytes(path)
    spec = importlib.util.spec_from_file_location(filename, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(source, str(path), 'exec'), module.__dict__)
    return module


def run(*args, data=None, seconds=6):
    result = subprocess.run(args, input=data, capture_output=True, timeout=seconds, env={'LC_ALL': 'C'})
    need(result.returncode == 0 and len(result.stdout) <= MAX_FILE,
         args[0] + ' refused: ' + result.stderr[-1200:].decode(errors='replace'))
    return result.stdout


def kernel():
    return json.loads(run(NFT, '-j', 'list', 'ruleset'))


def table_rows(document, name):
    return [(kind, value) for row in document['nftables'] for kind, value in row.items()
            if (value.get('family'), value.get('name' if kind == 'table' else 'table')) == ('inet', name)]


def groups(items):
    return {kind: [value for key, value in items if key == kind] for kind in ('table', 'chain', 'set', 'rule')}


def verify_target(document, target, begin_ns, end_ns):
    rows = table_rows(document, target['table'])
    expected = []
    for command in target['transaction']['nftables']:
        kind, value = next(iter(next(iter(command.values())).items()))
        if kind != 'element':
            expected.append((kind, value))
    seen = [(kind, {key: value for key, value in row.items() if key not in ('handle', 'elem') or
                   key == 'elem' and kind != 'set'}) for kind, row in rows]
    need(len(seen) == len(expected) and groups(seen) == groups(expected), 'Imported kernel policy differs')
    members = {}
    for kind, row in rows:
        if kind != 'set':
            continue
        for item in row.get('elem', []):
            if isinstance(item, str):
                key, residual = (row['name'], item), None
            else:
                value = item['elem']
                key, residual = (row['name'], value['val']), value.get('expires')
            need(key not in members, 'Duplicate imported kernel member')
            members[key] = residual
    need(set(members) == {(row['set_name'], row['ip']) for row in target['members']},
         'Imported kernel members differ')
    for member in target['members']:
        residual = members[member['set_name'], member['ip']]
        deadline = member['expires_at']
        if deadline is None:
            need(residual is None, 'Approved permanent member has a timeout')
            continue
        need(type(residual) is int and residual > 0 and
             begin_ns + residual * NS <= deadline * NS + 3 * NS and
             end_ns + (residual + 1) * NS >= deadline * NS - 3 * NS,
             'Imported finite expiry differs from its absolute end')


def enrollment(state, planner, machine):
    def load(name):
        return json.loads(protected_bytes(state / name), object_pairs_hook=planner.unique_object)

    seal, policy = load('seal.json'), load('approval.json')
    fields = 'schema machine seal_sha256 endpoints endpoints_sha256 writer_pin'
    if isinstance(policy, dict) and policy.get('schema') == 3:
        fields += ' ingress ingress_sha256'
    planner.exact(policy, fields, 'boot approval')
    need(type(policy['schema']) is int and policy['schema'] in (1, 2, 3) and policy['machine'] == machine and
         type(policy['writer_pin']) is str and planner.SHA256.fullmatch(policy['writer_pin']),
         'Boot approval lacks the reviewed lab writer identity')
    need(any(item.get('protocol') == 'udp' for item in policy['endpoints']), 'Expected approved UDP clock endpoints')
    hold = planner.build_import_boot_hold(seal, policy['seal_sha256'], machine,
                                          policy['endpoints'], policy['endpoints_sha256'])
    if policy['schema'] == 3:
        hold = planner.with_ingress_hold(hold, seal['review'], ingress_plan(planner, seal, policy, machine))
    return seal, policy, hold


def ingress_plan(planner, seal, policy, machine):
    return planner.build_ingress_boot_hold(seal, policy['seal_sha256'], machine,
                                           policy['ingress'], policy['ingress_sha256'])


def reviewed_target(planner, seal, policy, machine, target):
    if policy['schema'] == 3:
        return planner.with_ingress_target(target, seal['review'], ingress_plan(planner, seal, policy, machine))
    return target


def target_receipt(boot, plan, policy):
    receipt = dict(boot=boot, plan_sha256=plan['plan_sha256'], table=plan['table'])
    if policy['schema'] == 3:
        receipt['ingress_sha256'] = policy['ingress_sha256']
    return receipt


def read_retirements(state, planner, seal, policy):
    path = state / RETIREMENTS
    if policy['schema'] == 1:
        need(not os.path.lexists(path), 'Unexpected retirement ledger in legacy enrollment')
        return ()
    raw = protected_bytes(path)
    value = json.loads(raw, object_pairs_hook=planner.unique_object)
    planner.exact(value, 'schema machine seal_sha256 retired_ticket_ids', 'retirement ledger')
    ids = value['retired_ticket_ids']
    need(type(value['schema']) is int and value['schema'] == 1 and
         value['machine'] == policy['machine'] and value['seal_sha256'] == policy['seal_sha256'] and
         type(ids) is list, 'Retirement ledger belongs to another enrollment')
    plan = planner.verified_import_seal(seal, policy['seal_sha256'], policy['machine'])
    planner.checked_retirements(plan, ids)
    need(ids == sorted(ids) and raw == planner.canonical_bytes(value), 'Noncanonical retirement ledger')
    return tuple(ids)


def persist_retirement(state, planner, seal, policy, retired, ticket_id):
    need(read_retirements(state, planner, seal, policy) == retired, 'Retirement ledger changed')
    contents = planner.canonical_bytes(dict(schema=1, machine=policy['machine'],
                                           seal_sha256=policy['seal_sha256'],
                                           retired_ticket_ids=sorted((*retired, ticket_id))))
    with tempfile.NamedTemporaryFile(dir=state, prefix='.retirements-', delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(staged, state / RETIREMENTS)
            sync_retirement_directory(state)
        finally:
            staged.unlink(missing_ok=True)


def sync_retirement_directory(state):
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def owner(runtime, *, create=True):
    protected(runtime, directory=True)
    lock = runtime / 'owner.lock'
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(lock, flags | (os.O_CREAT if create else 0), 0o600)
    with os.fdopen(descriptor, 'rb') as stream:
        need(os.path.samestat(os.fstat(stream.fileno()), protected(lock)), 'Boot lock inode changed')
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def read_clock(clock, authority, policy, deadline, verify_pending):
    endpoints = {(entry['ip'], entry['port']) for entry in policy['endpoints'] if entry['protocol'] == 'udp'}
    report = None
    while time.monotonic() < deadline:
        verify_pending()
        try:
            return clock.observe_chrony(endpoints, authority=authority)
        except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
            report = error
            time.sleep(min(.25, max(0, deadline - time.monotonic())))
    raise Refused('Trusted Chrony wait expired: ' + str(report))


def nft_submit(document, planner, seconds=6):
    run(NFT, '-j', '-f', '-', data=planner.canonical_bytes(document), seconds=seconds)


def retire_member(ticket_id, expected_seal, *, check_binding=None, verify_completed=False,
                  program=PROGRAM, state=STATE, runtime=RUNTIME):
    """Retire one sealed member, or check the bound import without writes."""
    need(not verify_completed or check_binding is not None, 'Verification requires a bound import')
    planner = load_module(program, 'plan-external-migration.py')
    authority = load_module(program, 'f2b-finite-boot-authority.py')
    clock = load_module(program, 'f2b-import-clock.py')
    audit = load_module(program, 'f2b-import-writers.py')
    machine = Path('/etc/machine-id').read_text().strip()
    with owner(runtime, create=check_binding is None):
        seal, policy, hold = enrollment(state, planner, machine)
        need(policy['schema'] in (2, 3), 'Import retirement requires an enrolled ledger')
        need(policy['seal_sha256'] == expected_seal, 'Retirement refers to a different import seal')
        plan = planner.verified_import_seal(seal, policy['seal_sha256'], machine)
        planner.checked_retirements(plan, (ticket_id,))
        if check_binding is not None:
            entry = next(item for item in plan['entries'] if item['source_ticket_id'] == ticket_id)
            need(check_binding == (entry['target_jail'], entry['ip']),
                 'Combined unban jail or address differs from the sealed ticket')
        audit.verify_boot_files(state, policy['writer_pin'], protected_bytes)
        boot = authority.clock(clock.clock_sample())['boot']
        receipt = json.loads(protected_bytes(runtime / (boot + '.target-audited')),
                             object_pairs_hook=planner.unique_object)
        need(receipt == target_receipt(boot, seal, policy), 'No verified import on this boot')
        retired = read_retirements(state, planner, seal, policy)
        already = ticket_id in retired
        if verify_completed:
            need(already, 'Selected import ticket is not recorded as retired')
        elif check_binding is not None:
            need(not already, 'Selected import ticket is already retired')
        if already and not verify_completed:
            sync_retirement_directory(state)
        endpoints = {(entry['ip'], entry['port']) for entry in policy['endpoints'] if entry['protocol'] == 'udp'}
        now, health = clock.observe_chrony(endpoints, authority=authority)
        stamp = time.time_ns()
        current = kernel()
        sampled = time.time_ns()
        need(not table_rows(current, hold['table']), 'Import boot hold remains active')
        def target_without(ids):
            observed = authority.clock(clock.clock_sample())
            uncertainty = authority.verify_health(health, observed)
            need(observed['boot'] == now['boot'] == boot, 'Clock belongs to another boot')
            target = planner.materialize_active_import(plan, seal['review'], observed['wall_ns'], uncertainty,
                                                       retired_ticket_ids=ids)
            return reviewed_target(planner, seal, policy, machine, target)

        updated = retired if already else (*retired, ticket_id)
        if verify_completed:
            verify_target(current, target_without(updated), stamp, sampled)
            return 'IMPORT_RETIREMENT_ALREADY_APPLIED'
        if already:
            try:
                verify_target(current, target_without(updated), stamp, sampled)
            except Refused:
                pass
            else:
                return 'IMPORT_RETIREMENT_ALREADY_APPLIED'

        before = target_without(tuple(item for item in retired if item != ticket_id))
        verify_target(current, before, stamp, sampled)
        member = next((row for row in before['members'] if row['source_ticket_id'] == ticket_id), None)
        need(member is not None, 'Selected import ticket is no longer active')
        if check_binding is not None:
            return 'IMPORT_RETIREMENT_READY'
        if not already:
            persist_retirement(state, planner, seal, policy, retired, ticket_id)
        nft_submit({'nftables': [{'delete': {'element': dict(family='inet', table=before['table'],
                    name=member['set_name'], elem=[member['ip']])}}]}, planner, COMMIT_SECONDS)
        stamp = time.time_ns()
        verify_target(kernel(), target_without(updated), stamp, time.time_ns())
        return 'IMPORT_RETIREMENT_VERIFIED'


def phase(mode, *, program=PROGRAM, state=STATE, runtime=RUNTIME):
    planner = load_module(program, 'plan-external-migration.py')
    authority = load_module(program, 'f2b-finite-boot-authority.py')
    clock = load_module(program, 'f2b-import-clock.py')
    audit = load_module(program, 'f2b-import-writers.py')
    machine = Path('/etc/machine-id').read_text().strip()
    seal, policy, hold = enrollment(state, planner, machine)
    scopes = [row['scope'] for row in seal['review']['jails'].values()]
    boot = authority.clock(clock.clock_sample())['boot']
    prefix = runtime / boot
    with owner(runtime):
        retired = read_retirements(state, planner, seal, policy)
        audit.verify_boot_files(state, policy['writer_pin'], protected_bytes)
        audit.verify_public_listeners(scopes)
        if mode == 'early':
            need(boot != seal['activated_clock']['boot'], 'Run only on a later boot')
            need(not table_rows(kernel(), seal['table']), 'Import table loaded before hold')
            planner.publish(prefix.with_suffix('.hold-intent'), b'pending\n')
            nft_submit(hold['transaction'], planner)
            verified = planner.verify_import_boot_hold(kernel(), hold)
            planner.publish(prefix.with_suffix('.hold'), planner.canonical_bytes(dict(identity=verified, boot=boot)))
            return

        observation = json.loads(protected_bytes(prefix.with_suffix('.hold')))
        def verify_pending():
            need(observation['boot'] == boot and planner.verify_import_boot_hold(kernel(), hold) == observation['identity'],
                 'Original boot hold absent or changed')
        verify_pending()
        need(not table_rows(kernel(), seal['table']), 'Import target is not empty')
        observed, health = read_clock(clock, authority, policy, time.monotonic() + WAIT_SECONDS, verify_pending)
        need(observed['boot'] == boot, 'Clock sample belongs to another boot')
        def restore_target(sample):
            target = planner.restore_import(seal, policy['seal_sha256'], machine, sample, health,
                                             boot_authority=authority, retired_ticket_ids=retired)
            return reviewed_target(planner, seal, policy, machine, target)
        target = restore_target(observed)
        planner.publish(prefix.with_suffix('.restore-intent'), planner.canonical_bytes({
            'plan_sha256': target['plan_sha256'], 'boot': boot}))
        verify_pending()
        fresh = authority.clock(clock.clock_sample())
        need(fresh['boottime_ns'] - observed['boottime_ns'] < COMMIT_SECONDS * NS,
             'Target materialization is stale')
        target = restore_target(fresh)
        nft_submit(target['transaction'], planner, COMMIT_SECONDS)
        start = time.time_ns()
        document = kernel()
        verify_target(document, target, start, time.time_ns())
        need(planner.verify_import_boot_hold(document, hold) == observation['identity'],
             'Boot hold changed during target restore')
        audit.verify_boot_files(state, policy['writer_pin'], protected_bytes)
        need(read_retirements(state, planner, seal, policy) == retired, 'Retirement ledger changed during restore')
        audit.verify_public_listeners(scopes)
        start = time.time_ns()
        document = kernel()
        verify_target(document, target, start, time.time_ns())
        need(planner.verify_import_boot_hold(document, hold) == observation['identity'], 'Boot hold changed before release')
        planner.publish(prefix.with_suffix('.target-audited'), planner.canonical_bytes(
            target_receipt(boot, target, policy)))
        nft_submit({'nftables': [{'delete': {'table': dict(family='inet', name=hold['table'])}}]}, planner)


def main():
    try:
        need(os.geteuid() == 0, 'Run from the reviewed root service')
        need(Path(__file__).resolve().parent == PROGRAM, 'Expected the fixed installed program path')
        if len(sys.argv) == 4 and sys.argv[1] == 'retire':
            print(json.dumps(dict(status=retire_member(sys.argv[2], sys.argv[3]), ticket_id=sys.argv[2])))
        elif len(sys.argv) == 6 and sys.argv[1] == 'retire-check':
            status = retire_member(sys.argv[2], sys.argv[3], check_binding=tuple(sys.argv[4:]))
            print(json.dumps(dict(status=status, ticket_id=sys.argv[2], execution_authorized=False)))
        else:
            need(len(sys.argv) == 2 and sys.argv[1] in ('early', 'restore'),
                 'Expected early, restore, retire TICKET_ID SEAL_SHA256 or '
                 'retire-check TICKET_ID SEAL_SHA256 JAIL IP')
            phase(sys.argv[1])
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print('Import boot refused: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
