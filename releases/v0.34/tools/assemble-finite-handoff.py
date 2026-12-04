#!/usr/bin/env python3
"""Freeze reviewed prototype sources as data; never install or execute them."""
import argparse
import ast
import configparser
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD_NAMES = frozenset(('api-handoff api approval-reader authority base effect '
    'fence fixture held join member native normal-callback normal-completion '
    'normal-exercise normal-job normal-policy observer permit prepare reference '
    'routine saver scope selector self-owner source-approval source-start-io '
    'start-helper start-runner sync tracked').split())
FAULT_CHANGED = frozenset(('api-handoff fixture normal-callback normal-exercise start-runner').split())
FAULT_ADDED = frozenset(('normal-core', 'normal-fault-hook'))
READINESS = dict(installable=False, ready_for_apply=False, release_acceptance=False,
    production_writer_graph_closed=False, archive_runtime_qualified=False)
SOURCE_FILES = (
    'config/jail.local', 'actions/docker-sync-hook.conf',
    'actions/nftables-multiport.conf', 'actions/nftables-recidive.conf',
    'scripts/f2b-docker-hook.sh', 'scripts/f2b-ipv6-sync.py',
    'scripts/f2b-save-owned-tables.py', 'scripts/f2b-wrapper-v034.sh',
    'config/upgrade-sync.cron', 'scripts/boot-contract.py',
    'scripts/upgrade-v033-v034.py', 'scripts/fresh-install.py',
    'scripts/01-install-nftables-v034.sh', 'scripts/04-install-docker-block-v034.sh',
    'scripts/07-setup-docker-sync-cron-v034.sh',
)
GAPS = (
    ('installed-manualblock-profile', 'Map the private action/profile to reviewed installed actions without changing finite expiry or scope.'),
    ('clean-profile-repair-refusal', 'Integrate the explicit repair-refusal configuration without the test injection wrapper; qualify that clean configuration.'),
    ('docker-hook', 'Route the installed Docker ban/unban hook through the same admission and original-expiry authority.'),
    ('multiport-and-recidive', 'Cover participating raw callbacks, family deduplication and scoped lifecycle paths.'),
    ('scheduled-entrypoints', 'Replace only actually installed jobs after review; three supported roles do not imply three installed jobs.'),
    ('manual-cli-and-direct-helpers', 'Guard participating direct CLI, reconciliation and persistence paths; the prototype wrapper alone does not close them.'),
    ('unit-and-boot-entrypoints', 'Integrate reviewed start/stop/reload/cold-restore supervision; private namespace tests are not PID1/boot acceptance.'),
    ('exact-artifact-and-platform', 'Qualify the assembled candidate, explicit recovery and representative VM/packet/boot profiles.'),
)
README = b"""# Finite handoff development sources

NON-INSTALLABLE PROTOTYPE. No apply command or host launcher is included.
payload/ contains the clean reviewed private prototype sources unchanged.
validation/fault-overlay/ is test injection data, NEVER an installation payload.
Its manifest describes the exact overlay used by the private fault qualification.

The supplied operator reports are provenance claims, not independently verified
root evidence. Component results do not qualify this new assembled archive.
Read WRITER-COVERAGE.json before planning integration. Runtime modules retain
private fixture paths/assumptions; do not copy them into production locations.
Source syntax, hashes and fixed loader targets do not prove global writer closure.
No code in this archive was imported or executed by the assembler/verifier.

New manualblock policy:30d2592000s; existing finite original ends preserved.
Third-party permanent migration is separate: default365d31536000s from immutable
UTC decision, explicit approval for retained permanence. Not implemented here.
"""


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_modules(payload):
    for name, source in payload.items():
        need(type(source) is str and 0 < len(source.encode()) <= 262144, 'Module byte bound')
        ast.parse(source, filename=name)
        need(not any(token in source for token in ('/Users/', '/home/', '/var/backups/mb',
             'BEGIN OPENSSH PRIVATE KEY', 'plugin://')), 'Private host/source data in module: ' + name)


def read(path, maximum=4 * 1024 * 1024):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        meta = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                          s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             not before.st_mode & 0o022, 'Original regular input, no shared-write or link')
        raw = stream.read(maximum + 1)
        need(0 < len(raw) == before.st_size <= maximum and
             meta(before) == meta(os.fstat(stream.fileno())) == meta(path.lstat()),
             'Input changed or exceeded byte bound')
    return raw


def literal_payload(raw, expected_sha, names):
    need(type(expected_sha) is str and re.fullmatch('[0-9a-f]{64}', expected_sha), 'Exact reviewed source digest')
    need(sha(raw) == expected_sha, 'Source bootstrap digest differs')
    values = {}
    for node in ast.parse(raw.decode()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('PAYLOADS', 'PINS'):
                need(name not in values, 'Duplicate literal inventory')
                try:
                    values[name] = ast.literal_eval(node.value)
                except (ValueError, TypeError, SyntaxError) as exc:
                    raise Refused('Inventory must be literal data, never executable') from exc
    need(set(values) == {'PAYLOADS', 'PINS'}, 'Complete literal source and pin inventory')
    payload, pins = values['PAYLOADS'], values['PINS']
    expected = {name + '.py' for name in names}
    need(type(payload) is dict and type(pins) is dict and set(payload) == set(pins) == expected,
         'Exact allowlisted module inventory')
    for name, source in payload.items():
        need(type(source) is str and 0 < len(source.encode()) <= 262144 and
             pins[name] == sha(source.encode()), 'Module source/pin mismatch: ' + name)
    validate_modules(payload)  # syntax only, no imports/compile execution
    return payload


def dependencies(payload):
    fixed, dynamic = {}, []
    for name, source in sorted(payload.items()):
        found = set()
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Call):
                continue
            loader = ((isinstance(node.func, ast.Name) and node.func.id in ('load', 'load_source', 'sealed')) or
                      (isinstance(node.func, ast.Attribute) and node.func.attr in ('load', 'load_source')))
            if not loader or not node.args:
                continue
            arg = node.args[0]
            if isinstance(arg, ast.BinOp):
                arg = arg.right
            if isinstance(arg, ast.Constant) and type(arg.value) is str:
                target = arg.value if arg.value.endswith('.py') else arg.value + '.py'
                need(target in payload, 'Missing fixed loader dependency: ' + name + ' -> ' + target)
                found.add(target)
            else:
                dynamic.append(dict(module=name, line=node.lineno))
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'SOURCE_PINS':
                pins = ast.literal_eval(node.value)
                need(type(pins) is dict and all(k in payload and v == sha(payload[k].encode()) for k, v in pins.items()),
                     'Embedded sealed-source inventory differs: ' + name)
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ('CORE_SHA', 'HOOK_SHA'):
                target = {'CORE_SHA': 'normal-core.py', 'HOOK_SHA': 'normal-fault-hook.py'}[node.targets[0].id]
                need(target in payload and ast.literal_eval(node.value) == sha(payload[target].encode()),
                     'Embedded fixture delegate pin differs: ' + name)
        fixed[name] = sorted(found)
    return dict(fixed_load_targets=fixed, dynamic_dispatch_sites=dynamic,
                dynamic_dispatch_proven_closed=False)


def evidence(raw, status, modes):
    value = json.loads(raw)
    report = value.get('report') if type(value) is dict else None
    need(type(report) is dict and report.get('status') == status and report.get('passed') is True and
         report.get('error') is None and report.get('post_error') is None, 'Expected operator report claim')
    need([p.get('mode') for p in report.get('phases', [])] == modes and
         all(p.get('passed') is True for p in report['phases']), 'Expected bounded report phases')
    need(report.get('ready_for_apply') is False and report.get('release_acceptance') is False,
         'Component evidence must not claim deployment readiness')
    return dict(input_sha256=sha(raw), status=report['status'], modes=modes,
                evidence_kind='SUPPLIED_OPERATOR_REPORT_NOT_INDEPENDENT_ATTESTATION')


def coverage(root, payload):
    inventory = {}
    for name in SOURCE_FILES:
        raw = read(Path(root) / name)
        inventory[name] = dict(sha256=sha(raw), bytes=len(raw))
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(read(Path(root) / 'config/jail.local').decode())
    shared = {}
    for module, source in (('sync.py', 'scripts/f2b-ipv6-sync.py'), ('saver.py', 'scripts/f2b-save-owned-tables.py')):
        pin = sha(payload[module].encode())
        shared[module] = dict(candidate_sha256=pin, repository_source=source,
            working_tree_sha256=inventory[source]['sha256'], same_bytes=pin == inventory[source]['sha256'],
            qualified_usage='PRIVATE_FIXED_WRAPPER_DEPENDENCY_ONLY', default_entrypoint_qualified=False,
            replacement_authorized=False)
    return dict(schema=1, source_kind='WORKING_TREE_FILES_NOT_LIVE_HOST_INVENTORY',
        repository_sources=inventory, supported_job_roles=['runtime-sync-save', 'docker-validate', 'docker-full'],
        working_tree_manualblock_bantime=config.get('manualblock', 'bantime', fallback=None),
        candidate_shared_dependencies=shared,
        installed_job_roles=None, installed_writer_inventory_current=False,
        qualified_scope='PRIVATE_FINITE_MANUALBLOCK_SELECTED_DEFAULT_API_AND_FIXED_JOBS',
        gaps=[dict(id=key, requirement=text, closed=False) for key, text in GAPS],
        production_writer_graph_closed=False, ready_for_apply=False)


def assemble(normal_raw, normal_sha, fault_raw, fault_sha, normal_report, fault_report, root=ROOT):
    normal = literal_payload(normal_raw, normal_sha, PAYLOAD_NAMES)
    fault = literal_payload(fault_raw, fault_sha, PAYLOAD_NAMES | FAULT_ADDED)
    changed = {name for name in normal if normal[name] != fault[name]}
    need(changed == {name + '.py' for name in FAULT_CHANGED}, 'Unexpected fault overlay changes')
    need(fault['normal-core.py'] == normal['normal-callback.py'], 'Fault overlay must retain exact clean callback core')
    normal_graph, fault_graph = dependencies(normal), dependencies(fault)
    claims = dict(normal=evidence(normal_report, 'PRIVATE_NORMAL_PROFILE_HANDOFF_GATE_PASS', ['forward', 'ack-loss']),
                  fault=evidence(fault_report, 'PRIVATE_NORMAL_COMPLETION_FAULTS_GATE_PASS', ['forward']))
    files = {'README.md': README, 'WRITER-COVERAGE.json': encoded(coverage(root, normal)),
             'DEPENDENCIES.json': encoded(dict(normal=normal_graph, fault_validation=fault_graph))}
    files.update({'payload/' + k: v.encode() for k, v in normal.items()})
    overlay = sorted(changed | {name + '.py' for name in FAULT_ADDED})
    files.update({'validation/fault-overlay/' + k: fault[k].encode() for k in overlay})
    files['validation/FAULT-OVERLAY.json'] = encoded(dict(schema=1, kind='TEST_INJECTION_ONLY_NOT_INSTALLATION',
        changed=sorted(changed), added=sorted({name + '.py' for name in FAULT_ADDED}),
        reconstructed_module_pins={k: sha(v.encode()) for k, v in sorted(fault.items())}))
    inventory = {name: dict(sha256=sha(raw), bytes=len(raw)) for name, raw in sorted(files.items())}
    unsigned = dict(schema=1, kind='FINITE_HANDOFF_NONINSTALLABLE_DEVELOPMENT_SOURCES',
        readiness=READINESS, provenance=dict(assembler_source_sha256=sha(read(Path(__file__))), normal_bootstrap_sha256=normal_sha,
        fault_bootstrap_sha256=fault_sha, supplied_claims=claims), files=inventory)
    identity = sha(encoded(unsigned))
    manifest = dict(unsigned, artifact_id=identity)
    files['MANIFEST.json'] = encoded(manifest)
    prefix = 'f2b-finite-handoff-prototype-' + identity[:12]
    out = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=out, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
            for name, raw in sorted(files.items()):
                entry = tarfile.TarInfo(prefix + '/' + name)
                entry.size, entry.mode, entry.mtime = len(raw), 0o644, 0
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ''
                archive.addfile(entry, io.BytesIO(raw))
    raw = out.getvalue()
    verify(raw)
    return raw, manifest, prefix


def verify(raw):
    need(0 < len(raw) <= 8 * 1024 * 1024, 'Archive byte bound')
    files, prefix, total = {}, None, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        for member in archive:
            parts = PurePosixPath(member.name).parts
            need(member.isfile() and not member.issym() and not member.islnk() and
                 not member.name.startswith('/') and '\\' not in member.name and '..' not in parts and
                 len(parts) >= 2 and re.fullmatch('f2b-finite-handoff-prototype-[0-9a-f]{12}', parts[0]),
                 'Only bounded canonical regular members')
            need(member.mode == 0o644 and member.uid == member.gid == member.mtime == 0,
                 'Only canonical source-file metadata')
            if prefix is None:
                prefix = parts[0]
            need(parts[0] == prefix and 0 <= member.size <= 1048576 and len(files) < 128, 'Archive member bound')
            name = '/'.join(parts[1:])
            need(name not in files and member.name == prefix + '/' + name, 'Duplicate/noncanonical archive member')
            total += member.size
            need(total <= 16 * 1024 * 1024, 'Expanded archive byte bound')
            files[name] = archive.extractfile(member).read(member.size + 1)
            need(len(files[name]) == member.size, 'Member size differs')
    need('MANIFEST.json' in files, 'Manifest missing')
    manifest = json.loads(files.pop('MANIFEST.json'))
    need(type(manifest) is dict and set(manifest) == {'schema', 'kind', 'readiness', 'provenance', 'files', 'artifact_id'} and
         type(manifest['schema']) is int and manifest['schema'] == 1 and
         manifest['kind'] == 'FINITE_HANDOFF_NONINSTALLABLE_DEVELOPMENT_SOURCES' and manifest['readiness'] == READINESS and
         all(type(v) is bool and v is False for v in manifest['readiness'].values()),
         'Non-installable development scope is mandatory')
    unsigned = {k: v for k, v in manifest.items() if k != 'artifact_id'}
    need(manifest['artifact_id'] == sha(encoded(unsigned)) and prefix.endswith(manifest['artifact_id'][:12]), 'Artifact identity differs')
    need(set(files) == set(manifest['files']), 'Inventory members differ')
    expected_names = ({'README.md', 'WRITER-COVERAGE.json', 'DEPENDENCIES.json', 'validation/FAULT-OVERLAY.json'} |
        {'payload/' + v + '.py' for v in PAYLOAD_NAMES} |
        {'validation/fault-overlay/' + v + '.py' for v in FAULT_CHANGED | FAULT_ADDED})
    need(set(files) == expected_names, 'Only allowlisted source/report files')
    for name, value in files.items():
        need(manifest['files'][name] == dict(sha256=sha(value), bytes=len(value)), 'Member bytes differ: ' + name)
    payload = {k[len('payload/'):]: v.decode() for k, v in files.items() if k.startswith('payload/')}
    need(set(payload) == {v + '.py' for v in PAYLOAD_NAMES}, 'Exact clean payload inventory')
    validate_modules(payload)
    normal_graph = dependencies(payload)
    overlay = json.loads(files['validation/FAULT-OVERLAY.json'])
    need(overlay.get('schema') == 1 and overlay.get('kind') == 'TEST_INJECTION_ONLY_NOT_INSTALLATION' and
         set(overlay.get('changed', [])) == {v + '.py' for v in FAULT_CHANGED} and
         set(overlay.get('added', [])) == {v + '.py' for v in FAULT_ADDED}, 'Exact bounded test overlay')
    fault = dict(payload)
    fault.update({k[len('validation/fault-overlay/'):]: v.decode() for k, v in files.items() if k.startswith('validation/fault-overlay/')})
    need(set(fault) == {v + '.py' for v in PAYLOAD_NAMES | FAULT_ADDED} and
         overlay['reconstructed_module_pins'] == {k: sha(v.encode()) for k, v in sorted(fault.items())} and
         fault['normal-core.py'] == payload['normal-callback.py'], 'Reconstructed validation bytes differ')
    need({k for k in payload if fault[k] != payload[k]} == {v + '.py' for v in FAULT_CHANGED}, 'Exact actual overlay differences')
    validate_modules(fault)
    need(json.loads(files['DEPENDENCIES.json']) == dict(normal=normal_graph, fault_validation=dependencies(fault)), 'Loader inventory differs')
    writer = json.loads(files['WRITER-COVERAGE.json'])
    need(writer.get('ready_for_apply') is False and writer.get('production_writer_graph_closed') is False and
         writer.get('installed_writer_inventory_current') is False and writer.get('installed_job_roles') is None and
         writer.get('gaps') == [dict(id=k, requirement=v, closed=False) for k, v in GAPS], 'Writer gaps must not be promoted')
    need(set(writer.get('repository_sources', {})) == set(SOURCE_FILES), 'Exact working-tree source inventory')
    for module, source in (('sync.py', 'scripts/f2b-ipv6-sync.py'), ('saver.py', 'scripts/f2b-save-owned-tables.py')):
        pin = sha(payload[module].encode())
        need(writer['candidate_shared_dependencies'][module] == dict(candidate_sha256=pin,
            repository_source=source, working_tree_sha256=writer['repository_sources'][source]['sha256'],
            same_bytes=pin == writer['repository_sources'][source]['sha256'],
            qualified_usage='PRIVATE_FIXED_WRAPPER_DEPENDENCY_ONLY', default_entrypoint_qualified=False,
            replacement_authorized=False), 'No default helper entrypoint or replacement grant')
    return manifest


def write_new_or_identical(path, raw):
    path = Path(path)
    if os.path.lexists(path):
        need(read(path, 8 * 1024 * 1024) == raw, 'Existing different artifact; no overwrite')
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=Path, help='Read-only validation; no extraction or execution')
    for key in ('normal-bootstrap', 'fault-bootstrap', 'normal-report', 'fault-report', 'output-dir'):
        parser.add_argument('--' + key, type=Path)
    for key in ('normal-sha256', 'fault-sha256'):
        parser.add_argument('--' + key)
    args = parser.parse_args()
    if args.verify:
        need(all(getattr(args, k) is None for k in ('normal_bootstrap', 'fault_bootstrap', 'normal_report', 'fault_report', 'output_dir', 'normal_sha256', 'fault_sha256')), 'Verify has no build inputs')
        manifest = verify(read(args.verify, 8 * 1024 * 1024))
        print(json.dumps(dict(status='PROTOTYPE_SOURCE_BUNDLE_VALID', artifact_id=manifest['artifact_id'], **READINESS), sort_keys=True))
        return
    need(all(getattr(args, k) is not None for k in ('normal_bootstrap', 'fault_bootstrap', 'normal_report', 'fault_report', 'output_dir', 'normal_sha256', 'fault_sha256')), 'All pinned build inputs required')
    raw, manifest, prefix = assemble(read(args.normal_bootstrap), args.normal_sha256,
        read(args.fault_bootstrap), args.fault_sha256, read(args.normal_report), read(args.fault_report))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    path = args.output_dir / (prefix + '.tar.gz')
    receipt = dict(kind=manifest['kind'], artifact_id=manifest['artifact_id'], archive=path.name,
                   archive_sha256=sha(raw), archive_bytes=len(raw), readiness=READINESS)
    write_new_or_identical(path, raw)
    write_new_or_identical(path.with_suffix('.json'), encoded(receipt))
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Refused, OSError, ValueError, SyntaxError, tarfile.TarError) as exc:
        raise SystemExit('REFUSED: ' + str(exc))
