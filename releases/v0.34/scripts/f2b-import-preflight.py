#!/usr/bin/python3
"""Read-only preinstallation checks for the lab import boot package."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys


LIBEXEC = Path('usr/local/libexec/f2b-import-boot')
SYSTEMD = Path('etc/systemd/system')


def need(value, message):
    if not value:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def module(path):
    spec = importlib.util.spec_from_file_location(path.name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def verify_bundle(bundle, pin):
    manifest = (bundle / 'MANIFEST.json').read_bytes()
    need(re.fullmatch('[0-9a-f]{64}', pin) and digest(manifest) == pin, 'Bundle manifest differs from its trusted pin')
    expected = json.loads(manifest)
    need(set(expected) == {'schema', 'profile', 'files'} and expected['schema'] == 1 and
         expected['profile'] == 'external-import-lab', 'Unknown boot package format')
    entries = {}
    for path in bundle.rglob('*'):
        need(not path.is_symlink(), 'Symlink in boot package')
        if path.is_file() and path != bundle / 'MANIFEST.json':
            entries[path.relative_to(bundle).as_posix()] = digest(path.read_bytes())
        else:
            need(path.is_dir() or path == bundle/'MANIFEST.json', 'Special object in boot package')
    need(entries == expected['files'], 'Boot package file manifest differs')
    for relative in entries:
        name = PurePosixPath(relative)
        need(name.parts[:len(LIBEXEC.parts)] == LIBEXEC.parts or name.parts[:len(SYSTEMD.parts)] == SYSTEMD.parts,
             'Unsupported path in boot package')
    return expected


def verify_unit_graph(bundle, writer):
    units = bundle / SYSTEMD
    for name, content in writer.unit_files().items():
        need((units/name).read_bytes() == content and not (Path('/etc/systemd/system')/name).exists(),
             'Missing staged unit or installed path collision: ' + name)
    env = dict(os.environ, SYSTEMD_UNIT_PATH=str(units)+':', LC_ALL='C')
    result = subprocess.run(('/usr/bin/systemd-analyze', 'verify', '--man=no', writer.HOLD, writer.RESTORE, *writer.UNITS),
                            env=env, capture_output=True, timeout=20, text=True)
    need(result.returncode == 0 and 'ordering cycle' not in (result.stdout+result.stderr).lower(),
         'Staged boot graph refused: ' + result.stderr[-2400:])


def require_protected_bundle(bundle):
    need(bundle.is_absolute() and '..' not in bundle.parts and os.geteuid() == 0,
         'Run preinstallation check as root on an absolute staging path')
    for directory in (*bundle.parents, bundle):
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             'Untrusted bundle directory: ' + str(directory))
    for path in bundle.rglob('*'):
        info = path.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022 and
             (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
             'Untrusted bundle member: ' + str(path))


def preinstall(bundle, state, manifest_pin):
    require_protected_bundle(bundle)
    manifest = verify_bundle(bundle, manifest_pin)
    program = bundle / LIBEXEC
    boot = module(program/'f2b-import-boot.py')
    for name, pin in manifest['files'].items():
        need(digest(boot.protected_bytes(bundle / name)) == pin, 'Unprotected or changed bundle member: ' + name)
    planner = boot.load_module(program, 'plan-external-migration.py')
    writer = boot.load_module(program, 'f2b-import-writers.py')
    verify_unit_graph(bundle, writer)
    clock = boot.load_module(program, 'f2b-import-clock.py')
    authority = boot.load_module(program, 'f2b-finite-boot-authority.py')
    machine = Path('/etc/machine-id').read_text().strip()
    seal, policy, hold = boot.enrollment(state, planner, machine)
    need(not boot.read_retirements(state, planner, seal, policy),
         'Preinstallation requires an empty import retirement ledger')
    need(clock.clock_sample()['boot'] == seal['activated_clock']['boot'],
         'Preinstallation expects the independently verified import on this boot')
    writer.verify_preinstall(state, policy['writer_pin'], boot.protected_bytes)
    writer.verify_public_listeners([row['scope'] for row in seal['review']['jails'].values()])
    latest, health = clock.observe_chrony({
        (entry['ip'], entry['port']) for entry in policy['endpoints'] if entry['protocol'] == 'udp'
    }, authority=authority)
    uncertainty = authority.verify_health(health, latest)
    plan = planner.verified_import_seal(seal, policy['seal_sha256'], machine)
    target = planner.materialize_active_import(plan, seal['review'], latest['wall_ns'], uncertainty)
    target = boot.reviewed_target(planner, seal, policy, machine, target)
    begin = clock.clock_sample()['wall_ns']
    document = boot.kernel()
    boot.verify_target(document, target, begin, clock.clock_sample()['wall_ns'])
    need(not boot.table_rows(document, hold['table']), 'Unresolved boot hold is already present')
    return dict(status='LAB_IMPORT_BOOT_PREINSTALL_VERIFIED', manifest_sha256=manifest_pin,
                writer_sha256=policy['writer_pin'], boot=latest['boot'],
                synchronized_clock_uncertainty_ns=uncertainty,
                execution_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('state', type=Path)
    parser.add_argument('manifest_pin')
    args = parser.parse_args()
    try:
        print(json.dumps(preinstall(args.bundle, args.state, args.manifest_pin), sort_keys=True))
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print('Import boot preinstallation refused: ' + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
