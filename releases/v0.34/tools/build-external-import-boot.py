#!/usr/bin/env python3
"""Stage the external import boot lab package and capture read-only writer evidence."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys


RELEASE = Path(__file__).resolve().parents[1]
LIBEXEC = Path('usr/local/libexec/f2b-import-boot')
SYSTEMD = Path('etc/systemd/system')
PROGRAM_FILES = ('f2b-import-boot.py', 'f2b-import-clock.py', 'f2b-finite-boot-authority.py',
                 'f2b-import-writers.py', 'f2b-import-preflight.py')


def module(path):
    spec = importlib.util.spec_from_file_location(path.name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def stage(destination):
    writer = module(RELEASE/'scripts/f2b-import-writers.py')
    payload = {LIBEXEC/name: (RELEASE/'scripts'/name).read_bytes() for name in PROGRAM_FILES}
    payload[LIBEXEC/'plan-external-migration.py'] = (RELEASE/'tools/plan-external-migration.py').read_bytes()
    payload.update({SYSTEMD/name: data for name, data in writer.unit_files().items()})
    manifest = dict(schema=1, profile='external-import-lab',
                    files={path.as_posix(): hashlib.sha256(data).hexdigest() for path, data in payload.items()})
    manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(',', ':'))+'\n').encode()
    destination.mkdir()
    try:
        for path, data in payload.items():
            target = destination / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(0o644)
        (destination/'MANIFEST.json').write_bytes(manifest_bytes)
    except OSError:
        shutil.rmtree(destination)
        raise
    return dict(status='LAB_IMPORT_BOOT_BUNDLE_STAGED', files=len(payload), manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
                installed=False, execution_authorized=False)


def capture_writers(output):
    # The capture is evidence for review; it never installs or approves a pin.
    boot = module(RELEASE/'scripts/f2b-import-boot.py')
    writer = module(RELEASE/'scripts/f2b-import-writers.py')
    planner = module(RELEASE/'tools/plan-external-migration.py')
    original = writer.snapshot(boot.protected_bytes)
    boot.need(original == writer.snapshot(boot.protected_bytes), 'Writer inventory changed during observation')
    data = planner.canonical_bytes(original)
    planner.publish(output, data)
    return dict(status='LAB_IMPORT_BOOT_WRITERS_CAPTURED', writer_sha256=hashlib.sha256(data).hexdigest(),
                reviewed=False, execution_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('build', 'capture-writers'))
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        result = stage(args.output) if args.mode == 'build' else capture_writers(args.output)
        print(json.dumps(result, sort_keys=True))
    except (ValueError, OSError) as error:
        print('Import boot package refused: ' + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
