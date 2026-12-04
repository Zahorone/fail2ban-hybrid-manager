#!/usr/bin/env python3
"""Build a deterministic directory artifact for the stock lab import CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil


RELEASE = Path(__file__).resolve().parents[1]
PAYLOAD = {
    'f2b-external-import-cli.py': 'scripts/f2b-external-import-cli.py',
    'f2b-external-handoff.py': 'scripts/f2b-external-handoff.py',
    'f2b-import-boot.py': 'scripts/f2b-import-boot.py',
    'plan-external-migration.py': 'tools/plan-external-migration.py',
    'collect-external-native.py': 'tools/collect-external-native.py',
}


def stage(destination):
    files = {name: (RELEASE / source).read_bytes() for name, source in PAYLOAD.items()}
    manifest = dict(schema=1, profile='stock-external-import-lab',
                    files={name: hashlib.sha256(wire).hexdigest() for name, wire in files.items()})
    receipt = (json.dumps(manifest, sort_keys=True, separators=(',', ':')) + '\n').encode()
    destination.mkdir()
    try:
        for name, wire in files.items():
            (destination / name).write_bytes(wire)
        (destination / 'MANIFEST.json').write_bytes(receipt)
    except OSError:
        shutil.rmtree(destination)
        raise
    return {'status': 'STOCK_EXTERNAL_IMPORT_CANDIDATE_STAGED', 'files': len(files),
            'manifest_sha256': hashlib.sha256(receipt).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(stage(args.destination), sort_keys=True))
    except OSError as error:
        parser.exit(2, f'Stock import package refused: {error}\n')


if __name__ == '__main__':
    main()
