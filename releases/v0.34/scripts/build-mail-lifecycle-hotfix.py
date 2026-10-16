#!/usr/bin/python3
"""Deterministic generic standalone archive, never local generated overrides."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
FILES = ('scripts/install-mail-lifecycle-hotfix.py', 'scripts/lab-nft-snapshot.py', 'docs/MAIL-LIFECYCLE-HOTFIX.md')


def git(*args): return subprocess.check_output(['git', '-C', str(REPO), *args])


def build(output):
    if git('status', '--porcelain', '--untracked-files=no').strip(): raise ValueError('Build requires clean committed HEAD')
    spec = importlib.util.spec_from_file_location('publication', REPO / 'scripts/check-publication-safety.py')
    policy = importlib.util.module_from_spec(spec); spec.loader.exec_module(policy)
    commit = git('rev-parse', 'HEAD').decode().strip(); files = {}
    for name in FILES:
        content = (ROOT / name).read_bytes()
        if content != git('show', 'HEAD:releases/v0.34/' + name): raise ValueError('Uncommitted payload')
        if policy.findings(content.decode(), name): raise ValueError('Publication safety refused generic payload')
        files[name] = content
    files['MAIL-LIFECYCLE-MANIFEST.json'] = (json.dumps({'schema': 'mail-lifecycle-v1', 'source_commit': commit,
        'files': {name: hashlib.sha256(content).hexdigest() for name, content in files.items()}}, sort_keys=True, indent=2) + '\n').encode()
    files['SHA256SUMS'] = ''.join(hashlib.sha256(data).hexdigest() + '  ' + name + '\n' for name, data in sorted(files.items())).encode()
    with output.open('xb') as stream, gzip.GzipFile(fileobj=stream, mode='wb', filename='', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for name, content in sorted(files.items()):
                info = tarfile.TarInfo('f2b-mail-lifecycle-' + commit[:7] + '/' + name)
                info.size = len(content); info.mode = 0o644; archive.addfile(info, io.BytesIO(content))
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    output.with_name(output.name + '.sha256').write_text(digest + '  ' + output.name + '\n')
    print(json.dumps({'commit': commit, 'sha256': digest, 'archive': output.name}, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('output', type=Path)
    build(parser.parse_args().output)
