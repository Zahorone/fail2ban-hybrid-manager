#!/usr/bin/env python3
"""Run the reviewed stock import lifecycle in the isolated lab profile."""

import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import sqlite3
import stat
import subprocess
import time
from zoneinfo import ZoneInfo


PROGRAMS = {'f2b-external-import-cli.py', 'f2b-external-handoff.py', 'f2b-import-boot.py',
            'collect-external-native.py', 'plan-external-migration.py'}
PROFILE = 'stock-external-import-lab'


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def protected(path, directory=False):
    need(path.is_absolute() and '..' not in path.parts, 'Expected absolute normalized path')
    for location in (*path.parents, path):
        meta = location.lstat()
        if location != path or directory:
            need(stat.S_ISDIR(meta.st_mode), 'Expected directory: ' + str(location))
        else:
            need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, 'Expected regular file: ' + str(location))
        need(meta.st_uid == 0 and not meta.st_mode & 0o022, 'Unprotected path: ' + str(location))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(path, wire):
    spec = importlib.util.spec_from_file_location(path.name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(wire, str(path), 'exec'), module.__dict__)
    return module


def bundle(directory, pin):
    manifest_path = directory / 'MANIFEST.json'
    protected(manifest_path)
    manifest_wire = manifest_path.read_bytes()
    need(digest(manifest_wire) == pin, 'Package manifest differs from trusted pin')
    manifest = json.loads(manifest_wire)
    need(set(manifest) == {'schema', 'profile', 'files'} and manifest['schema'] == 1 and
         manifest['profile'] == PROFILE and set(manifest['files']) == PROGRAMS and
         {path.name for path in directory.iterdir()} == PROGRAMS | {'MANIFEST.json'}, 'Unexpected package layout')
    files = {}
    for name in sorted(PROGRAMS):
        path = directory / name
        protected(path)
        wire = path.read_bytes()
        need(digest(wire) == manifest['files'][name], 'Package member digest differs: ' + name)
        files[name] = wire
    return files


def namespaces():
    return {name: os.readlink('/proc/self/ns/' + name) for name in ('mnt', 'pid', 'net')}


def config_files(boot, directory):
    boot.protected(directory, directory=True)
    hashes = {}
    for path in sorted(directory.rglob('*')):
        if stat.S_ISDIR(path.lstat().st_mode):
            boot.protected(path, directory=True)
        else:
            hashes[path.relative_to(directory).as_posix()] = digest(boot.protected_bytes(path))
    need(hashes, 'Missing original Fail2Ban configuration')
    return hashes


class Migration:
    def __init__(self, path, pin, package_pin, planner, collector, boot, handoff):
        self.path = path
        self.planner = planner
        self.collector = collector
        self.boot = boot
        self.handoff = handoff
        self.journal = path / 'handoff'
        self.socket = path / 'f2b.sock'
        self.pidfile = path / 'f2b.pid'
        self.database = path / 'external.sqlite3'
        self.config = path / 'private-conf'
        self.client = ('/usr/bin/fail2ban-client', '-c', str(self.config), '-s', str(self.socket),
                       '-p', str(self.pidfile))
        boot.protected(path, directory=True)
        boot.protected(self.journal, directory=True)
        request = self.read('request.json', pin)
        planner.exact(request, 'profile boot machine namespaces host_namespaces timezone source review plan config',
                      'migration request')
        current = namespaces()
        need(request['profile'] == PROFILE and request['boot'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
             and request['machine'] == Path('/etc/machine-id').read_text().strip()
             and request['namespaces'] == current and set(request['host_namespaces']) == current.keys()
             and all(current[name] != request['host_namespaces'][name] for name in current)
             and Path('/proc/1/comm').read_text().strip().startswith('python3'), 'Expected reviewed private Linux worker')
        self.request = request
        self.transition = {'request_sha256': pin, 'package_sha256': package_pin}
        self.timezone = ZoneInfo(request['timezone'])
        self.source = self.read('source.json', request['source'])
        self.review = self.read('review.json', request['review'])
        self.plan_bytes = boot.protected_bytes(path / 'plan.json')
        self.plan = planner.build_plan(self.source, self.review)
        need(digest(self.plan_bytes) == request['plan'] and self.plan_bytes == planner.canonical_bytes(self.plan),
             'Reviewed migration plan differs')

    def read(self, name, pin=None, *, journal=False):
        directory = self.journal if journal else self.path
        wire = self.boot.protected_bytes(directory / name)
        need(pin is None or digest(wire) == pin, 'Reviewed input digest differs: ' + name)
        data = json.loads(wire, object_pairs_hook=self.planner.unique_object)
        need(wire == self.planner.canonical_bytes(data), 'Noncanonical migration evidence: ' + name)
        return data

    def publish(self, name, record):
        self.planner.publish(self.journal / name, self.planner.canonical_bytes(record))

    def verify_config(self):
        need(config_files(self.boot, self.config) == self.request['config'], 'Original Fail2Ban configuration changed')

    def capture(self, maintenance):
        self.verify_config()
        return self.collector.collect(self.database, self.socket, self.source['source_id'], self.timezone,
                                      stock_nft=True, maintenance=maintenance, local_resolver=True)

    def barrier(self):
        return self.collector.maintenance_binding(self.boot.kernel()['nftables'])

    def closed_history(self):
        need(not os.path.lexists(self.socket) and not os.path.lexists(self.pidfile), 'Original service reopened')
        before = self.collector.read_native(self.database)
        need(before == self.collector.read_native(self.database), 'Closed SQLite changed during read')
        return self.collector.digest(before)

    def check_closed(self):
        self.verify_config()
        record = self.read('closed.json', journal=True)
        measured = self.closed_history()
        need(measured == record['history'], 'Closed SQLite changed after handoff')
        return measured

    def coordinator(self, barrier):
        return self.handoff.Handoff(self.journal, self.source, self.review, self.plan_bytes, barrier,
                                    planner=self.planner, collector=self.collector, boot=self.boot,
                                    closed_history=self.check_closed)

    def apply(self):
        need(not os.path.lexists(self.journal / 'transition.json'), 'Prior migration requires explicit recovery')
        self.planner.verify_current(self.source, self.plan, self.capture(False), int(time.time()))
        table = self.collector.MAINTENANCE_TABLE
        target = self.planner.import_table(self.plan)
        kernel = self.boot.kernel()
        need(not self.boot.table_rows(kernel, table) and not self.boot.table_rows(kernel, target),
             'Existing maintenance or migration table')
        self.publish('transition.json', self.transition)
        commands = [{'create': {'table': {'family': 'inet', 'name': table}}}]
        commands.extend({'add': {'chain': dict(family='inet', table=table, name=hook, type='filter',
                                               hook=hook, prio=-300, policy='drop')}}
                        for hook in ('input', 'forward'))
        self.boot.nft_submit({'nftables': commands}, self.planner)
        barrier = self.barrier()
        self.publish('barrier.json', barrier)
        self.planner.verify_current(self.source, self.plan, self.capture(True), int(time.time()))
        client, pid = self.collector.trusted_daemon(self.socket)
        client.close()
        need(self.boot.protected_bytes(self.pidfile).decode().strip() == str(pid), 'Unexpected source process identity')
        fd = os.pidfd_open(pid)
        try:
            subprocess.run((*self.client, 'stop'), check=True, capture_output=True, timeout=16)
            wait = select.poll()
            wait.register(fd, select.POLLIN)
            need(wait.poll(5000), 'Original Fail2Ban process has not exited')
        finally:
            os.close(fd)
        history = self.closed_history()
        need(history == self.plan['native_history_sha256'], 'Closed native history differs')
        self.publish('closed.json', {'history': history})
        tx = self.coordinator(barrier)
        tx.submit_once()
        tx.release()
        return {'status': 'TARGET_VERIFIED_AND_OPEN', 'table': target}

    def recover(self, mode, approval, pin):
        need(self.read('transition.json', journal=True) == self.transition, 'Original review or package differs')
        tx = self.coordinator(self.read('barrier.json', journal=True))
        if mode == 'recover-target':
            tx.reconcile(approval, pin)
            tx.release()
            return {'status': 'COMMITTED_TARGET_VERIFIED_AND_OPEN'}
        def start():
            self.verify_config()
            subprocess.run((*self.client, 'start'), check=True, capture_output=True, timeout=16)
            deadline = time.monotonic() + 10
            while True:
                try:
                    self.planner.verify_current(self.source, self.plan, self.capture(True), int(time.time()))
                    break
                except (ValueError, OSError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.2)
        tx.recover_source(approval, pin, start, lambda: self.capture(True))
        return {'status': 'ORIGINAL_SOURCE_VERIFIED_AND_OPEN'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('apply', 'recover-target', 'recover-source'))
    parser.add_argument('--package-pin', required=True)
    parser.add_argument('--job', type=Path, required=True)
    parser.add_argument('--review-pin', required=True)
    parser.add_argument('--approval-pin')
    args = parser.parse_args()
    try:
        need(os.geteuid() == 0, 'Root is required in the reviewed lab worker')
        need((args.mode != 'apply') == bool(args.approval_pin), 'Recovery requires an explicit approval pin')
        directory = Path(__file__).absolute().parent
        files = bundle(directory, args.package_pin)
        migration = Migration(args.job, args.review_pin, args.package_pin, *(
            load(directory / name, files[name]) for name in ('plan-external-migration.py',
                'collect-external-native.py', 'f2b-import-boot.py', 'f2b-external-handoff.py')))
        lock_dir = args.job / 'private-locks'
        migration.boot.protected(lock_dir, directory=True)
        need(lock_dir.samefile('/run/lock'), 'Expected the reviewed private writer lock mount')
        with ExitStack() as stack:
            stack.enter_context(migration.boot.owner(migration.journal))
            for name in ('f2b-upgrade.lock', 'f2b-runtime-sync.lock'):
                path = lock_dir / name
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                stream = stack.enter_context(os.fdopen(fd, 'rb'))
                need(os.path.samestat(os.fstat(stream.fileno()), migration.boot.protected(path)), 'Writer lock inode changed')
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.mode == 'apply':
                result = migration.apply()
            else:
                approval = migration.read('approval.json', args.approval_pin)
                result = migration.recover(args.mode, approval, args.approval_pin)
        print(json.dumps(dict(result, package_sha256=args.package_pin), sort_keys=True))
        return 0
    except (ValueError, KeyError, TypeError, OSError, ImportError, sqlite3.Error,
            subprocess.SubprocessError) as error:
        print(json.dumps({'status': 'REFUSED', 'reason': str(error)}, sort_keys=True))
        return 20


if __name__ == '__main__':
    raise SystemExit(main())
