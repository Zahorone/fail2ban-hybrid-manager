"""One-shot combined unban action for a dedicated synthetic Fail2Ban daemon."""
from contextlib import closing
from functools import wraps
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time

from fail2ban.server.action import ActionBase
from fail2ban.server.actions import Actions
from fail2ban.server.observer import ObserverThread


PINS = {
    'actions.py': '711a642e11318566931fdfa6e1b8f2e80ef6a627425348ee8b2e848572965b53',
    'banmanager.py': '48f8dc152458a78778ace8b8fabc12a30b26e84a028e57c2f70d3a047f01c48d',
    'observer.py': '4b09ac3276a676d0b0789d1ccd4d854be741aa6bf34c46ca6a32e536d5ad7596',
}
JAIL = 'pilot-a-import'
PORT = 18444
ACTION = 'combined-pilot'
DOCUMENTATION = tuple(ipaddress.ip_network(network) for network in
                      ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'))


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def load(path, data):
    spec = importlib.util.spec_from_file_location(path.name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(data, str(path), 'exec'), module.__dict__)
    return module


def predecessor_stopped(pid):
    try:
        status = Path(f'/proc/{pid}/status').read_text().splitlines()
    except FileNotFoundError:
        return True
    return any(line.startswith('State:') and line.split()[1] == 'Z' for line in status)


def client_reply(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except ValueError as error:
            # Fail2Ban serializes errors over the socket. Private module types are not portable.
            if type(error) is ValueError:
                raise
            raise ValueError(str(error)) from error
    return call


class Action(ActionBase):
    def __init__(self, jail, name, profile):
        super().__init__(jail, name)
        need(os.geteuid() == 0 and jail.name == JAIL and name == ACTION, 'Dedicated pilot jail required')
        root = Path(profile).parent
        boot = root / 'policy' / 'f2b-import-boot.py'
        # Establish the bootstrap file identity before executing it.
        for parent in boot.parents:
            info = parent.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                 'Untrusted pilot directory')
        info = boot.lstat()
        need(boot.is_absolute() and '..' not in boot.parts and stat.S_ISREG(info.st_mode) and
             info.st_uid == 0 and not info.st_mode & 0o022 and info.st_nlink == 1, 'Untrusted pilot code')
        with os.fdopen(os.open(boot, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
            need(os.path.samestat(info, os.fstat(stream.fileno())), 'Pilot code replaced')
            self._boot = load(boot, stream.read())
        self._planner = self._boot.load_module(boot.parent, 'plan-external-migration.py')
        self._collector = self._boot.load_module(boot.parent, 'collect-external-native.py')
        self._native = self._boot.load_module(boot.parent, 'f2b-combined-native.py')
        self._profile_path = Path(profile)
        self._profile = self._read(self._profile_path)
        self._root = root
        self._db = root / 'native.sqlite3'
        self._socket = root / 'daemon.sock'
        self._program = boot.parent
        self._gate = threading.RLock()
        self._generation = secrets.token_hex(16)
        self._in_reload = False
        self._published = None
        self._restored_callback = None
        self._restored_evidence = None
        self._profile_binding()
        # Refuse additional instances of this action in the same process.
        need(not getattr(Actions, '_combined_pilot', False), 'Pilot action already enrolled')
        for name, pin in PINS.items():
            path = Path('/usr/lib/python3/dist-packages/fail2ban/server') / name
            need(hashlib.sha256(self._boot.protected_bytes(path)).hexdigest() == pin, 'Fail2Ban SDK changed: ' + name)
        self._install_guard()
        Actions._combined_pilot = True

    def _read(self, path):
        raw = self._boot.protected_bytes(path)
        value = json.loads(raw, object_pairs_hook=self._planner.unique_object)
        need(raw == self._planner.canonical_bytes(value), 'Noncanonical pilot evidence: ' + path.name)
        return value

    def _profile_binding(self):
        config = self._profile
        need(self._read(self._profile_path) == config, 'Pilot profile changed while the daemon was running')
        self._planner.exact(config, 'schema machine seal_sha256 selected ip', 'combined pilot profile')
        machine = Path('/etc/machine-id').read_text().strip()
        address = self._planner.address(config['ip'])
        need(type(config['schema']) is int and config['schema'] == 1 and config['machine'] == machine and
             any(address in block for block in DOCUMENTATION), 'Expected a synthetic profile for this lab')
        seal, policy, _ = self._boot.enrollment(self._boot.STATE, self._planner, machine)
        pin = config['seal_sha256']
        need(policy['schema'] == 2 and pin == policy['seal_sha256'], 'Pilot profile differs from installed enrollment')
        plan = self._planner.verified_import_seal(seal, pin, machine)
        selected = config['selected']
        self._planner.checked_retirements(plan, (selected,))
        entry = next(item for item in plan['entries'] if item['source_ticket_id'] == selected)
        scope = entry['target_scope']
        need((entry['target_jail'], entry['ip']) == (JAIL, config['ip']) and
             (scope['hook'], scope['protocol'], scope['ports'], scope['verdict']) ==
             ('input', 'tcp', [PORT], 'reject-tcp-reset'), 'Sealed pilot jail, address or scope differs')

    def _install_guard(self):
        for name in ('_Actions__checkBan', '_Actions__checkUnBan', '_Actions__flushBan', 'removeBannedIP'):
            original = getattr(Actions, name)

            def serialize(method):
                @wraps(method)
                def call(actions, *args, **kwargs):
                    if actions is self._jail.actions:
                        with self._gate:
                            return method(actions, *args, **kwargs)
                    return method(actions, *args, **kwargs)
                return call

            setattr(Actions, name, serialize(original))

        reload_actions = Actions.reload
        ban_found = ObserverThread.banFound
        prolong = ObserverThread.prolongBan

        @wraps(reload_actions)
        def reload_guard(actions, begin=True):
            with self._gate:
                if actions is self._jail.actions and begin:
                    self._generation = secrets.token_hex(16)
                    self._in_reload = True
                result = reload_actions(actions, begin)
                if actions is self._jail.actions and not begin:
                    self._in_reload = False
                return result

        @wraps(ban_found)
        def observe(observer, ticket, jail, btime):
            with self._gate:
                result = ban_found(observer, ticket, jail, btime)
                if jail is self._jail and ticket is self._ticket() and self._db_state(self._identity(ticket)):
                    self._published = ticket
                return result

        @wraps(prolong)
        def extend(observer, *args, **kwargs):
            with self._gate:
                return prolong(observer, *args, **kwargs)

        Actions.reload = reload_guard
        ObserverThread.banFound = observe
        ObserverThread.prolongBan = extend

    def _ticket(self):
        address = self._profile['ip']
        return next((ticket for ticket in self._jail.actions.banManager if str(ticket.getID()) == address), None)

    def ban(self, info):
        with self._gate:
            if str(info['ip']) == self._profile['ip']:
                ticket = self._ticket()
                if ticket is not None and ticket.restored:
                    self._restored_callback = ticket

    def _identity(self, ticket):
        manager = self._jail.actions.banManager
        return [ticket.getTime(), ticket.getBanTime(manager.getBanTime()), ticket.getBanCount()]

    def _db_state(self, expected):
        self._collector.trusted_path(self._db, stat.S_ISREG)
        with closing(sqlite3.connect(self._db.as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
            db.execute('BEGIN')
            current = db.execute('SELECT timeofban,bantime,bancount FROM bips WHERE jail=? AND ip=?',
                                 (JAIL, self._profile['ip'])).fetchall()
            history = db.execute('SELECT timeofban,bantime,bancount FROM bans WHERE jail=? AND ip=?',
                                 (JAIL, self._profile['ip'])).fetchall()
        if expected is None:
            return not current and not history
        row = (round(expected[0]), *expected[1:])
        return current == [row] and row in history

    def _verify_kernel(self):
        runtime = {str(ticket.getID()) for ticket in self._jail.actions.banManager}
        document = self._native.native_document(self._boot, self._collector)
        self._native.verify(self._collector, document, runtime)

    def _witness(self):
        need(not self._in_reload and tuple(self._jail.actions) == ('nftables-multiport', ACTION),
             'Pilot action or lifecycle changed')
        # Check this process is the socket endpoint before returning a decision.
        client, pid = self._collector.trusted_daemon(self._socket)
        client.close()
        need(pid == os.getpid(), 'Unexpected pilot socket owner')
        self._profile_binding()
        self._verify_kernel()
        return dict(instance=[os.getpid(), self._generation], selected=self._profile['selected'],
                    seal_sha256=self._profile['seal_sha256'], target_jail=JAIL, ip=self._profile['ip'],
                    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())

    def clearAllParams(self):
        # Keep the protected profile and existing observer during a stock reload.
        pass

    def reload(self, profile):
        need(Path(profile) == self._profile_path, 'Pilot profile path changed during reload')
        self._profile_binding()

    def _restored_identity(self, request, ticket, evidence_pin):
        closed = self._read(self._root / 'closed-native.json')
        self._planner.exact(closed, 'boot seal_sha256 predecessor ticket db_sha256', 'closed native evidence')
        predecessor = closed['predecessor']
        need(self._planner.digest(closed) == evidence_pin and closed['boot'] == request['boot'] and
             closed['seal_sha256'] == request['seal_sha256'] and self._planner.daemon_instance(predecessor) and
             predecessor[0] != os.getpid() and predecessor_stopped(predecessor[0]),
             'Closed native evidence or predecessor differs')
        need(ticket is self._restored_callback, 'The restored callback did not observe this ticket')
        identity = self._identity(ticket)
        original = closed['ticket']
        runtime = dict(jail=JAIL, ip=request['ip'], started_at=identity[0], duration_seconds=identity[1],
                       count=identity[2], restored=type(ticket.restored) is int and ticket.restored == 1)
        self._planner.verify_restored_native_ticket(original, runtime, int(time.time()))
        need(self._db_state([original[key] for key in ('started_at', 'duration_seconds', 'count')]) and
             self._planner.digest(self._collector.read_native(self._db)) == closed['db_sha256'],
             'Closed native database evidence changed')
        return identity

    @client_reply
    def enroll_restored(self, evidence_sha256):
        with self._gate:
            request = self._witness()
            ticket = self._ticket()
            need(ticket is not None and ticket.restored, 'A restored native ticket is required')
            self._restored_identity(request, ticket, evidence_sha256)
            self._restored_evidence = (ticket, request['instance'], evidence_sha256)
            return 'RESTORED_WITNESS_VERIFIED'

    def _native_request(self, request):
        ticket = self._ticket()
        need(ticket is not None, 'The selected native ticket is missing')
        if ticket.restored:
            enrolled = self._restored_evidence
            need(enrolled is not None and ticket is enrolled[0] and request['instance'] == enrolled[1],
                 'The restored ticket needs an enrolled witness for this daemon session')
            return dict(request, expected=self._restored_identity(request, ticket, enrolled[2]))
        need(ticket is self._published, 'An observed fresh native ticket is required')
        identity = self._identity(ticket)
        need(type(identity[0]) in (int, float) and type(identity[1]) is int and
             identity[0] <= time.time() < identity[0] + identity[1] and self._db_state(identity),
             'Original finite native evidence changed')
        return dict(request, expected=identity)

    def _save(self, name, value):
        self._planner.publish(self._root / name, self._planner.canonical_bytes(value))

    def _import(self, request, *, check=False, verify_completed=False):
        return self._boot.retire_member(request['selected'], request['seal_sha256'],
                                        check_binding=(JAIL, request['ip']) if check or verify_completed else None,
                                        verify_completed=verify_completed,
                                        program=self._program, state=self._boot.STATE, runtime=self._boot.RUNTIME)

    @client_reply
    def prepare(self):
        with self._gate:
            request = self._native_request(self._witness())
            return dict(request=request, sha256=self._planner.digest(request))

    @client_reply
    def session(self):
        with self._gate:
            return self._witness()

    @client_reply
    def combined(self, approved_sha256, defer_import=False):
        with self._gate:
            need(type(defer_import) is bool, 'Expected a boolean import deferral')
            request = self._native_request(self._witness())
            need(self._planner.digest(request) == approved_sha256, 'Approved request changed')
            need(not os.path.lexists(self._root / 'native.started'), 'Native dispatch already recorded')
            need(self._import(request, check=True) == 'IMPORT_RETIREMENT_READY', 'Import is not ready')
            need(self._native_request(request) == request, 'Native ticket changed during import precheck')
            self._save('native.started', request)
            need(self._jail.actions.removeBannedIP(request['ip']) == 1, 'Native result uncertain')
            self._verify_absence()
            self._save('native.verified', dict(request=request, outcome='NATIVE_ABSENCE_VERIFIED'))
            if defer_import:
                return 'NATIVE_VERIFIED_IMPORT_PENDING'
            return self._complete(request)

    def _verify_absence(self):
        need(self._ticket() is None and self._db_state(None), 'Native runtime or database still has the member')
        self._verify_kernel()

    @client_reply
    def resume(self, approved_sha256):
        with self._gate:
            witness = self._witness()
            request = self._read(self._root / 'native.started')
            need(self._planner.digest(request) == approved_sha256 and
                 all(request[key] == value for key, value in witness.items()), 'Resume request or daemon changed')
            receipt = self._read(self._root / 'native.verified')
            need(receipt == dict(request=request, outcome='NATIVE_ABSENCE_VERIFIED'), 'Missing verified native effect')
            self._verify_absence()
            return self._complete(request)

    @client_reply
    def adopt(self, approval_sha256):
        with self._gate:
            successor = self._witness()
            approval = self._read(self._root / 'adoption-approval.json')
            dispatch = self._read(self._root / 'native.started')
            receipt = self._read(self._root / 'native.verified')
            request = receipt['request']
            matching = ('selected', 'seal_sha256', 'target_jail', 'ip', 'boot')
            need(all(request[key] == successor[key] for key in matching), 'Adoption differs from the pilot profile')
            machine = self._profile['machine']
            seal, policy, _ = self._boot.enrollment(self._boot.STATE, self._planner, machine)
            self._planner.verify_import_adoption_approval(
                approval, approval_sha256, seal, policy['seal_sha256'], machine=machine,
                boot=successor['boot'], successor=successor['instance'], request=request,
                dispatch=dispatch, native_receipt=receipt)
            need(predecessor_stopped(request['instance'][0]), 'Predecessor process still exists')
            self._verify_absence()
            accepted = self._root / 'adoption.accepted'
            if os.path.lexists(accepted):
                need(self._read(accepted) == approval, 'A different adoption is already recorded')
            else:
                self._save(accepted.name, approval)
            return self._complete(request)

    def _complete(self, request):
        path = self._root / 'combined.complete'
        if os.path.lexists(path):
            need(self._read(path) == request, 'Completion belongs to another request')
            need(self._import(request, verify_completed=True) == 'IMPORT_RETIREMENT_ALREADY_APPLIED',
                 'Recorded completion differs from the current import')
            return 'BOTH_ALREADY_VERIFIED'
        need(self._import(request) in ('IMPORT_RETIREMENT_VERIFIED', 'IMPORT_RETIREMENT_ALREADY_APPLIED'),
             'Import effect uncertain')
        self._save(path.name, request)
        return 'BOTH_UNBANS_VERIFIED'
