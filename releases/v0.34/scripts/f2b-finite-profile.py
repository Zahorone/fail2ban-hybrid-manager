#!/usr/bin/env python3
"""Render the selected private finite profile as data. No installation/apply."""
import argparse
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import shlex

ACTION = 'private-start-probe'
METHODS = ('actionstart', 'actioncheck', 'actionban', 'actionunban',
           'actionflush', 'actionstop', 'actionrepair')

ENTRY = '''"""Clean selected-profile entry: no fault injection or automatic repair."""
import hashlib,os,stat,sys,time,types
from pathlib import Path
ROOT=Path(__file__).parent
CORE_SHA=__CORE_LITERAL__
def need(ok,message):
 if not ok:raise ValueError(message)
def core():
 p=ROOT/'normal-core.py';fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno());raw=f.read(131073)
  meta=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
  need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o077 and 0<len(raw)==st.st_size<=131072 and meta(st)==meta(os.fstat(f.fileno()))==meta(p.lstat()) and hashlib.sha256(raw).hexdigest()==CORE_SHA,'Exact clean enrolled callback core')
 m=types.ModuleType('clean_finite_core');m.__file__=str(p);exec(compile(raw,str(p),'exec'),m.__dict__);return m
def run(operation,args):
 m=core();wire=m.load('start-helper');parent=wire.arm_parent_death()
 registry=wire.read(ROOT/'native-ingress/startup/REGISTRY.json')
 need(os.geteuid()==0 and parent==registry['daemon_pid'] and wire.start(parent)==registry['daemon_start'],'Original enrolled daemon parent')
 if operation=='refuse-repair':
  need(not args,'No repair payload or command accepted')
  folder=ROOT/'native-ingress/startup/repair-refusals';folder.mkdir(mode=0o700,exist_ok=True)
  wire.write(folder/(str(time.time_ns())+'-'+str(os.getpid())+'.json'),dict(scope='CLEAN_EXPLICIT_REPAIR_REFUSAL',pid=os.getpid(),parent=parent,parent_start=registry['daemon_start'],automatic_recovery=False))
  raise ValueError('CLEAN_FINITE_AUTOMATIC_REPAIR_REFUSED')
 return m.run(operation,args)
if __name__=='__main__':
 need(len(sys.argv)>=2,'One fixed callback operation required')
 import json
 print(json.dumps(run(sys.argv[1],sys.argv[2:]),sort_keys=True))
'''


class Refused(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False) + '\n').encode()).hexdigest()


def checked_root(value):
    raw = os.fspath(value)
    need(type(raw) is str and 0 < len(raw.encode()) <= 1024 and
         not any(ch in raw for ch in ('\x00', '\n', '\r', '\\', '%', '#', '<', '>')) and
         all(ord(ch) >= 32 and ord(ch) != 127 for ch in raw), 'Bounded literal POSIX profile root')
    need(raw.startswith('/') and not raw.startswith('//') and all(part not in ('.', '..') for part in raw.split('/')),
         'Absolute root without traversal or expansion')
    path = PurePosixPath(raw)
    need(str(path) == raw and raw != '/', 'Canonical dedicated profile root')
    return path


def render(root, core_sha256):
    root = checked_root(root)
    need(type(core_sha256) is str and re.fullmatch('[0-9a-f]{64}', core_sha256),
         'Exact independently pinned callback core digest')
    normal = 'exec ' + shlex.join(['/usr/bin/python3', '-I', '-B', str(root / 'normal-callback.py')])
    startup = 'exec ' + shlex.join(['/usr/bin/python3', '-I', '-B', str(root / 'start-helper.py'),
                                  str(root / 'native-ingress/startup/REGISTRY.json')])
    callbacks = dict(actionstart=startup, actioncheck=normal + ' check',
        actionban=normal + ' ban <ip> <bantime> <time> <restored>',
        actionunban=normal + ' unban <ip> <time>', actionflush=normal + ' flush <time>',
        actionstop=normal + ' stop <time>', actionrepair=normal + ' refuse-repair')
    definition = ('[Definition]\nactionstart_on_demand = false\n' +
        '\n'.join(key + ' = ' + callbacks[key] for key in METHODS) + '\n[Init]\ntimeout = 15\n')
    entry = ENTRY.replace('__CORE_LITERAL__', repr(core_sha256))
    contract = dict(schema=1, scope='PRIVATE_SELECTED_FINITE_MANUALBLOCK_PROFILE', action=ACTION,
        new_bantime_seconds=2592000, maximum_original_finite_seconds=31557600,
        automatic_repair_allowed=False, runtime_installation_authorized=False,
        callbacks_sha256=digest(callbacks), callback_core_sha256=core_sha256,
        callback_entry_sha256=hashlib.sha256(entry.encode()).hexdigest(),
        definition_sha256=hashlib.sha256(definition.encode()).hexdigest())
    return dict(contract=contract, callbacks=callbacks, definition=definition, entry_source=entry)


def validate_loaded(properties, root, core_sha256, *, entry_sha256):
    expected = render(root, core_sha256)
    need(type(properties) is dict and set(properties) == set(METHODS) and
         all(type(v) is str for v in properties.values()) and properties == expected['callbacks'],
         'Exact loaded finite profile; unknown methods/family overrides refuse')
    need(type(entry_sha256) is str and entry_sha256 == expected['contract']['callback_entry_sha256'],
         'Independently read enrolled entry must bind this callback core')
    return expected['contract']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, help='Dedicated reviewed private source root; text rendering only')
    parser.add_argument('--core-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(render(args.root, args.core_sha256), sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Refused, TypeError) as exc:
        raise SystemExit('REFUSED: ' + str(exc))
