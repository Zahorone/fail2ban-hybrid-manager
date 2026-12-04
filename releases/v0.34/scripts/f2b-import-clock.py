"""Read-only authenticated Chrony observations for the import boot gate."""
import ipaddress
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import time
from datetime import datetime, timezone


CHRONY_SOCKET = Path('/run/chrony/chronyd.sock')
REFERENCE_MAX_AGE = 1200
REF_ID = r'[0-9A-F]{8}'
DECIMAL = r'[0-9]+(?:\.[0-9]+)?'
NS = 1_000_000_000


class Refused(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def fields(text):
    need(type(text) is str and len(text) <= 16384, 'Chrony output exceeds observation bound')
    result = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, separator, value = line.partition(':')
        key = name.strip()
        need(separator and key not in result, 'Malformed or ambiguous Chrony fields')
        result[key] = value.strip()
    return result


def selected_sources(text):
    need(type(text) is str and len(text) <= 16384, 'Chrony sources exceed observation bound')
    sources = {}
    for line in text.splitlines():
        row = line.split(',')
        need(len(row) == 10, 'Unexpected Chrony source format')
        if row[1] not in ('*', '+'):
            continue
        address = str(ipaddress.ip_address(row[2]))
        need(row[0] == '^' and address not in sources and re.fullmatch(r'[0-7]{1,3}', row[5]) and
             int(row[5], 8) > 0 and row[6].isascii() and row[6].isdigit() and int(row[6]) <= REFERENCE_MAX_AGE,
             'Selected Chrony source is duplicated, stale or unreachable')
        sources[address] = row[1]
    need(list(sources.values()).count('*') == 1, 'Expected one selected Chrony server')
    return sources


def tracking_health(text, sample, selected, endpoint_reports, approved_udp, *, current_boot=False):
    report = fields(text)
    primary = next(ip for ip, state in selected.items() if state == '*')
    ref = re.fullmatch(rf'({REF_ID}) \(([^()]+)\)', report.get('Reference ID', ''))
    level = report.get('Stratum', '')
    need(ref and ref[1] != '00000000' and str(ipaddress.ip_address(ref[2])) == primary and
         re.fullmatch(r'[0-9]{1,2}', level) and 1 <= int(level) <= 15 and report.get('Leap status') == 'Normal',
         'Chrony tracking disagrees with selected synchronization source')
    need(set(endpoint_reports) == set(selected), 'Missing contributing Chrony source reports')
    for ip, text in endpoint_reports.items():
        source = fields(text)
        remote = re.fullmatch(rf'([^()]+) \(({REF_ID})\)', source.get('Remote address', ''))
        port = source.get('Remote port', '')
        need(remote and str(ipaddress.ip_address(remote[1])) == ip and
             (ip != primary or remote[2] == ref[1]) and re.fullmatch(r'[0-9]{1,5}', port) and
             (ip, int(port)) in approved_udp and source.get('Authenticated') == 'Yes' and
             source.get('Mode') == 'Server' and source.get('Leap status') == 'Normal',
             'Chrony contributing source is unapproved or unauthenticated: ' + ip)

    stamp = datetime.strptime(report['Ref time (UTC)'], '%a %b %d %H:%M:%S %Y').replace(tzinfo=timezone.utc)
    need(-1 <= sample['wall_ns'] / NS - stamp.timestamp() <= REFERENCE_MAX_AGE,
         'Chrony tracking reference is stale or future-dated')
    if current_boot:
        boot_start_ns = sample['wall_ns'] - sample['boottime_ns']
        need(int(stamp.timestamp()) * NS > boot_start_ns, 'Chrony reference predates this boot')
    correction = re.fullmatch(rf'({DECIMAL}) seconds (slow|fast) of NTP time', report.get('System time', ''))
    delay = re.fullmatch(rf'({DECIMAL}) seconds', report.get('Root delay', ''))
    dispersion = re.fullmatch(rf'({DECIMAL}) seconds', report.get('Root dispersion', ''))
    need(correction and delay and dispersion, 'Missing Chrony correction or uncertainty')
    correction_ns = math.ceil(float(correction[1]) * NS)
    uncertainty_ns = math.ceil((float(delay[1]) / 2 + float(dispersion[1])) * NS)
    return dict(clock=sample, synchronized=True, correction_ns=correction_ns,
                source_error_ns=max(1, uncertainty_ns))


def clock_sample():
    return dict(boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                time_namespace=os.stat('/proc/self/ns/time').st_ino,
                wall_ns=time.time_ns(), boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME))


def observe_chrony(approved_udp, *, authority):
    """The caller supplies the UDP addresses and ports from a pinned policy."""
    def query(*args):
        result = subprocess.run(args, capture_output=True, text=True, timeout=2, env={'LC_ALL': 'C'})
        need(result.returncode == 0, 'Read-only time observation failed')
        return result.stdout

    endpoint = CHRONY_SOCKET.lstat()
    need(stat.S_ISSOCK(endpoint.st_mode), 'Expected the local Chrony command socket')
    chrony = ('/usr/bin/chronyc', '-h', str(CHRONY_SOCKET), '-n')
    sync = ('/usr/bin/timedatectl', 'show', '-p', 'NTPSynchronized', '--value')
    sample = clock_sample()
    need(query(*sync).strip() == 'yes', 'Kernel clock is not synchronized')
    selected = selected_sources(query(*chrony, '-c', 'sources'))
    tracking = query(*chrony, 'tracking')
    reports = {ip: query(*chrony, 'ntpdata', ip) for ip in selected}
    need(selected_sources(query(*chrony, '-c', 'sources')) == selected and query(*sync).strip() == 'yes' and
         os.path.samestat(endpoint, CHRONY_SOCKET.lstat()), 'Time sources or synchronization changed during observation')
    observed = clock_sample()
    health = tracking_health(tracking, sample, selected, reports, approved_udp, current_boot=True)
    authority.verify_health(health, observed)
    return observed, health
