"""Pure finite-member authority for a closed source carried across a reboot.

The caller verifies clock health, obtains the pinned sealed digest from
trusted storage, observes the closed native database, and retains writer
exclusion. This module performs no I/O and grants no execution authority.
"""
import copy
import re

NANOSECOND = 1_000_000_000
MAX_CLOCK_CORRECTION_NS = 100_000_000
MAX_CLOCK_UNCERTAINTY_NS = 500_000_000
MAX_SAMPLE_AGE_NS = 5 * NANOSECOND


class Refused(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def hex_digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def clock(value):
    need(type(value) is dict and set(value) == {'boot', 'time_namespace', 'wall_ns', 'boottime_ns'},
         'Exact boot clock sample required')
    need(type(value['boot']) is str and
         re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', value['boot']),
         'Canonical boot identity')
    need(all(type(value[key]) is int and value[key] >= 0
             for key in ('time_namespace', 'wall_ns', 'boottime_ns')) and
         value['wall_ns'] >= value['boottime_ns'], 'Typed wall and boot-relative times')
    return value


def verify_health(health, observed):
    """Check freshness of an externally verified time synchronization sample."""
    need(type(health) is dict and set(health) ==
         {'synchronized', 'correction_ns', 'source_error_ns', 'clock'},
         'Explicit clock health observation required')
    need(health['synchronized'] is True and type(health['correction_ns']) is int and
         abs(health['correction_ns']) <= MAX_CLOCK_CORRECTION_NS, 'Clock is not synchronized within tolerance')
    need(type(health['source_error_ns']) is int and 0 < health['source_error_ns'] <= MAX_CLOCK_UNCERTAINTY_NS,
         'Positive bounded source uncertainty required')
    sample = clock(health['clock'])
    need(sample['boot'] == observed['boot'] and sample['time_namespace'] == observed['time_namespace'],
         'Clock health originates from another boot or time namespace')
    elapsed = observed['boottime_ns'] - sample['boottime_ns']
    drift = abs(observed['wall_ns'] - sample['wall_ns'] - elapsed)
    need(0 <= elapsed <= MAX_SAMPLE_AGE_NS and drift <= MAX_CLOCK_CORRECTION_NS,
         'Clock health is stale or the wall clock stepped')
    uncertainty = health['source_error_ns'] + abs(health['correction_ns']) + drift
    need(uncertainty <= MAX_CLOCK_UNCERTAINTY_NS, 'Combined clock uncertainty exceeds tolerance')
    return uncertainty


def seal(machine, native, runtime, capsule, health, marker_sha256, layout_sha256, *, source):
    """Bind a complete and already closed source to its pre-reboot evidence."""
    need(type(machine) is str and re.fullmatch('[0-9a-f]{32}', machine), 'Canonical machine identity')
    need(hex_digest(marker_sha256) and hex_digest(layout_sha256), 'Pinned marker and saved layout required')
    before = clock(capsule['captured_clock'])
    observed = clock(capsule['observed_clock'])
    verify_health(health, observed)
    need(capsule == source.join(native, native, runtime, runtime, before, observed,
                               capsule['generation'], capsule['generation']),
         'Exact complete original source capsule')
    return dict(schema=1, machine=machine, capsule=copy.deepcopy(capsule),
                runtime=copy.deepcopy(runtime), prior_clock_health=copy.deepcopy(health),
                marker_sha256=marker_sha256, layout_sha256=layout_sha256)


def plan(sealed, sealed_sha256, machine, native, observed, health,
         marker_sha256, layout_sha256, *, source):
    """Rebuild original deadline maps using only members active after reboot."""
    need(hex_digest(sealed_sha256) and source.digest(sealed) == sealed_sha256,
         'Closed source seal differs from trusted digest')
    need(type(sealed) is dict and set(sealed) == {
        'schema', 'machine', 'capsule', 'runtime', 'prior_clock_health', 'marker_sha256', 'layout_sha256'
    } and type(sealed['schema']) is int and sealed['schema'] == 1, 'Exact closed boot source schema')
    need(machine == sealed['machine'], 'Closed source belongs to another machine')
    need(hex_digest(marker_sha256) and marker_sha256 == sealed['marker_sha256'] and
         hex_digest(layout_sha256) and layout_sha256 == sealed['layout_sha256'],
         'Original marker or saved layout differs')
    capsule = sealed['capsule']
    runtime = sealed['runtime']
    before = clock(capsule['captured_clock'])
    prior = clock(capsule['observed_clock'])
    observed = clock(observed)
    prior_uncertainty = verify_health(sealed['prior_clock_health'], prior)
    uncertainty = verify_health(health, observed)
    need(observed['boot'] != prior['boot'], 'A different boot is required')
    # CLOCK_BOOTTIME values from different kernels cannot be subtracted.
    # Use the synchronized UTC estimate of the new kernel's start instead.
    need(observed['wall_ns'] - observed['boottime_ns'] - uncertainty >
         prior['wall_ns'] + prior_uncertainty,
         'New kernel boot predates the sealed source')
    need(capsule == source.join(native, native, runtime, runtime, before, prior,
                               capsule['generation'], capsule['generation']),
         'Closed native source or original membership differs')
    active = {jail: [] for jail in runtime}
    expired = []
    now_ns = observed['wall_ns']
    for ticket in capsule['active_original_tickets']:
        end_ns = ticket['end'] * NANOSECOND
        need(abs(end_ns - now_ns) > uncertainty,
             'Original deadline falls within clock uncertainty')
        if end_ns < now_ns:
            expired.append((ticket['jail'], ticket['ip']))
        else:
            active[ticket['jail']].append(ticket['ip'])
    remaining = source.join(native, native, active, active, observed, observed,
                            capsule['generation'], capsule['generation'])
    return dict(active_runtime=active, expired_members=expired,
                absolute_ends=remaining['absolute_ends'], generation=capsule['generation'],
                observed_clock=copy.deepcopy(observed), clock_uncertainty_ns=uncertainty,
                commit_revalidation_required=True,
                execution_authorized=False, kernel_write_authorized=False)
