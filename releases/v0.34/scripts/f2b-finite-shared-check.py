"""Development-only read-only start/check/reload for prepared shared sets.

This renderer grants no set creation, flush, stop, repair or installation. Every
read operation uses the same complete enrolled native/Docker scope check.
"""


def render(root, *, base, profile):
    result = profile.render(root, base=base)
    command = result['callbacks']['actioncheck']
    if not command.endswith(' check'):
        raise ValueError('Exact shared check entry required')
    prefix = command[:-len(' check')]
    result['callbacks'].update(actionstart=prefix + ' start',
                               actionreload=prefix + ' reload')
    result['definition'] = ('[Definition]\n' +
        '\n'.join(key + ' = ' + value for key, value in result['callbacks'].items()) +
        '\nactionstart_on_demand = false\n[Init]\ntimeout = 15\n')
    result.update(readonly_start_check_reload=True, mutating_lifecycle_implemented=False,
                  profile_kind='private-enrolled-shared-readonly-lifecycle-v1')
    return result
