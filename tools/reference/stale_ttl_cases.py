"""Frozen Q027 schedules for the native stale TTL override and resolver counters."""

import hashlib
import subprocess

from compare_policy_lists import require
from compare_resolver_stale import validate_trials
from replay_resolver_service import ROOT, fixture


SOURCES = tuple('tools/reference/' + name + '.py' for name in (
    'stale_ttl_cases', 'capture_stale_ttl', 'replay_resolver_service', 'replay_native_stale_referral',
    'compare_policy_lists', 'compare_resolver_stale', 'compare_resolver_sharing',
    'policy_report_wire', 'runtime_source'))
INPUTS = 'evidence/s05/resolver-stale-inputs.json'
REFERENCE = 'evidence/s05/resolver-stale-reference.json'
PINS = {INPUTS: '40298c6e17f982f2adf02861dd8a3d44bb21d9860b261536732f39f91fedf10f',
        REFERENCE: '2e1afe25d93c28bd298d633574c58c41cd991dfc662ad9d2cb45d89cf6123362'}
ROLES = ('stock', 'observer')
EVENTS = ('requests', 'cache_hits', 'cache_misses', 'stale_responses', 'shared_lookups',
          'foreground_started', 'prefetch_started', 'refresh_started', 'worker_failures',
          'refresh_failures', 'worker_queue_full', 'waiter_limit', 'background_limit',
          'prefetch_limit', 'refresh_limit', 'upstream_exchange_attempts')


def native_budget(lines, *, quiescent):
    """Read supported native budgets. Held background work can be nonquiescent."""
    budgets = [line for line in lines if line.startswith('native_resource_budget ')]
    require(len(budgets) == 1, 'missing or repeated native budget')
    fields = {}
    for item in budgets[0].split()[1:]:
        key, _, value = item.partition('=')
        require(key and value and key not in fields, 'malformed or duplicate native budget field')
        fields[key] = value
    require(fields.get('version') in ('4', '5', '6', '7') and fields.get('quiescent') in ('true', 'false'),
            'native budget schema differs')
    require(not quiescent or fields['quiescent'] == 'true', 'unstable cache report')
    return fields


def sha(value):
    return hashlib.sha256(value).hexdigest()


def sources(commit, current):
    result = {p: sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT))
              for p in (*SOURCES, *PINS)}
    require(all(result[p] == digest for p, digest in PINS.items()), 'stale reference changed')
    if current:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in result.items()),
                'stale capture source changed')
    return result


def original():
    require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in PINS.items()),
            'stale original or input changed')
    spec, report = fixture('stale')
    validate_trials(report['trials'], spec)
    return spec, {row['scenario']: row for row in report['trials']}


def schedule(spec):
    profiles = []
    for scenario in ('late_positive', 'late_nxdomain', 'late_nodata', 'early_servfail'):
        for ttl in (None, 0, 7, 86400):
            limits = dict(stale_secs=spec['stale_window'], stale_retry_secs=spec['expiry_reset_ttl'],
                          stale_wait_ms=spec['refresh_wait_ms'])
            if ttl is not None:
                limits['stale_reply_ttl'] = ttl
            profiles.append(dict(scenario=scenario, limits=limits))
    # Keep the advertised TTL fixed while changing the retry interval.
    retry = dict(stale_secs=20, stale_retry_secs=15, stale_wait_ms=600, stale_reply_ttl=7)
    profiles.append(dict(scenario='early_servfail', limits=retry))
    profiles.append(dict(scenario='late_positive', limits=dict(retry, stale_secs=5, stale_wait_ms=150)))
    for resource_report in (False, True):
        for role in (ROLES[::-1] if resource_report else ROLES):
            for profile in (profiles[::-1] if resource_report else profiles):
                yield dict(profile, role=role, resource_report=resource_report)
