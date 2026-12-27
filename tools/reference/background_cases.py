"""Frozen foreground admission schedules and shared capture identities."""

import subprocess

from compare_policy_lists import require
from stale_ttl_cases import ROOT, sha


CONTROL = 'probe.control.test'
OLD, NEW = '192.0.2.1', '192.0.2.2'
NAMES = {k: k + '.capacity.example.com' for k in ('prefetch', 'refresh', 'spare', 'expired',
                                                    'interactive', 'queued', 'drop-0')}
SOURCES = tuple('tools/reference/' + p for p in (
    'background_cases.py', 'capture_background.py', 'ResolverBackground.cs',
    'ResolverReply/ResolverReply.csproj', 'compare_policy_lists.py', 'compare_resolver_stale.py',
    'compare_resolver_sharing.py', 'policy_report_wire.py', 'replay_native_stale_referral.py',
    'replay_resolver_service.py', 'stale_ttl_cases.py', 'runtime_source.py'))
COMMON = dict(prefetch_trigger=20, prefetch_eligibility=2, stale_secs=30, stale_wait_ms=150,
              stale_reply_ttl=7, client_ms=2800, worker_ms=5000)
SINGLE = dict(COMMON, workers=1, queue=50, waiters=64)
MIXED = dict(COMMON, workers=3, queue=1, waiters=4, foreground_reserved=1)


def profiles():
    for kind in ('prefetch', 'refresh'):
        for mode, extra in [('original', {}), ('default', {}), ('reserved', dict(foreground_reserved=1)),
                            ('disabled', {kind + '_workers': 0})]:
            yield dict(kind=kind, mode=mode, limits=None if mode == 'original' else dict(SINGLE, **extra))
    for mode, extra in [('aggregate', {}), ('classes', dict(prefetch_workers=1, refresh_workers=1))]:
        for burst in (8, 32):
            yield dict(kind='mixed', mode=mode, burst=burst, limits=dict(MIXED, **extra))


def sources(commit, current):
    result = {p: sha(subprocess.check_output(['git', 'show', commit + ':' + p], cwd=ROOT)) for p in SOURCES}
    if current:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in result.items()),
                'background collector inputs changed')
    return result
