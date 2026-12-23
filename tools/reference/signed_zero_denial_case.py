"""Frozen TTL-zero denial profiles and independently generated Ed25519 fixtures."""

import itertools
import json
import subprocess
from pathlib import Path

from replay_resolver_service import require
from zero_coexist_original import runner_overlay


ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/signed-zero-denial/inputs.json'
SOURCES = (
    INPUT, 'tools/reference/signed_zero_denial_case.py',
    'tools/reference/signed_zero_denial_fixture.py',
    'tools/reference/capture_signed_zero_denial.py',
    'tools/reference/signed_zero_denial_original.cs',
    'tools/reference/zero_coexist_original.py',
    'tools/reference/capture_original_zero_coexistence.py',
    'tools/reference/replay_zero_coexistence.py',
    'tools/reference/zero_coexist_case.py',
    'tools/reference/replay_signed_ecs_overlap.py',
    'tools/reference/check_signed_ecs_overlap.py',
    'tools/reference/independent_dnssec.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/check_bind_ipv6_forwarding.py',
    'tools/reference/check_bind_parent_ds.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/observe_s05_cache.py',
    'tools/reference/s05_cache_observer.rs',
    'tools/reference/runtime_source.py',
    'evidence/s05/resolver-validation-ecs-reference.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)


def load_spec():
    return json.loads((ROOT / INPUT).read_bytes())


def profiles(spec):
    return itertools.product(*(spec[key] for key in ('families', 'validation', 'denials', 'repeats')))



def runner_source(source):
    source = runner_overlay(source)
    before = 'server.EnableBlocking = server.EnableCachePrefetch = server.ServeStale = false;'
    require(source.count(before) == 1, 'signed zero-denial stale settings anchor differs')
    return source.replace(before, '''server.EnableBlocking = server.EnableCachePrefetch = false;
server.ServeStale = true;
server.ServeStaleMaxWaitTime = 1000;
server.ClientTimeout = 1500;
server.CacheZoneManager.ServeStaleTtl = 20;''')


def source_paths(commit):
    runner = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--',
                                     'tools/reference/ResolverValidation'], cwd=ROOT, text=True).splitlines()
    return [*SOURCES, *runner]

