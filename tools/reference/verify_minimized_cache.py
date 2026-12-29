"""Offline checks for MI-022. Keep the forwarded original separate from the iterative schedule."""

import re
import subprocess

from check_iterative_ecs_candidate import DNSSEC_PATH, PATH
from compare_policy_lists import require
from compare_resolver_negative_proof import expected_reply
from compare_resolver_validation import same_record
from denial_replay import pinned
from native_stock_build import validate as validate_build
from runtime_source import same_runtime_source
from verify_iterative_recovery import DIGEST, ROOT, S05


CASE = 'S05-NEG-MINIMIZED-001'
REFERENCE = 'e528cd1ec29726413cab6066f75c1d84df3c252122b9705cf4638a874cd8985b'
APEX = 'lab.example.com.'
ABSENT = 'absent.' + APEX
PRESENT = 'z.' + APEX
HOST = 'zz.' + APEX
LEAF = '127.0.0.15:53'
SCHEDULE = ((ABSENT, 1), (ABSENT, 1), (ABSENT, 28), (ABSENT, 28),
            (PRESENT, 2), (PRESENT, 2), (PRESENT, 1), (PRESENT, 1),
            (PRESENT, 28), (PRESENT, 28), (ABSENT, 1), (PRESENT, 2), (PRESENT, 1))
CLIENTS = ('127.0.0.31', '127.0.0.32')


def original():
    """Only the A denial and its signed proof shape have a pinned original observation."""
    record = pinned(S05 / 'resolver-negative-proof-reference.json', REFERENCE)
    trial, = [t for t in record['trials'] if t['scenario'] == 'nxdomain']
    require(trial['name'] + '.' == ABSENT, 'original denied owner differs')
    for reply in trial['replies']:
        expected_reply('nxdomain', reply['phase'], reply)
        require(same_record(reply['nsec'], [dict(owner=APEX[:-1], next=PRESENT[:-1],
                                                 types=[2, 6, 46, 47, 48])]), 'original interval differs')
    return REFERENCE


def expected_path(name, kind, validating, first):
    """Minimization stops at NS NXDOMAIN. NODATA permits the terminal query."""
    path = PATH[:3] if first else []
    path.append([LEAF, name, 2])
    if name == PRESENT:
        path.append([LEAF, name, kind])
    if validating:
        path.extend(DNSSEC_PATH[4:] if first else DNSSEC_PATH[4:5])
    return path


def check_trial(trial, validating, schedule=SCHEDULE):
    require(trial['validation'] is validating, 'wrong validation mode')
    fixture = trial['fixture']
    expected = {
        'soa': [APEX, 6, f'{HOST} hostmaster.{APEX} 1 60 60 600 60'],
        'nx': [APEX, 47, PRESENT + ' NS SOA RRSIG NSEC DNSKEY'],
        'nodata': [PRESENT, 47, HOST + ' A RRSIG NSEC'],
        'address': [PRESENT, 1, '192.0.2.77'],
    }
    require(set(fixture) == set(expected) and all(
        same_record(fixture[k]['rr'], v) and DIGEST.fullmatch(fixture[k]['signature'])
        for k, v in expected.items()) and len({f['signature'] for f in fixture.values()}) == 4,
        'signed fixture interval, type bitmap, address or signature differs')
    seen = {}
    total = charge = 0
    for i, (row, key) in enumerate(zip(trial['replies'], schedule, strict=True)):
        name, kind = key
        cold = key not in seen
        path = expected_path(name, kind, validating, not seen) if cold else []
        require(same_record(row['peer'], path), 'minimized peer work differs')
        total += len(path)
        positive = key == (PRESENT, 1)
        labels = ['address'] if positive else ['soa', 'nx' if name == ABSENT else 'nodata']
        proof = [fixture[label] for label in labels]
        flags = 0x8180 | (0x20 if validating else 0) | (3 if name == ABSENT else 0)
        require(same_record(row['question'], [50000 + i, CLIENTS[i % 2], name, kind, 1]) and
                same_record([row['flags'], row['ednsflags']], [flags, 0x8000]) and
                same_record(row['answer'], proof if positive else []) and
                same_record(row['authority'], [] if positive else proof) and
                same_record(row['local'], ['192.0.2.41', 60]), 'client identity, verdict, proof or control differs')
        ttl = row['ttl']
        require(len(ttl) == 2 * len(proof) and all(type(t) is int and 59 <= t <= prev
                for t, prev in zip(ttl, seen.get(key, [60] * len(ttl)), strict=True)), 'proof lifetime differs')
        seen[key] = ttl
        state = row['state']
        misses = len(seen)
        budget = state['budget']
        current = budget['cache_reserved_bytes']
        require(type(current) is int and (current > charge if cold else current == charge),
                'cache reservation changed unexpectedly')
        charge = current
        require(same_record(budget, dict(version=4, quiescent='true', workers_in_use=0, flights=0,
                    waiters_in_use=0, worker_acquisition_waiters=0, cache_entries=misses,
                    failure_entries=0, cache_reserved_bytes=charge, cache_expiry_reclaims=0,
                    cache_fifo_evictions=0)), 'cache ownership differs')
        require(same_record(state, dict(requests=i + 1, cache_hits=i + 1 - misses, cache_misses=misses,
                    foreground_started=misses, upstream_exchange_attempts=total, tcp_timeout=0,
                    stale_responses=0, shared_lookups=0, prefetch_started=0, refresh_started=0,
                    worker_failures=0, refresh_failures=0, worker_queue_full=0, waiter_limit=0,
                    background_limit=0, prefetch_limit=0, refresh_limit=0, budget=budget)), 'lookup counters differ')
    require(same_record(trial['shutdown'], budget), 'ownership changed at shutdown')
    return total


def validate(record, *, require_current=True):
    commit = record['source_commit']
    require(re.fullmatch('[0-9a-f]{40}', commit), 'invalid capture revision')
    build = record['build']
    validate_build(build, require_current=require_current)
    tools = subprocess.check_output(['git', 'rev-parse', commit + ':tools/reference'], cwd=ROOT, text=True).strip()
    require(same_record(record['schema'], 1) and record['case'] == CASE and record['tools_tree'] == tools and
            record['original_sha256'] == original() and
            same_runtime_source(ROOT, build['source_commit'], commit)
            and record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'), 'source or inputs differ')
    paths = record['sources']
    required = {'tools/reference/' + name + '.py' for name in (
        'capture_minimized_cache', 'verify_minimized_cache', 'capture_iterative_recovery',
        'verify_iterative_recovery', 'independent_dnssec', 'capture_authority_handoff',
        'native_stock_build', 'compare_resolver_negative_proof')}
    require(required <= set(paths) and paths == sorted(set(paths)) and
            all(re.fullmatch(r'tools/reference/\w+\.py', path) for path in paths), 'capture dependency missing')
    if require_current:
        require(not subprocess.check_output(['git', 'diff', '--name-only', commit, '--', *paths], cwd=ROOT),
                'capture dependency changed')
    require(record['parent'] != record['namespace'] and
            all(re.fullmatch(r'net:\[[0-9]+\]', record[k]) for k in ('parent', 'namespace')),
            'namespace was reused')
    trials = record['trials']
    for key in ('process', 'anchor'):
        identities = {trial[key] for trial in trials}
        require(len(identities) == 4 and all(DIGEST.fullmatch(value) for value in identities),
                'process or fixture key reused')
    total = sum(check_trial(row, mode) for row, mode in zip(trials, (False, True, True, False), strict=True))
    return dict(daemons=len(trials), reads=sum(len(t['replies']) for t in trials), exchanges=total)
