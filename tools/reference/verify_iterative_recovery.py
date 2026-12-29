"""Offline checks for Q043 recovery from an unsolicited iterative ECS answer."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from check_iterative_ecs_candidate import DNSSEC_PATH, PATH
from compare_policy_lists import require
from compare_resolver_iterative_ecs import validate_reference
from compare_resolver_validation import same_record
from native_stock_build import validate as validate_build
from runtime_source import same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
S05 = ROOT / 'evidence/s05'
DIGEST = re.compile('[0-9a-f]{64}')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def original():
    """The pinned comparison covers the first two reads only."""
    raw = (S05 / 'resolver-iterative-unsolicited-ecs-inputs.json').read_bytes()
    reference = (S05 / 'resolver-iterative-unsolicited-ecs-reference.json').read_bytes()
    provenance = json.loads((S05 / 'resolver-validation-reference.json').read_bytes())['provenance']
    spec = json.loads(raw)
    validate_reference(json.loads(reference), spec, raw, ROOT, provenance, require_current=False)
    return spec, sha(reference)


def check_trial(trial, validating):
    """Require failure retention, one recovery fetch and cross-client warm selection."""
    require(trial['validation'] is validating and len(trial['replies']) == 4, 'recovery schedule differs')
    repair = DNSSEC_PATH[3:] if validating else PATH[3:]
    total = 0
    charge = None
    signatures = []
    for index, (row, path) in enumerate(zip(trial['replies'], (PATH, [], repair, []), strict=True)):
        valid = index >= 2
        total += len(path)
        require(same_record(row['peer'], path), 'recovery peer work differs')
        if path:
            leaf, = row['leaves']
            require(leaf['address'] == ('192.0.2.2' if valid else '192.0.2.1') and
                    same_record(leaf['options'], [] if valid else [[8, '00011818c63364']]) and
                    DIGEST.fullmatch(leaf['signature']), 'recovery leaf address, ECS or signature differs')
            signatures.append(leaf['signature'])
        else:
            require(row['leaves'] == [], 'unexpected warm leaf')
        require(row['client'] == ('127.0.0.31' if index in (0, 3) else '127.0.0.32') and
                row['id'] == 49500 + index and row['ednsflags'] == 0x8000 and
                row['flags'] == ((0x81a0 if validating else 0x8180) if valid else 0x8182) and
                row['address'] == ('192.0.2.2' if valid else None) and
                row['signature'] == (signatures[-1] if valid else None) and
                same_record(row['types'], [1, 46] if valid else []) and
                len(row['ttl']) == len(row['types']) and
                all(type(t) is int and 59 <= t <= 60 for t in row['ttl']) and
                row['local'] == ['192.0.2.41', 60], 'recovery client response or authority control differs')
        state = row['state']
        expected = dict(requests=index + 1, cache_hits=int(index == 3), cache_misses=min(index + 1, 3),
                        foreground_started=1 + int(valid), worker_failures=1, upstream_exchange_attempts=total)
        require(all(same_record(state[key], value) for key, value in expected.items()),
                'recovery lookup or physical exchange counts differ')
        budget = state['budget']
        if index == 2:
            charge = budget['cache_reserved_bytes']
            require(type(charge) is int and charge > 0, 'repaired answer charge missing')
        require(same_record(budget, dict(version=4, quiescent='true', workers_in_use=0, flights=0,
                    waiters_in_use=0, worker_acquisition_waiters=0, cache_entries=int(valid),
                    failure_entries=int(not valid), cache_reserved_bytes=charge if valid else 0,
                    cache_expiry_reclaims=0, cache_fifo_evictions=0)), 'recovery cache or ownership differs')
    require(signatures[0] != signatures[1] and same_record(trial['shutdown'], budget),
            'repair reused the rejected signature or changed ownership on shutdown')
    return total


def validate(record, *, require_current=True):
    commit = record['source_commit']
    build = record['build']
    validate_build(build, require_current=require_current)
    tools = subprocess.check_output(['git', 'rev-parse', commit + ':tools/reference'], cwd=ROOT, text=True).strip()
    require(same_record(record['schema'], 1) and record['case'] == 'S05-ECS-001' and
            record['tools_tree'] == tools and record['original_sha256'] == original()[1] and
            record['dnspython'] == '2.9.2' and record['cryptography'] == '51.0.1' and
            same_runtime_source(ROOT, build['source_commit'], commit), 'recovery source or inputs differ')
    paths = record['sources']
    required = {'tools/reference/' + name + '.py' for name in (
        'capture_iterative_recovery', 'verify_iterative_recovery', 'independent_dnssec',
        'capture_authority_handoff', 'native_stock_build', 'compare_resolver_iterative_ecs')}
    require(required <= set(paths) and paths == sorted(set(paths)) and
            all(re.fullmatch(r'tools/reference/\w+\.py', path) for path in paths),
            'recovery capture dependency missing')
    if require_current:
        require(not subprocess.check_output(['git', 'diff', '--name-only', commit, '--', *paths], cwd=ROOT),
                'recovery capture dependency changed')
    require(record['parent'] != record['namespace'] and
            all(re.fullmatch(r'net:\[[0-9]+\]', record[k]) for k in ('parent', 'namespace')),
            'recovery namespace was reused')
    trials = record['trials']
    for key in ('process', 'anchor'):
        identities = {trial[key] for trial in trials}
        require(len(identities) == 4 and all(DIGEST.fullmatch(value) for value in identities),
                'recovery process or fixture key reused')
    total = sum(check_trial(row, mode) for row, mode in zip(trials, (False, True, True, False), strict=True))
    return dict(daemons=len(trials), reads=sum(len(row['replies']) for row in trials), exchanges=total)
