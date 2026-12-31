"""Verify distinct daemon identities across current S05 evidence scopes."""

import gzip
import json
from itertools import combinations

from compare_policy_lists import require
import verify_s05_gap_evidence as cache_gate
import verify_s05_integrated_authority_current as authority
import verify_s05_signed_ecs_current as signed_ecs
import verify_integrated_forwarder as integrated
import verify_iterative_cache_boundary as iterative_cache
import verify_private_ecs_routes as private_ecs
import verify_udp_checked_ecs_cache as signed_udp_cache
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source
from s05_cache_builds import reports as signed_cache_reports


EXPECTED_COUNTS = {
    'cache_udp': 80,
    'authority': 94,
    'signed_ecs': 64,
    'signed_udp_cache': 8,
    'iterative_cache_boundary': 48,
    'denial': 2,
    'private_ecs_routes': 720,
}


def read(path):
    return json.loads(path.read_bytes())


def cache_and_udp_pids():
    folder = cache_gate.CURRENT
    # The archive-mode source verifier checks an older cache cohort. The
    # aggregate always counts this current-scope cohort, so bind it directly
    # before reading process IDs in either qualification mode.
    verify_group(cache_gate.ROOT, sorted(folder.glob('*.json*')), cache_gate.CURRENT_SHA,
                 'current default cache and UDP reuse')
    schedules = json.loads(gzip.decompress((folder / 'schedules.json.gz').read_bytes()))
    pids = []
    for schedule in schedules:
        for run in schedule['runs']:
            report = run['report']
            pids.extend(report.get('process_ids', [report.get('process_id')]))
    expected_reuse = {
        f'udp-reuse-{variant}-{repeat}.json'
        for variant in ('stock', 'observer') for repeat in ('a', 'b')
    }
    paths = sorted(folder.glob('udp-reuse-*.json'))
    require({path.name for path in paths} == expected_reuse,
            'current UDP reuse evidence inventory differs')
    for path in paths:
        record = read(path)
        pids.extend(trial['pid'] for trial in record['trials'])
    return pids


def authority_pids():
    return [pid
            for name in ('integrated-a.json', 'integrated-b.json')
            for pid in read(authority.FOLDER / name)['process_ids']]


def signed_ecs_pids():
    return [trial['daemon_pid']
            for name in signed_ecs.RECORDS
            for role in ('stock', 'observer')
            for trial in read(signed_ecs.FOLDER / name)[role]['trials']]


def private_ecs_pids(*, require_current):
    folders = (private_ecs.FOLDER,
               private_ecs.FOLDER.parent / 'private-tcp-routes',
               private_ecs.FOLDER.parent / 'private-additional-routes')
    pids = []
    for folder in folders:
        private_ecs.verify(folder, require_current=require_current)
        # The aggregate measures the current pinned process cohort even while
        # also validating the older top-level route archive in archive mode.
        if not require_current:
            private_ecs.verify(folder, require_current=True)
        records = signed_cache_reports(folder, current=True)
        for variant in ('stock', 'observer'):
            for repeat in ('a', 'b'):
                pids.extend(row['pid'] for row in records[f'{variant}-{repeat}']['results'])
    return pids


def signed_udp_cache_pids(*, require_current):
    signed_udp_cache.verify(require_current=require_current)
    if not require_current:
        signed_udp_cache.verify(require_current=True)
    records = signed_cache_reports(signed_udp_cache.FOLDER, current=True)
    return [pid for variant in ('stock', 'observer') for repeat in ('a', 'b')
            for pid in records[f'{variant}-{repeat}']['processes']]


def iterative_cache_pids(*, require_current):
    iterative_cache.verify(require_current=require_current)
    if not require_current:
        iterative_cache.verify(require_current=True)
    records = signed_cache_reports(iterative_cache.FOLDER, current=True)
    return [row['pid'] for variant in ('stock', 'observer') for repeat in ('a', 'b')
            for row in records[f'{variant}-{repeat}']['processes']]


def denial_pids(*, require_current):
    folder = integrated.CURRENT_DENIAL
    spec, original = integrated.denial.inputs_and_reference()
    integrated.denial.check_fixture(spec, original)
    verify_group(integrated.trials.ROOT, sorted(folder.glob('*.json')),
                 integrated.CURRENT_DENIAL_SHA, 'current-source S05 denial pair')
    integrated.denial.verify_export(folder, spec, original, require_current=require_current)
    comparison = read(folder / 'comparison.json')
    reports = [read(folder / f'candidate-{part}.json') for part in 'ab']
    pids = [report['process_id'] for report in reports]
    require(pids == comparison['process_ids'],
            'current denial process identities differ from the comparison')
    for report in reports:
        provenance = report['provenance']
        require(provenance['source_commit'] == comparison['source_commit'],
                'current denial candidate source differs from the comparison')
        qualify_runtime_source(provenance.get('runtime_source'), integrated.trials.ROOT,
                               comparison['source_commit'], require_current=require_current)
    require(len(pids) == 2, 'current denial process count differs')
    return pids


def validate_scope_pids(scopes):
    require(set(scopes) == set(EXPECTED_COUNTS), 'current S05 process scope inventory differs')
    normalized = {}
    for scope, expected in EXPECTED_COUNTS.items():
        pids = scopes[scope]
        require(len(pids) == expected and all(type(pid) is int and pid > 0 for pid in pids)
                and len(set(pids)) == expected,
                f'current {scope} process identity count differs')
        normalized[scope] = set(pids)
    for (first_name, first), (second_name, second) in combinations(normalized.items(), 2):
        require(first.isdisjoint(second),
                f'current S05 daemon identity is reused across {first_name} and {second_name}')
    return dict(scopes={name: len(pids) for name, pids in normalized.items()},
                daemons=sum(map(len, normalized.values())))


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    # Each source verifier remains authoritative for its own file hashes,
    # build provenance, frozen expectations, and within-scope process checks.
    cache_gate.verify(require_current=require_current)
    signed_ecs.verify(require_current=require_current)
    authority.verify(require_current=require_current)
    return validate_scope_pids({
        'cache_udp': cache_and_udp_pids(),
        'authority': authority_pids(),
        'signed_ecs': signed_ecs_pids(),
        'signed_udp_cache': signed_udp_cache_pids(require_current=require_current),
        'iterative_cache_boundary': iterative_cache_pids(require_current=require_current),
        'denial': denial_pids(require_current=require_current),
        'private_ecs_routes': private_ecs_pids(require_current=require_current),
    })


if __name__ == '__main__':
    print(verify(), 'Current S05 evidence scopes use distinct daemon processes.')
