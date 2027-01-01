"""Check paired iterative cache observations and unsupported-route admission."""

import hashlib
import json
import subprocess

from check_iterative_ecs_candidate import validate_profile
from observe_s05_cache import POOL, PROBE, overlay, validate_snapshots
import native_admission_build
from replay_iterative_cache_boundary import ROOT, SOURCES
from replay_resolver_service import require
from s05_cache_builds import reports, validate_build
from runtime_qualification import qualify_runtime_source as validate_runtime_source


FOLDER = ROOT / 'evidence/s05/iterative-cache-boundary'


def expected_results():
    lines = [f'iterative validation={validating} ECS-free cold 4 peer requests, '
             'warm 0, after failure expiry 1; all client replies SERVFAIL without AD or ECS'
             for validating in (False, True)]
    fixture = json.loads((ROOT / 'evidence/s05/resolver-iterative-reference.json').read_bytes())
    spec = json.loads((ROOT / 'evidence/s05/resolver-iterative-inputs.json').read_bytes())
    for row in fixture['trials']:
        label = ('iterative', row['scenario'], row['validation'])
        if not row['validation'] and row['scenario'] != 'insecure_delegation':
            for index in (0, 1, 2, 1):
                lines.append(f"Pending RRSIG difference {label} {spec['queries'][index]['phase']} "
                             'original [1] required Rust [1, 46]')
        lines.append(f'Paired daemon {label} native False checked cold/warm/CD/checked, requests '
                     f"{11 if row['validation'] else 4} original {len(row['peer'])}")
    return lines


def validate(record, variant, *, require_current=True, pinned_package=False):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == 'S05-ECS-001', 'iterative case differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    def historical(path):
        return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)
    require(set(record['source_sha256']) == set(SOURCES) and
            all(digest == hashlib.sha256(historical(path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'iterative capture source differs')
    validate_build(record, variant, current=require_current, pinned_package=pinned_package)
    require(record['rustc'].startswith('rustc 1.99.1 ') and record['admission_features'] ==
            ['dnscrypt', 'tdns-resolver/fixture-roots'], 'iterative admission build differs')
    require(len(record['profiles']) == 2, 'iterative validation profile missing')
    for profile, validating in zip(record['profiles'], (False, True), strict=True):
        validate_profile(profile, validating, signature_complete=True)
    require(record['results'] == expected_results(), 'iterative wire or peer-work result differs')
    processes = record['processes']
    ids = [row['pid'] for row in processes]
    require(len(ids) == len(set(ids)) == 12 and all(type(pid) is int and pid > 0 for pid in ids)
            and [row['suite'] for row in processes] == ['unsolicited'] * 4 + ['signed'] * 8,
            'iterative daemon process coverage differs')
    expected_admission = []
    for mode in ('iterative', 'dnscrypt'):
        for validating in (False, True):
            for position in ('default', 'conditional', 'named'):
                shape = mode == 'iterative' and position != 'default'
                error = ('a conditional rule requires a forwarder' if shape else
                         'native ' + ('DNSCrypt' if mode == 'dnscrypt' else mode) + ' ECS is not supported')
                expected_admission.append(dict(mode=mode, validating=validating, position=position,
                    exit_code=1, error=error, dns_ready=False, peer_queries=0,
                    ecs_disabled='same-shape-rejection' if shape else 'ready'))
    require(record['admission'] == expected_admission, 'iterative or DNSCrypt admission boundary differs')
    rows = record['snapshots']
    if variant == 'stock':
        require(rows == [], 'stock emitted iterative observations')
        return
    require(record['overlay_sha256'] == hashlib.sha256(overlay(
        historical(POOL).decode(), historical(PROBE).decode()).encode()).hexdigest(),
        'iterative observer overlay differs')
    validate_snapshots(rows)
    require({row['pid'] for row in rows} == set(ids) and len(rows) == 48,
            'iterative cache observation coverage differs')
    for index, process in enumerate(processes):
        snapshots = [row for row in rows if row['pid'] == process['pid']]
        invalid = index in (1, 3)
        validating = index == 2 or (index >= 4 and index % 2 == 0)
        events = (['publish', 'failure', 'publish'] if invalid else ['publish'] if index < 4 else
                  ['publish', 'warm', 'checked' if validating else 'warm', 'warm', 'warm'])
        require([row['event'] for row in snapshots] == events, 'iterative cache event schedule differs')
        for row in snapshots:
            require(row['ecs'] is None and row['scope_count'] == 0 and
                    row['entry_count'] == (0 if invalid else 1) and
                    row['failure_count'] == (1 if invalid else 0), 'iterative cache admission differs')
            for entry in row['entries']:
                require(entry['network'] is None and entry['ecs'] is None and
                        entry['validating'] is validating and entry['need_signatures'] is True and
                        entry['unchecked'] is False, 'iterative cached proof metadata differs')


def verify(folder=FOLDER, *, require_current=True, pinned_package=False):
    require(type(pinned_package) is bool, 'iterative pinned package mode must be boolean')
    runs = reports(folder, current=True if pinned_package else require_current)
    build = runs['admission-build']
    if require_current or pinned_package:
        native_admission_build.validate(build, require_current=require_current)
    else:
        validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=False)
        require(build['schema'] == 1 and build['isolated_target'] is True and
                build['features'] == ['dnscrypt', 'tdns-resolver/fixture-roots'] and
                build['rustc'].startswith('rustc 1.99.1 '), 'isolated admission build differs')
    pids, binaries, baseline = set(), {}, None
    for variant in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            record = runs[f'{variant}-{repeat}']
            validate(record, variant, require_current=require_current,
                     pinned_package=pinned_package)
            require(record['admission_daemon_sha256'] == build['binary_sha256'],
                    'admission executable differs from the isolated rebuild')
            ids = {row['pid'] for row in record['processes']}
            require(pids.isdisjoint(ids), 'iterative daemon reused between captures')
            pids.update(ids)
            require(binaries.setdefault(variant, record['daemon_sha256']) == record['daemon_sha256'],
                    'iterative executable changed between runs')
            summary = {key: record[key] for key in ('profiles', 'results', 'admission',
                                                    'admission_daemon_sha256')}
            require(baseline is None or summary == baseline, 'iterative stock and observer outcomes differ')
            baseline = summary
    return len(pids)


if __name__ == '__main__':
    print(verify(), 'iterative daemons matched across stock and observer pairs.')
