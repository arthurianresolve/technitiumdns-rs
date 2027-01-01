"""Verify normalized signed UDP replies and direct CD/checked cache partitions."""

import hashlib
import json
import subprocess

from observe_s05_cache import ROOT, POOL, PROBE, overlay, validate_snapshots
from replay_resolver_service import require
from s05_cache_builds import reports, validate_build
from runtime_qualification import qualify_runtime_source as validate_runtime_source


FOLDER = ROOT / 'evidence/s05/udp-checked-ecs-cache'
SOURCES = (
    'tools/reference/replay_udp_checked_ecs_cache.py',
    'tools/reference/compare_native_validation_ecs.py',
    'tools/reference/compare_resolver_validation_ecs.py',
    'tools/reference/replay_s05_integrated.py',
    'tools/reference/replay_daemon_dnssec.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-validation-ecs-inputs.json',
    'evidence/s05/resolver-validation-ecs-reference.json',
)


def validate(record, variant, *, require_current=True, pinned_package=False):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == 'S05-ECS-001' and
            record['crypto_version'] == '43.0.0', 'signed UDP capture identity differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    def historical(path):
        return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)
    require(set(record['source_sha256']) == set(SOURCES) and
            all(digest == hashlib.sha256(historical(path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'signed UDP capture source differs')
    validate_build(record, variant, current=require_current, pinned_package=pinned_package)
    reviewed = (ROOT / 'evidence/s05/resolver-validation-ecs-native-candidate-a.json').read_bytes()
    require(hashlib.sha256(reviewed).hexdigest() ==
            'e93bde7d0b39feb41c430258bc622ebc85540594545aff98a0fed1451f2a13f6',
            'reviewed signed UDP comparison changed')
    require(record['trials'] == json.loads(reviewed)['trials'], 'signed UDP wire or peer-work result differs')
    ids = record['processes']
    require(len(ids) == len(set(ids)) == 2 and all(type(pid) is int and pid > 0 for pid in ids),
            'signed UDP process coverage differs')
    snapshots = record['snapshots']
    if variant == 'stock':
        require(snapshots == [], 'stock emitted signed UDP cache observations')
        return
    require(record['overlay_sha256'] == hashlib.sha256(overlay(
        historical(POOL).decode(), historical(PROBE).decode()).encode()).hexdigest(),
        'signed UDP observation overlay differs')
    validate_snapshots(snapshots)
    require({row['pid'] for row in snapshots} == set(ids) and len(snapshots) == 12,
            'signed UDP cache observation coverage differs')
    for pid in ids:
        rows = [row for row in snapshots if row['pid'] == pid]
        require([row['event'] for row in rows] == ['publish', 'warm'] * 3 and
                [row['entry_count'] for row in rows] == [1, 1, 2, 2, 3, 3],
                'signed UDP cache publication schedule differs')
        for index, row in enumerate(rows):
            require(row['failure_count'] == 0 and row['unchecked'] is (index < 4) and
                    row['ecs'] == ('198.51.101.0/24' if index in (2, 3) else '198.51.100.0/24') and
                    all(entry['network'] == entry['ecs'] and entry['validating'] is True and
                        entry['need_signatures'] is True and entry['client_source'] == 32
                        for entry in row['entries']), 'signed UDP cache partition metadata differs')
            expected_keys = {('198.51.100.0/24', True)}
            if index >= 2:
                expected_keys.add(('198.51.101.0/24', True))
            if index >= 4:
                expected_keys.add(('198.51.100.0/24', False))
            require({(entry['ecs'], entry['unchecked']) for entry in row['entries']} == expected_keys,
                    'signed UDP checked and CD cache entries merged')
            if row['event'] == 'warm':
                selected, = [entry for entry in row['entries'] if entry['selected']]
                require(selected['ecs'] == row['ecs'] and selected['unchecked'] == row['unchecked'],
                        'signed UDP selected the wrong validation or scope entry')


def verify(folder=FOLDER, *, require_current=True, pinned_package=False):
    require(type(pinned_package) is bool, 'signed UDP pinned package mode must be boolean')
    runs = reports(folder, current=True if pinned_package else require_current)
    pids, binaries, outcomes = set(), {}, None
    for variant in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            record = runs[f'{variant}-{repeat}']
            validate(record, variant, require_current=require_current,
                     pinned_package=pinned_package)
            require(pids.isdisjoint(record['processes']), 'signed UDP process reused between captures')
            pids.update(record['processes'])
            require(binaries.setdefault(variant, record['daemon_sha256']) == record['daemon_sha256'],
                    'signed UDP executable changed between runs')
            require(outcomes is None or outcomes == record['trials'], 'signed UDP stock and observer differ')
            outcomes = record['trials']
    return len(pids)


if __name__ == '__main__':
    print(verify(), 'signed UDP daemons matched the frozen six-query schedule.')
