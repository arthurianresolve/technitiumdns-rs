"""Verify the current-source signed ECS matrix as a separate S05 scope."""

import hashlib
import json
from pathlib import Path
import re

from check_signed_ecs_overlap import PROBE, POOL, SOURCES, verify as verify_record
from compare_policy_lists import require
from observe_bind_ecs_views import ROOT, committed, overlay
from reviewed_evidence import verify_group


FOLDER = ROOT / 'evidence/s05/signed-ecs-current-d38f800a'
CAPTURE_COMMIT = 'd38f800a8d3166d8c0df3bcc4ce374ef5d8db148'
GROUP_SHA = '2f6a490374b03c313c51af6e2131c78fdbd5bbc54fe1c9e88fe5d90f6ba3e57a'
RECORDS = (
    'ecs-doh-exact.json',
    'ecs-doh-overlap.json',
    'ecs-doh-zero-cap.json',
    'ecs-dot-exact.json',
    'ecs-dot-overlap.json',
    'ecs-dot-zero-cap.json',
)
PROJECT_TARGETS = {
    'tdns_authority', 'tdns_cache', 'tdns_config', 'tdns_engine', 'tdns_policy',
    'tdns_resolver', 'tdns_transport', 'tdns_wire', 'tdnsd', 'hickory_net',
    'hickory_proto', 'hickory_resolver',
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    paths = sorted(FOLDER.glob('*.json'))
    require([path.name for path in paths] == ['builds.json', *RECORDS],
            'current signed ECS matrix inventory differs')
    verify_group(ROOT, paths, GROUP_SHA, 'current-source signed ECS matrix')

    builds = json.loads((FOLDER / 'builds.json').read_bytes())
    require(isinstance(builds, list) and len(builds) == 2,
            'current signed ECS stock and observer builds are missing')
    source_pool = committed(CAPTURE_COMMIT, POOL)
    observer_pool = overlay(source_pool, committed(CAPTURE_COMMIT, PROBE))
    pool_digests = (sha256(source_pool.encode()), sha256(observer_pool.encode()))
    for build, pool_digest in zip(builds, pool_digests, strict=True):
        require(build['profile'] == 'dev'
                and build['features'] == ['tdns-resolver/fixture-roots']
                and build['pool_sha256'] == pool_digest
                and all(re.fullmatch(r'[a-f0-9]{64}', build[key])
                        for key in ('binary_sha256', 'compiler_messages_sha256',
                                    'build_log_sha256', 'clean_log_sha256')),
                'current signed ECS build provenance differs')
        artifacts = build['project_artifacts']
        require({row['target'] for row in artifacts} == PROJECT_TARGETS
                and len(artifacts) == len(PROJECT_TARGETS)
                and all(row['fresh'] is False for row in artifacts),
                'current signed ECS project packages were not rebuilt cleanly')
    require(builds[0]['binary_sha256'] != builds[1]['binary_sha256']
            and builds[0]['project_artifacts'] == builds[1]['project_artifacts'],
            'current signed ECS build roles are not independently rebuilt')

    process_ids = set()
    replies = snapshots = 0
    for name in RECORDS:
        record = json.loads((FOLDER / name).read_bytes())
        transport, schedule = name.removeprefix('ecs-').removesuffix('.json').split('-', 1)
        require((record['transport'], record['schedule']) == (transport, schedule),
                'current signed ECS filename and schedule differ')
        require(record['source_commit'] == CAPTURE_COMMIT,
                'current signed ECS capture commit differs')
        require(record['stock']['daemon_sha256'] == builds[0]['binary_sha256']
                and record['observer']['daemon_sha256'] == builds[1]['binary_sha256']
                and record['overlay_sha256'] == builds[1]['pool_sha256'],
                'current signed ECS build role differs')
        verify_record(record, require_current=require_current)
        for role in ('stock', 'observer'):
            for trial in record[role]['trials']:
                pid = trial['daemon_pid']
                require(pid not in process_ids, 'current signed ECS daemon process identity was reused')
                process_ids.add(pid)
                expected_peer_queries = {'overlap': 16, 'exact': 24, 'zero-cap': 8}[schedule]
                require(all(sum(query['source'] == source for query in trial['queries'])
                            == expected_peer_queries for source in SOURCES),
                        'current signed ECS peer query counts differ')
                replies += len(trial['replies'])
                if role == 'observer':
                    snapshots += len(trial['cache'])

    require(len(process_ids) == 64 and replies == 512 and snapshots == 256,
            'current signed ECS process, reply, or snapshot total differs')
    return dict(capture_commit=CAPTURE_COMMIT, schedules=len(RECORDS),
                daemons=len(process_ids), replies=replies, observer_snapshots=snapshots,
                review_status='independent review pending')


if __name__ == '__main__':
    print(verify(), 'Current-source signed ECS matrix passed. Integrated S05 qualification remains open.')
