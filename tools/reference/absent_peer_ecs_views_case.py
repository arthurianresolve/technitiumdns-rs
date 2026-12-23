"""Frozen view schedules with genuinely absent ECS in every peer response."""

import hashlib
import json

from short_source_views_case import ROOT, load_spec as parent_spec, source_paths as parent_sources
from short_source_views_case import profiles, runner_source, workload
from replay_resolver_service import require


INPUT = 'evidence/s05/absent-peer-ecs-views/inputs.json'
SOURCES = (INPUT, 'tools/reference/absent_peer_ecs_views_case.py', 'tools/reference/capture_absent_peer_ecs_views.py')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    require(hashlib.sha256((ROOT / extension['parent_inputs']).read_bytes()).hexdigest() == extension['parent_sha256'],
            'absent-peer-ECS view parent inputs changed')
    require(extension['omit_peer_ecs'] is True, 'absent-peer-ECS response policy changed')
    for parent in extension['parent_originals']:
        require(hashlib.sha256((ROOT / parent['path']).read_bytes()).hexdigest() == parent['sha256'],
                'absent-peer-ECS original common-input baseline changed')
    return parent_spec() | extension


def source_paths(commit):
    return list(dict.fromkeys((*parent_sources(commit), *SOURCES,
        *(parent['path'] for parent in load_spec()['parent_originals']))))
