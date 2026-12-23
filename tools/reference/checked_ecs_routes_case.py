"""Independent CD/checked query schedule and source identity for all native route positions."""

import hashlib
import itertools
import json

from encrypted_zero_denial_case import ROOT, runner_source as encrypted_runner, source_paths as encrypted_sources
from replay_resolver_service import require


INPUT = 'evidence/s05/checked-ecs-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/checked_ecs_routes_case.py', 'tools/reference/capture_checked_ecs_routes.py',
           'tools/reference/checked_ecs_routes_fixture.py',
           'evidence/s05/resolver-validation-ecs-inputs.json',
           'evidence/s05/resolver-validation-ecs-reference.json')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_input', 'parent_reference'):
        require(hashlib.sha256((ROOT / spec[key]).read_bytes()).hexdigest() == spec[key + '_sha256'],
                'checked ECS route parent fixture changed')
    parent = json.loads((ROOT / spec['parent_input']).read_bytes())
    return spec | {key: parent[key] for key in ('queries', 'first_id', 'udp_limit', 'observation_ms')}


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), (4,), spec['scenarios'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'scenarios', 'repeats')))


def source_paths(commit):
    return list(dict.fromkeys((*encrypted_sources(commit), *SOURCES)))


def runner_source(source, position):
    source = encrypted_runner(source, 'conditional' if position == 'legacy' else position)
    anchor = '    "tls" => DnsTransportProtocol.Tls,'
    require(source.count(anchor) == 1, 'checked ECS route transport anchor changed')
    return source.replace(anchor, '''    "udp" => DnsTransportProtocol.Udp,
    "tcp" => DnsTransportProtocol.Tcp,
''' + anchor)
