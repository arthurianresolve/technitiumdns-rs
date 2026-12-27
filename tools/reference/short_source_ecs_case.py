"""Frozen socket-client eligibility schedules and native route extension."""

import hashlib
import itertools
import json
import subprocess

from checked_ecs_routes_case import ROOT, runner_source as checked_runner, source_paths as checked_sources
from replay_resolver_service import require


INPUT = 'evidence/s05/short-source-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/short_source_ecs_case.py', 'tools/reference/capture_short_source_ecs.py')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for parent in spec['parents']:
        for suffix in ('inputs', 'reference'):
            path = f"evidence/s05/{parent['stem']}-{suffix}.json"
            require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == parent[suffix + '_sha256'],
                    'short-source ECS frozen parent changed')
    return spec


def parent_for(spec, family, kind):
    parent, = [parent for parent in spec['parents'] if parent['family'] == family and parent['kind'] == kind]
    return tuple(json.loads((ROOT / f"evidence/s05/{parent['stem']}-{suffix}.json").read_bytes())
                 for suffix in ('inputs', 'reference'))


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), spec['families'], (False,), spec['kinds'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def source_paths(commit):
    parents = [f"evidence/s05/{parent['stem']}-{suffix}.json" for parent in load_spec()['parents']
               for suffix in ('inputs', 'reference')]
    # Older captures predate optional capture utilities. Bind each only in
    # revisions whose source tree contains it, keeping archived manifests exact.
    shared = subprocess.check_output(['git', 'ls-tree', '--name-only', commit, '--',
        'tools/reference/reference_runner_files.py', 'tools/reference/capture_process.py',
        'tools/reference/ecs_capture_daemon.py'], cwd=ROOT, text=True).splitlines()
    return list(dict.fromkeys((*checked_sources(commit), *SOURCES, *parents, *shared)))


def runner_source(source, position):
    source = checked_runner(source, position)
    before = 'var endpoint = new IPEndPoint(IPAddress.Loopback, 15354);'
    require(source.count(before) == 1, 'short-source original listener anchor changed')
    source = source.replace(before, '''var endpoint = new IPEndPoint(
    spec.GetProperty("ecs_family").GetInt32() == 6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 15354);''')
    before = 'using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));'
    require(source.count(before) == 1, 'short-source original client socket anchor changed')
    return source.replace(before, 'using var client = new UdpClient(new IPEndPoint(endpoint.Address, 0));')


def workload(spec, family, kind, legacy=False):
    parent, _ = parent_for(spec, family, kind)
    return spec | {key: parent[key] for key in ('first_id', 'udp_limit', 'observation_ms', 'max_source', 'steps')} | dict(
        name=parent['name'] + '.' if legacy else spec['name'], zone='' if legacy else spec['name'],
        ttl=parent['ttl'], clients={str(family): dict(maximum=parent['max_source'])})
