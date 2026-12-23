"""Frozen broad-expiry comparison with a live narrow entry on native routes."""

import copy
import hashlib
import itertools
import json

from short_source_ecs_case import ROOT, source_paths as shared_sources, runner_source as shared_runner
from replay_resolver_service import require

INPUT = 'evidence/s05/broad-expiry-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/broad_expiry_routes_case.py', 'tools/reference/capture_broad_expiry_routes.py')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_input', 'parent_reference'):
        require(hashlib.sha256((ROOT / spec[key]).read_bytes()).hexdigest() == spec[key + '_sha256'],
                'broad-expiry parent changed')
    return spec


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), (4,), (False,), spec['kinds'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def source_paths(commit):
    spec = load_spec()
    return list(dict.fromkeys((*shared_sources(commit), *SOURCES, spec['parent_input'], spec['parent_reference'])))


def runner_source(source, position):
    source = shared_runner(source, 'default' if position == 'legacy' else position)
    before = 'server.ServeStale = true;'
    require(source.count(before) == 1, 'broad-expiry original stale setting anchor changed')
    return source.replace(before, 'server.ServeStale = false;')


def workload(spec, family, kind, legacy=False):
    require(kind == 'broad-expiry', 'unknown broad-expiry schedule')
    parent = json.loads((ROOT / spec['parent_input']).read_bytes())
    steps = copy.deepcopy(parent['steps'])
    if not legacy:
        steps[0]['peer_ttl'] = spec['narrow_ttl']
        steps.append(dict(steps[2], id='warm-inside-live-narrow'))
    for step in steps:
        step['client_bind'] = '127.0.0.31' if family == 4 else 'fd00::31'
    if family == 6:
        for index, step in enumerate(steps):
            step.update(address='2001:db8:1:101::' if index == 1 else '2001:db8:1:100::', source=64,
                        peer_scope=64 if index == 0 else 56 if index == 1 else 0)
    return spec | dict(name=parent['name'] + '.' if legacy else spec['name'], zone='' if legacy else spec['name'],
                       clients={str(family): dict(maximum=24 if family == 4 else 64)}, steps=steps,
                       ttl=parent['ttl'] if legacy else spec['narrow_ttl'])
