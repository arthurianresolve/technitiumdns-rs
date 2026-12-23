"""Frozen source-zero chronology extended to supported native route positions."""

import hashlib
import itertools
import json

from short_source_ecs_case import ROOT, source_paths as shared_sources, runner_source as shared_runner
from replay_resolver_service import require

INPUT = 'evidence/s05/source-zero-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/source_zero_routes_case.py', 'tools/reference/capture_source_zero_routes.py')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_input', 'parent_reference'):
        require(hashlib.sha256((ROOT / spec[key]).read_bytes()).hexdigest() == spec[key + '_sha256'],
                'source-zero chronology parent changed')
    return spec


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), (4,), (False,), spec['kinds'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def source_paths(commit):
    spec = load_spec()
    return list(dict.fromkeys((*shared_sources(commit), *SOURCES, spec['parent_input'], spec['parent_reference'])))


def runner_source(source, position):
    return shared_runner(source, 'default' if position == 'legacy' else position)


def workload(spec, family, kind, legacy=False):
    require(kind == 'zero-first', 'unknown source-zero schedule')
    parent = json.loads((ROOT / spec['parent_input']).read_bytes())
    zero = '0.0.0.0' if family == 4 else '::'
    ordinary = '198.51.100.0' if family == 4 else '2001:db8:1234::'
    source, maximum = (24, 32) if family == 4 else (56, 64)
    bind = '127.0.0.31' if family == 4 else 'fd00::31'
    steps = []
    for index, phase in enumerate(('zero-prime', 'ordinary-prime', 'zero-warm', 'ordinary-warm')):
        is_zero = index % 2 == 0
        steps.append(dict(id=phase, address=zero if is_zero else ordinary, source=0 if is_zero else source,
                          peer_scope=(32 if family == 4 else 128) if index == 0 else 0,
                          peer_answer=('192.0.2.10' if index == 0 else '192.0.2.20' if index == 1 else '192.0.2.99'),
                          client_bind=bind))
    return spec | dict(name=parent['name'] + '.' if legacy else spec['name'], zone='' if legacy else spec['name'],
                       clients={str(family): dict(maximum=maximum)}, steps=steps)
