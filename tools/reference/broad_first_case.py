"""Frozen broad-first publications with both cold requests already in flight."""

import hashlib
import itertools
import json

from exact_overlap_case import query_wire
from replay_resolver_service import require
from short_source_ecs_case import ROOT, source_paths as shared_sources
from short_source_ecs_case import runner_source as shared_runner


INPUT = 'evidence/s05/broad-first-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/broad_first_case.py', 'tools/reference/capture_broad_first.py',
           'tools/reference/exact_overlap_case.py', 'tools/reference/capture_exact_overlap.py')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for parent in spec['parents']:
        for kind in ('inputs', 'reference'):
            path = ROOT / f"evidence/s05/{parent['stem']}-{kind}.json"
            require(hashlib.sha256(path.read_bytes()).hexdigest() == parent[kind + '_sha256'],
                    'broad-first independent parent changed')
    return spec


def parent_for(spec, family):
    parent, = [p for p in spec['parents'] if p['family'] == family]
    return tuple(json.loads((ROOT / f"evidence/s05/{parent['stem']}-{kind}.json").read_bytes())
                 for kind in ('inputs', 'reference'))


def profiles(spec, position):
    return itertools.product(('udp',) if position == 'legacy' else spec['transports'], spec['families'],
                             (False,) if position == 'legacy' else spec['validation'],
                             ('broad-first-plain',) if position == 'legacy' else spec['kinds'], spec['repeats'])


def workload(spec, family, kind, legacy=False):
    require(kind in spec['kinds'], 'unknown broad-first query form')
    parent, _ = parent_for(spec, family)
    steps = [step | dict(peer_ttl=120, variant=('broad', 'narrow', 'unexpected')[i],
                         client_bind='127.0.0.31' if family == 4 else 'fd00::31')
             for i, step in enumerate(parent['steps'])]
    if not legacy:
        steps.append(steps[0] | dict(id='warm-outside-narrow', peer_answer='192.0.2.99',
                                    peer_scope=0, variant='unexpected'))
        steps.append(steps[-1] | dict(id='request-ad-control', want_do=False, request_ad=True))
    return spec | dict(name=parent['name'] + '.' if legacy else spec['name'],
                       zone='' if legacy else spec['name'], mode='overlap', want_do=kind.endswith('-do'),
                       first_id=parent['first_id'] if legacy else spec['first_id'], steps=steps,
                       maximum=parent['max_source'], clients={str(family): dict(maximum=parent['max_source'])})


def source_paths(commit):
    parents = [f"evidence/s05/{p['stem']}-{kind}.json" for p in load_spec()['parents'] for kind in ('inputs', 'reference')]
    return list(dict.fromkeys((*shared_sources(commit), *SOURCES, *parents)))


def runner_source(source, position):
    return shared_runner(source, 'default' if position == 'legacy' else position)
