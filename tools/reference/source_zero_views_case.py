"""Frozen source-zero/covering coexistence and independent expiry across two views."""

import hashlib
import itertools
import json

import overlap_views_case as parent
from replay_resolver_service import require

ROOT = parent.ROOT
INPUT = 'evidence/s05/source-zero-views/inputs.json'
SOURCES = (INPUT, 'tools/reference/source_zero_views_case.py', 'tools/reference/capture_source_zero_views.py',
           'tools/reference/capture_source_zero_routes.py', 'tools/reference/source_zero_routes_case.py')
query_wire = parent.query_wire


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    for value in extension['parents'].values():
        require(hashlib.sha256((ROOT / value['path']).read_bytes()).hexdigest() == value['sha256'],
                'source-zero view independent parent changed')
    return parent.load_spec() | extension


def profiles(spec, position):
    require(position in spec['positions'], 'source-zero view matrix has no legacy route')
    return itertools.product(*(spec[k] for k in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def workload(spec, family, kind, legacy=False):
    require(kind in spec['kinds'] and not legacy, 'unknown source-zero view profile')
    upstream, expired, view = kind.split('-')
    first = int(view[-1])
    recipe = parent.workload(parent.load_spec(), family, f'{upstream}-do-v{first}')
    zero = '0.0.0.0' if family == 4 else '::'
    ordinary = '198.51.100.0' if family == 4 else '2001:db8:1:100::'
    prefix, width = (24, 32) if family == 4 else (56, 128)
    fills = {}
    for v in (0, 1):
        for label in ('zero', 'cover'):
            special = label == 'zero'
            fills[v, label] = dict(id=f'prime-v{v}-{label}', view=v, entry_class=label,
                client_bind=recipe['view_clients'][v], address=zero if special else ordinary,
                source=0 if special else prefix, peer_scope=width if special else 0,
                peer_ttl=spec['short_ttl'] if v == first and label == expired else spec['long_ttl'],
                peer_answer=f'192.0.2.{10 + v if special else 20 + v}', variant=f'v{v}-{label}')
    steps = [fills[v, k] for v in (first, 1-first) for k in ('zero', 'cover')]
    steps += [fills[v, k] | dict(id=f'warm-v{v}-{k}') for v in (0, 1) for k in ('zero', 'cover')]
    survivor, other = ('cover' if expired == 'zero' else 'zero'), 1-first
    queries = [(first, survivor), (other, 'zero'), (other, 'cover'), (first, 'cover'),
               (first, 'zero'), (first, 'cover'), (other, 'zero'), (other, 'cover')]
    steps += [fills[v, k] | dict(id=f'post-{i}-v{v}-{k}', variant=f'fresh-v{v}',
              peer_answer=f'192.0.2.{80 + v}', peer_ttl=spec['long_ttl'], peer_scope=0,
              wait_expiry=i == 0) for i, (v, k) in enumerate(queries)]
    return recipe | spec | dict(steps=steps, expired_class=expired, expired_view=first,
                               first_view=first, want_do=True, stale_window=0)


def source_paths(commit):
    return list(dict.fromkeys((*parent.source_paths(commit), *SOURCES,
                              *(v['path'] for v in load_spec()['parents'].values()))))


def runner_source(source, position):
    source = parent.runner_source(source, position)
    before = 'server.ServeStale = true;'
    require(source.count(before) == 1, 'source-zero view stale policy anchor differs')
    source = source.replace(before, 'server.ServeStale = false;')
    before = 'scenario, validation, assemblies,'
    require(source.count(before) == 1, 'source-zero view actual policy identity anchor differs')
    return source.replace(before, 'scenario, validation, serveStale = server.ServeStale, assemblies,')
