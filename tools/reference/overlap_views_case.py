"""Independent overlap schedules across two real groups and both upstream families."""

import hashlib
import itertools
import json

from exact_overlap_case import query_wire
from replay_resolver_service import require
from short_source_views_case import ROOT, app_identity, load_spec as parent_spec
from short_source_views_case import source_paths as parent_sources, runner_source as parent_runner
from short_source_views_case import workload as parent_workload


INPUT = 'evidence/s05/overlap-views/inputs.json'
SOURCES = (INPUT, 'tools/reference/overlap_views_case.py', 'tools/reference/capture_overlap_views.py',
           'tools/reference/exact_overlap_case.py')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    for key in ('parent_inputs', 'parent_reference'):
        require(hashlib.sha256((ROOT / extension[key]).read_bytes()).hexdigest() == extension[key + '_sha256'],
                'overlap-view independent parent changed')
    return parent_spec() | extension


def profiles(spec, position):
    return itertools.product(('udp',) if position == 'legacy' else spec['transports'], spec['families'],
                             spec['validation'], ('parent-live',) if position == 'legacy' else spec['kinds'][:-1], spec['repeats'])


def workload(spec, family, kind, legacy=False):
    require(kind in spec['kinds'] and legacy == (kind == 'parent-live'), 'unknown overlap-view profile')
    base = parent_workload(parent_spec(), family, 'live')
    if legacy:
        steps = [step | dict(variant='v0-narrow' if i == 0 else 'v1-narrow' if i in (1, 3) else 'unexpected')
                 for i, step in enumerate(base['steps'])]
        return base | spec | dict(steps=steps, view_clients=base['view_clients'], first_id=base['first_id'],
                                 want_do=True, upstream=dict(primary='127.0.0.11', fallback='127.0.0.12'), upstream_family=4)
    upstream = int(kind[1])
    first = int(kind[-1])
    clients = ['127.0.0.31', '127.0.0.32'] if family == 4 else ['fd00::31', 'fd00::32']
    addresses = ['198.51.100.0', '198.51.101.0'] if family == 4 else ['2001:db8:1:100::', '2001:db8:1:200::']
    prefix, broad = (24, 16) if family == 4 else (56, 48)
    fills = {}
    for view in (0, 1):
        for narrow in (True, False):
            fills[view, narrow] = dict(id=f'prime-v{view}-' + ('narrow' if narrow else 'broad'), view=view,
                client_bind=clients[view], address=addresses[0 if narrow else 1], source=prefix,
                peer_scope=prefix if narrow else broad, peer_ttl=120,
                peer_answer=f'192.0.2.{24 + view * 10 if narrow else 16 + view * 10}',
                variant=f'v{view}-' + ('narrow' if narrow else 'broad'))
    steps = [fills[v, n] for v in (first, 1 - first) for n in (True, False)]
    steps += [fills[v, n] | dict(id='warm-' + fills[v, n]['id']) for n in (True, False) for v in (0, 1)]
    steps += [fills[v, True] | dict(id=f'ad-request-v{v}', want_do=False, request_ad=True) for v in (0, 1)]
    return base | spec | dict(steps=steps, view_clients=clients, want_do='-do-' in kind, first_view=first,
                             upstream_family=upstream, upstream=dict(primary='127.0.0.11' if upstream == 4 else '::1',
                                                                    fallback='127.0.0.12' if upstream == 4 else '::1',
                                                                    primary_port=8854, fallback_port=8854 if upstream == 4 else 8855))


def source_paths(commit):
    spec = load_spec()
    return list(dict.fromkeys((*parent_sources(commit), *SOURCES, spec['parent_inputs'], spec['parent_reference'])))


def runner_source(source, position):
    return parent_runner(source, 'default' if position == 'legacy' else position)
