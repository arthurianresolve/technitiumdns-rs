"""Expired covered-socket schedule with a held refresh and a final warm read."""

import copy
import hashlib
import itertools
import json

from expired_short_source_case import ROOT, parent
from expired_short_source_case import load_spec as outside_spec, runner_source, source_paths as outside_sources
from expired_short_source_case import workload as outside_workload
from replay_resolver_service import require


INPUT = 'evidence/s05/expired-inside-source/inputs.json'
SOURCES = (INPUT, 'tools/reference/expired_inside_case.py', 'tools/reference/capture_expired_inside.py')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    require(hashlib.sha256((ROOT / extension['parent_inputs']).read_bytes()).hexdigest() == extension['parent_sha256'],
            'expired inside-client parent settings changed')
    return outside_spec() | extension


def workload(spec, family, kind, legacy=False):
    require(kind == 'inside', 'unknown expired covered-socket schedule')
    recipe = outside_workload(spec, family, 'outside', legacy)
    if not legacy:
        recipe = recipe | dict(steps=copy.deepcopy(recipe['steps']))
        recipe['steps'][1].update(id='lookup-inside-after-expiry', client_bind=recipe['steps'][0]['client_bind'])
        warm = dict(recipe['steps'][1], id='warm-after-refresh')
        warm.pop('peer_delay_ms')
        recipe['steps'].append(warm)
    return recipe


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), (6,), (False,), spec['kinds'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def source_paths(commit):
    return list(dict.fromkeys((*outside_sources(commit), *SOURCES)))
