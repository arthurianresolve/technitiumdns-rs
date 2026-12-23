"""Frozen expiry/held-peer control extended to all native route positions."""

import copy
import hashlib
import itertools
import json

from short_source_ecs_case import ROOT, load_spec as live_spec, parent_for
from short_source_ecs_case import runner_source as live_runner, source_paths as live_sources
from replay_resolver_service import require


INPUT = 'evidence/s05/expired-short-source/inputs.json'
SOURCES = (INPUT, 'tools/reference/expired_short_source_case.py', 'tools/reference/capture_expired_short_source.py')


def load_spec():
    extension = json.loads((ROOT / INPUT).read_bytes())
    for suffix in ('inputs', 'reference'):
        path = f"evidence/s05/{extension['parent']}-{suffix}.json"
        require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == extension[suffix + '_sha256'],
                'expired shorter-source parent changed')
    return live_spec() | extension


def parent():
    spec = load_spec()
    return tuple(json.loads((ROOT / f"evidence/s05/{spec['parent']}-{suffix}.json").read_bytes())
                 for suffix in ('inputs', 'reference'))


def workload(spec, family, kind, legacy=False):
    require(kind == 'outside', 'unknown expired socket-client schedule')
    original, _ = parent()
    steps = copy.deepcopy(original['steps'])
    if family == 4:
        mapped, _ = parent_for(live_spec(), 4, 'upper')
        for step, source in zip(steps, mapped['steps'][:2], strict=True):
            step.update({key: source[key] for key in ('client_bind', 'address', 'source')})
        steps[0]['peer_scope'] = steps[0]['source']
    require(not legacy or family == 6, 'the frozen original expiry parent uses IPv6 sockets')
    return spec | {key: original[key] for key in ('first_id', 'udp_limit', 'observation_ms', 'wait_before_lookup_ms',
                                                  'refresh_wait_ms', 'client_timeout_ms', 'forwarder_timeout_ms',
                                                  'stale_window', 'stale_answer_ttl', 'expiry_reset_ttl')} | dict(
        name=original['name'] + '.' if legacy else spec['name'], zone='' if legacy else spec['name'],
        steps=steps, clients={str(family): dict(maximum=32 if family == 4 else 64)}, ttl=original['ttl'])


def profiles(spec, position):
    if position == 'legacy':
        return itertools.product(('udp',), (6,), (False,), spec['kinds'], spec['repeats'])
    return itertools.product(*(spec[key] for key in ('transports', 'families', 'validation', 'kinds', 'repeats')))


def source_paths(commit):
    paths = [f"evidence/s05/{load_spec()['parent']}-{suffix}.json" for suffix in ('inputs', 'reference')]
    return list(dict.fromkeys((*live_sources(commit), *SOURCES, *paths)))


def runner_source(source, position):
    source = live_runner(source, position)
    for before, after in (('server.ServeStaleMaxWaitTime = 1000;', 'server.ServeStaleMaxWaitTime = 100;'),
                          ('server.ClientTimeout = 1500;', 'server.ClientTimeout = 3000;'),
                          ('server.ForwarderTimeout = 1000;', 'server.ForwarderTimeout = 2000;'),
                          ('server.CacheZoneManager.ServeStaleTtl = 20;', '''server.CacheZoneManager.ServeStaleTtl = 20;
server.CacheZoneManager.ServeStaleAnswerTtl = 30;
server.CacheZoneManager.ServeStaleResetTtl = 10;''')):
        require(source.count(before) == 1, 'expired original timeout/stale setting anchor changed')
        source = source.replace(before, after)
    return source
