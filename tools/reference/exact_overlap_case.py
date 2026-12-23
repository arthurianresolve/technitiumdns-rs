"""Independent exact-source and overlap schedules for signed and plain queries."""

import hashlib
import ipaddress
import itertools
import json
import struct

from check_signed_ecs_overlap import SUBNETS, answer, exact_steps
from replay_resolver_service import require
from short_source_ecs_case import ROOT, source_paths as shared_sources
from short_source_ecs_case import runner_source as shared_runner


INPUT = 'evidence/s05/exact-overlap-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/exact_overlap_case.py',
           'tools/reference/capture_exact_overlap.py',
           'tools/reference/check_signed_ecs_overlap.py',
           'tools/reference/audit_short_source_ecs.py')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for parent in spec['parents'].values():
        for key in ('inputs', 'reference'):
            if key in parent:
                require(hashlib.sha256((ROOT / parent[key]).read_bytes()).hexdigest() == parent[key + '_sha256'],
                        'exact/overlap parent changed')
    return spec


def profiles(spec, position):
    if position == 'legacy':
        return [('udp', 4, False, 'parent-overlap-wire', repeat) for repeat in spec['repeats']] + list(
            itertools.product(('dot', 'doh'), spec['families'], (True,),
                              ('parent-exact-0', 'parent-exact-1'), spec['repeats']))
    return itertools.product(spec['transports'], spec['families'], spec['validation'],
                             spec['main_kinds'], spec['repeats'])


def source_paths(commit):
    parents = [value for parent in load_spec()['parents'].values()
               for key, value in parent.items() if not key.endswith('_sha256')]
    return list(dict.fromkeys((*shared_sources(commit), *SOURCES, *parents)))


def runner_source(source, position):
    return shared_runner(source, 'default' if position == 'legacy' else position)


def workload(spec, family, kind, legacy=False):
    require(kind in spec['kinds'] and legacy == kind.startswith('parent-'),
            'unknown exact/overlap profile or parent position')
    result = spec | dict(mode='exact' if 'exact' in kind else 'overlap',
                         want_do=('exact' in kind if legacy else kind.endswith('-do')),
                         view=int(kind[-1]) if legacy and 'exact' in kind else 0)
    bind = '127.0.0.31' if family == 4 else 'fd00::31'
    if result['mode'] == 'exact':
        result['ttl'] = 60
        maximum = SUBNETS[family][3]
        steps = [dict(id=step.phase, address=step.client, source=step.source,
                      variant=step.variant, peer_scope=step.scope, peer_ttl=60,
                      peer_answer=answer(step.view, step.variant), client_bind=bind)
                 for step in exact_steps(family) if step.view == result['view']]
    else:
        parent = json.loads((ROOT / spec['parents']['overlap']['inputs']).read_bytes())
        client = spec['overlap_clients'][str(family)]
        maximum = client['source']
        result.update(ttl=120)
        steps = []
        for index, row in enumerate(parent['steps']):
            steps.append(row | dict(address=client['addresses'][int(index == 1)], source=client['source'],
                                    peer_scope=client['narrow'] if index == 0 else client['broad'] if index == 1 else 0,
                                    peer_ttl=120, variant=('narrow', 'broad', 'unexpected')[index], client_bind=bind))
        if legacy:
            require(family == 4, 'unsigned overlap parent has IPv4 ECS only')
            result.update(name=parent['name'] + '.', first_id=parent['first_id'])
        else:
            steps.append(steps[1] | dict(id='warm-broad', variant='unexpected', peer_answer='192.0.2.99', peer_scope=0))
    if not legacy:
        steps.append(steps[-1] | dict(id='request-ad-control', want_do=False, request_ad=True))
    result.update(steps=steps, zone='' if legacy else spec['name'],
                  clients={str(family): dict(maximum=maximum)}, maximum=maximum)
    return result


def query_wire(spec, step, index, legacy=False):
    name = b''.join(bytes([len(label)]) + label.encode('ascii')
                    for label in spec['name'].rstrip('.').split('.')) + b'\0'
    address = ipaddress.ip_address(step['address'])
    data = struct.pack('!HBB', 1 if address.version == 4 else 2, step['source'], 0)
    data += address.packed[:(step['source'] + 7) // 8]
    options = struct.pack('!HH', 8, len(data)) + data
    flags = 0x100 | (0x20 if step.get('request_ad', False) else 0)
    do = step.get('want_do', spec['want_do'])
    return (struct.pack('!6H', spec['first_id'] + index, flags, 1, 0, 0, 1) + name + struct.pack('!2H', 1, 1) +
            b'\0' + struct.pack('!HHIH', 41, spec['udp_limit'], 0x8000 if do else 0, len(options)) + options)
