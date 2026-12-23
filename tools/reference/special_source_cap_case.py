"""Frozen source-classification and capped-echo profiles sharing one route campaign."""

import hashlib
import ipaddress
import itertools
import json
import struct

from short_source_ecs_case import ROOT, source_paths as shared_sources, runner_source as shared_runner
from replay_resolver_service import require

INPUT = 'evidence/s05/special-source-cap-routes/inputs.json'
SOURCES = (INPUT, 'tools/reference/special_source_cap_case.py', 'tools/reference/capture_special_source_cap.py',
           'tools/reference/audit_short_source_ecs.py')
POSITIONS = ('default', 'conditional', 'native')


def load_spec():
    spec = json.loads((ROOT / INPUT).read_bytes())
    for parent in spec['parents'].values():
        for kind in ('inputs', 'reference'):
            require(hashlib.sha256((ROOT / parent[kind]).read_bytes()).hexdigest() == parent[kind + '_sha256'],
                    'special-source/cap parent changed')
    return spec


def profiles(spec, position):
    if position == 'legacy':
        return [( 'udp', 4 if kind == 'benchmark-v4' else 6, False, kind, repeat)
                for kind in ('benchmark-v4', 'cap-v6') for repeat in spec['repeats']]
    return [(transport, recipe['family'], validating, recipe['kind'], repeat)
            for transport, validating, recipe, repeat in itertools.product(spec['transports'], spec['validation'], spec['recipes'], spec['repeats'])]


def source_paths(commit):
    parents = [parent[kind] for parent in load_spec()['parents'].values() for kind in ('inputs', 'reference')]
    return list(dict.fromkeys((*shared_sources(commit), *SOURCES, *parents)))


def runner_source(source, position):
    return shared_runner(source, 'default' if position == 'legacy' else position)


def workload(spec, family, kind, legacy=False):
    recipe, = [r for r in spec['recipes'] if r['kind'] == kind]
    require(recipe['family'] == family and (not legacy or kind in spec['parents']), 'unknown source/cap family or legacy kind')
    config = spec | recipe
    if legacy:
        parent = json.loads((ROOT / spec['parents'][kind]['inputs']).read_bytes())
        config.update(name=parent['name'] + '.', first_id=parent['first_id'], ttl=parent['ttl'])
        if kind == 'benchmark-v4':
            config.update(maximum=parent['max_source'], client_sources=parent['client_sources'])
        else:
            config.update(maximum=parent['max_source'])
    sources = config.get('client_sources', [recipe['left'], recipe['left'], recipe['right']])
    if legacy and kind == 'cap-v6':
        sources = sources[:2]
    ecs = (dict(address=recipe['client_address'], source=recipe['client_source']) if recipe['mode'] == 'explicit-cap' else None)
    config['steps'] = [dict(id=phase, client_bind=source, client_ecs=ecs)
                       for phase, source in zip(('cold-left', 'warm-left', 'right'), sources)]
    config['zone'] = '' if legacy else spec['name']
    config['clients'] = {str(family): dict(maximum=config['maximum'])}
    config['prefixes'] = sorted({str(ipaddress.ip_network((source, config['maximum']), strict=False))
                                 for source in sources} if ecs is None else
                                {str(ipaddress.ip_network((ecs['address'], config['maximum']), strict=False))})
    return config


def query_wire(spec, step, index, legacy):
    owner = b''.join(bytes([len(label)]) + label.encode('ascii') for label in spec['name'].rstrip('.').split('.')) + b'\0'
    options = b''
    if step['client_ecs'] is not None:
        subnet = step['client_ecs'];address = ipaddress.ip_address(subnet['address'])
        data = struct.pack('!HBB', 1 if address.version == 4 else 2, subnet['source'], 0) + address.packed[:(subnet['source'] + 7) // 8]
        options = struct.pack('!HH', 8, len(data)) + data
    return (struct.pack('!6H', spec['first_id'] + index, 0x100, 1, 0, 0, 1) + owner + struct.pack('!2H', 1, 1) +
            b'\0' + struct.pack('!HHIH', 41, spec['udp_limit'], 0 if legacy else 0x8000, len(options)) + options)
