#!/usr/bin/env python3
"""Compare original DoT ClientHello names without replacing the frozen wire report."""

import copy
import hashlib
import json
from pathlib import Path
import sys

from compare_policy_lists import require
from compare_resolver_dot_forwarding import compare as compare_base, load, validate
from compare_resolver_views import expected_assemblies


BASE_SHA256 = '4167c72620ff0ebb516c6af2b01c002f150fdec302fa5ca0c17b029fd4992a6e'
CONTROLS = (
    'valid-name ClientHello changed',
    'wrong-name ClientHello changed',
    'ClientHello removed',
    'loaded assembly digest changed',
    'process identity reused',
)


def observation(header, observed, inputs, trial):
    validate(header, observed, inputs, trial)
    hellos = observed.get('client_hellos')
    require(isinstance(hellos, list) and len(hellos) == len(observed['handshakes'])
            and len(hellos) >= 1, 'DoT ClientHello observer count differs')
    names = []
    for event in hellos:
        require(isinstance(event, dict) and set(event) == {'server_name'}
                and (event['server_name'] is None or isinstance(event['server_name'], str)),
                'DoT ClientHello name is missing or malformed')
        names.append(event['server_name'])
    return {'scenario': trial['scenario'], 'configured_name': trial['host'],
            'client_hello_names': names, 'handshakes': observed['handshakes'],
            'peer_request_count': observed['peer_request_count']}


def pair(left, right, inputs, trial):
    left_header, left_observed = left
    right_header, right_observed = right
    require(left_header['process'] != right_header['process'],
            'DoT SNI capture reused a process')
    first = observation(left_header, left_observed, inputs, trial)
    second = observation(right_header, right_observed, inputs, trial)
    require(first == second, 'independent DoT ClientHello observations differ')
    return first


def compare(run, inputs):
    base = compare_base(run, inputs)
    base_bytes = (json.dumps(base, indent=2) + '\n').encode()
    require(hashlib.sha256(base_bytes).hexdigest() == BASE_SHA256,
            'frozen DoT reply and peer comparison changed')
    rows = [pair(load(run, 'a', index), load(run, 'b', index), inputs, trial)
            for index, trial in enumerate(inputs['trials'])]

    for label, index, mutate in (
        (CONTROLS[0], 0, lambda h, o: o['client_hellos'][0].update(server_name='other.example')),
        (CONTROLS[1], 1, lambda h, o: o['client_hellos'][0].update(server_name='other.example')),
        (CONTROLS[2], 0, lambda h, o: o['client_hellos'].clear()),
        (CONTROLS[3], 0, lambda h, o: h['assemblies'][0].update(sha256='0' * 64)),
        (CONTROLS[4], 0, lambda h, o: h.update(process=load(run, 'b', 0)[0]['process'])),
    ):
        left = copy.deepcopy(load(run, 'a', index))
        right = load(run, 'b', index)
        mutate(*left)
        try:
            pair(left, right, inputs, inputs['trials'][index])
        except ValueError:
            pass
        else:
            raise ValueError(f'DoT SNI negative control accepted: {label}')
    return {'provenance': base['provenance'], 'base_comparison_sha256': BASE_SHA256,
            'trials': rows, 'controls_rejected': list(CONTROLS)}


def validate_report(report, inputs):
    require(report['base_comparison_sha256'] == BASE_SHA256
            and report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == len(inputs['trials']) == 2,
            'submitted DoT SNI case or controls differ')
    provenance = report['provenance']
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256']
              for item in provenance['assemblies']}
    require(provenance['runtime'] == '10.0.16'
            and provenance['culture'] == 'en-US'
            and len(provenance['assemblies']) == 4
            and loaded == expected_assemblies(),
            'submitted DoT SNI assembly provenance differs')
    for row, trial in zip(report['trials'], inputs['trials'], strict=True):
        require(row['scenario'] == trial['scenario']
                and row['configured_name'] == trial['host']
                and isinstance(row['client_hello_names'], list)
                and len(row['client_hello_names']) == len(row['handshakes']) >= 1
                and all(name is None or isinstance(name, str)
                        for name in row['client_hello_names'])
                and row['peer_request_count'] == int(trial['scenario'] == 'tls-valid'),
                'submitted DoT SNI observation differs')


if __name__ == '__main__':
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_bytes())
    output = run / 'sni-comparison.json'
    output.write_text(json.dumps(compare(run, inputs), indent=2) + '\n')
    print(output)
