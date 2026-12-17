#!/usr/bin/env python3
"""Compare pinned DoH hostname-only and explicit-bootstrap forwarding."""

import copy
import hashlib
import json
from pathlib import Path
import sys

from compare_policy_lists import require
from compare_resolver_doh_forwarding import load, validate
from compare_resolver_views import expected_assemblies


CONTROLS = [
    'hostname route rewritten',
    'hostname peer request removed',
    'hostname client answer changed',
    'loaded assembly digest changed',
    'reference process reused',
]


def compare(run, inputs, loader=load):
    require(len(inputs['trials']) == 2
            and [trial.get('bootstrap') for trial in inputs['trials']] == [True, False],
            'DoH hostname input controls differ')
    processes = set()
    provenance = None
    trials = []
    for index, trial in enumerate(inputs['trials']):
        observations = []
        for capture in ('a', 'b'):
            header, observed = loader(run, capture, index)
            pid = header['process']
            require(type(pid) is int and pid > 0 and pid not in processes,
                    'DoH hostname reference process reused')
            processes.add(pid)
            current = {key: header[key] for key in ('runtime', 'culture', 'assemblies')}
            if provenance is None:
                provenance = current
            require(current == provenance, 'DoH hostname loaded assembly provenance drift')
            observations.append(validate(header, observed, inputs, trial))
        require(observations[0] == observations[1], 'DoH hostname independent captures differ')
        trials.append(observations[0])
    require(trials[0]['peer_request_count'] == trials[1]['peer_request_count'] == 1,
            'DoH hostname control peer request count differs')
    return {'provenance': provenance, 'trials': trials, 'controls_rejected': CONTROLS}


def controls(run, inputs):
    header, observed = load(run, 'a', 1)
    mutations = [
        lambda h, o: o['routes'][0]['routes'][0].update(endpoint='https://wrong.test/dns-query'),
        lambda h, o: (o['peer_requests'].clear(), o.update(peer_request_count=0)),
        lambda h, o: o['replies'][0].update(address='192.0.2.99'),
        lambda h, o: h['assemblies'][0].update(sha256='0' * 64),
    ]
    for label, mutate in zip(CONTROLS[:4], mutations, strict=True):
        changed_header, changed_observed = copy.deepcopy((header, observed))
        mutate(changed_header, changed_observed)
        try:
            validate(changed_header, changed_observed, inputs, inputs['trials'][1])
        except ValueError:
            continue
        raise ValueError(f'DoH hostname control accepted: {label}')
    first, _ = load(run, 'a', 1)
    def reused_process(folder, capture, index):
        candidate, observation = load(folder, capture, index)
        if capture == 'b' and index == 1:
            candidate['process'] = first['process']
        return candidate, observation
    try:
        compare(run, inputs, reused_process)
    except ValueError as error:
        require('process reused' in str(error), 'DoH hostname process control rejected for another reason')
        return
    raise ValueError('DoH hostname duplicate-process control accepted')


def validate_report(report, inputs, input_bytes):
    require(report['input_sha256'] == hashlib.sha256(input_bytes).hexdigest(),
            'DoH hostname input digest differs')
    require(report['controls_rejected'] == CONTROLS and len(report['trials']) == 2,
            'DoH hostname submitted controls or cases differ')
    provenance = report['provenance']
    assemblies = {row['identity'].split(', ', 1)[0]: row['sha256']
                  for row in provenance['assemblies']}
    require(provenance['runtime'] == '10.0.16' and provenance['culture'] == 'en-US'
            and len(provenance['assemblies']) == 4 and assemblies == expected_assemblies(),
            'DoH hostname submitted assembly provenance differs')
    require(len(inputs['trials']) == 2
            and [trial.get('bootstrap') for trial in inputs['trials']] == [True, False],
            'DoH hostname input controls differ')
    port = inputs['peer'].rsplit(':', 1)[1]
    for row, spec in zip(report['trials'], inputs['trials'], strict=True):
        endpoint = f"https://{spec['host']}:{port}/dns-query"
        if spec['bootstrap']:
            endpoint += f" ({inputs['peer']})"
        require(row['case_id'] == inputs['case_id'] == 'S05-FORWARD-002'
                and row['scenario'] == spec['scenario'] == 'http2-valid'
                and row['endpoint'] == endpoint and row['http_version'] == 'HTTP/2'
                and row['route_count'] == 2 and row['peer_request_count'] == 1
                and row['response_media_type'] == 'application/dns-message'
                and row['redirect_hops'] == 0 and row['age_header'] is None
                and row['quiet_ms'] == inputs['quiet_ms'] and len(row['replies']) == 2,
                'DoH hostname submitted route or peer request differs')
        for offset, reply in enumerate(row['replies']):
            require(reply == {
                'phase': 'cold' if offset == 0 else 'warm',
                'id': spec['query_id'] + offset,
                'rcode': 0,
                'address': '192.0.2.45',
                'ttl': 60,
                'ad': False,
                'cd': False,
                'ra': True,
                'ede': [],
            }, 'DoH hostname submitted client reply differs')


if __name__ == '__main__':
    run = Path(sys.argv[1])
    input_bytes = Path(sys.argv[2]).read_bytes()
    inputs = json.loads(input_bytes)
    result = compare(run, inputs)
    controls(run, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    validate_report(result, inputs, input_bytes)
    output = run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)
