#!/usr/bin/env python3
"""Compare isolated pinned DoT forwarding captures without candidate results."""

import copy
import ipaddress
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import require
from compare_resolver_views import expected_assemblies, question


CONTROLS = (
    'selected route changed',
    'peer request removed',
    'client reply changed',
    'loaded assembly digest changed',
    'process identity reused',
    'EDE diagnostic changed',
    'peer DNS wire changed',
    'handshake observation removed',
)


def expected_reply(inputs, identifier, valid):
    name = inputs['name']
    ede = [] if valid else [
        {'code': 0, 'text': f'Resolver exception for {name}. A IN: The remote certificate '
                            'is invalid according to the validation procedure: '
                            'RemoteCertificateNameMismatch'},
        {'code': 13, 'text': f'{name}. A IN'},
    ]
    options = b''.join(struct.pack('!HHH', 15, len(item['text'].encode()) + 2, item['code'])
                       + item['text'].encode() for item in ede)
    answer = (b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!IH', 60, 4)
              + ipaddress.IPv4Address('192.0.2.45').packed) if valid else b''
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0, len(options)) + options
    wire = (struct.pack('!6H', identifier, 0x8180 | (0 if valid else 2), 1,
                        int(valid), 0, 1) + question(inputs) + answer + opt)
    return wire, ede


def load(run, capture, index):
    path = run / f'{capture}-{index}' / 'reference.jsonl'
    rows = []
    for line in path.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    headers = [row for row in rows if isinstance(row, dict) and 'process' in row and 'scenario' in row]
    observations = [row for row in rows if isinstance(row, dict) and 'peer_requests' in row and 'replies' in row]
    require(len(headers) == len(observations) == 1, 'missing outbound DoT capture observation')
    return headers[0], observations[0]


def validate(header, observed, inputs, trial):
    valid = trial['scenario'] == 'tls-valid'
    endpoint = f"tls://{trial['host']}:{inputs['peer'].rsplit(':', 1)[1]} ({inputs['peer']})"
    require(header['case_id'] == inputs['case_id'] == 'S05-FORWARD-002'
            and header['scenario'] == trial['scenario'] and header['host'] == trial['host']
            and header['endpoint'] == endpoint and header['quiet_ms'] == inputs['quiet_ms']
            and header['runtime'] == '10.0.16' and header['culture'] == 'en-US',
            'outbound DoT capture provenance differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256'] for item in header['assemblies']}
    require(len(header['assemblies']) == 4 and loaded == expected_assemblies(),
            'outbound DoT loaded assembly digest differs')
    client_ip = inputs['client'].rsplit(':', 1)[0]
    expected_route = {'client': client_ip, 'shadow': f'{client_ip}/32', 'public_ecs': False,
                      'routes': [{'protocol': 'Tls', 'endpoint': endpoint, 'validation': False}]}
    require(observed['routes'] == [expected_route, expected_route],
            'outbound DoT selected route changed')
    requests = observed['peer_requests']
    require(observed['peer_request_count'] == len(requests) == int(valid),
            'outbound DoT peer DNS request count differs')
    require(len(observed['handshakes']) >= 1
            and all(value in ('authenticated', 'closed_before_dns') for value in observed['handshakes']),
            'outbound DoT handshake observer missing')
    if valid:
        peer = requests[0]
        query_wire = bytes.fromhex(peer['query_hex'])
        reply_wire = bytes.fromhex(peer['response_hex'])
        require(len(query_wire) >= 12 and len(reply_wire) >= 12
                and query_wire[:2] == reply_wire[:2]
                and query_wire[2:12] == bytes.fromhex('01000001000000000001')
                and query_wire[12:] == question(inputs) + bytes.fromhex('00002904d0000000000000')
                and reply_wire[2:12] == bytes.fromhex('81800001000100000000')
                and reply_wire[12:] == question(inputs) + bytes.fromhex('c00c000100010000003c0004c000022d')
                and peer['tls_protocol'] in ('Tls12', 'Tls13'),
                'outbound DoT peer DNS wire or TLS protocol differs')
    require(len(observed['replies']) == 2, 'outbound DoT client reply count differs')
    replies = []
    for index, reply in enumerate(observed['replies']):
        require(reply['id'] == trial['query_id'] + index
                and reply['phase'] == ('cold' if index == 0 else 'warm')
                and reply['rcode'] == (0 if valid else 2)
                and reply['address'] == ('192.0.2.45' if valid else None)
                and reply['ttl'] == (60 if valid else None)
                and reply['ad'] is False and reply['cd'] is False and reply['ra'] is True
                and reply['ede'] == expected_reply(inputs, reply['id'], valid)[1]
                and bytes.fromhex(reply['wire_hex']) == expected_reply(inputs, reply['id'], valid)[0],
                'outbound DoT client answer differs')
        replies.append({key: reply[key] for key in
                        ('phase', 'id', 'rcode', 'address', 'ttl', 'ad', 'cd', 'ra', 'ede', 'wire_hex')})
    return {'case_id': inputs['case_id'], 'scenario': trial['scenario'],
            'endpoint': endpoint, 'route_count': len(observed['routes']),
            'peer_request_count': len(requests), 'handshake_observed': True,
            'peer_id_normalization': 'masked first two DNS wire bytes; request and response IDs matched',
            'tls_protocol': requests[0]['tls_protocol'] if valid else None,
            'replies': replies, 'quiet_ms': inputs['quiet_ms']}


def compare(run, inputs):
    used = set()
    provenance = None
    trials = []
    for index, trial in enumerate(inputs['trials']):
        normalized = []
        for capture in ('a', 'b'):
            header, observed = load(run, capture, index)
            pid = header['process']
            require(type(pid) is int and pid > 0 and pid not in used,
                    'outbound DoT process identity reused')
            used.add(pid)
            current = {key: header[key] for key in ('runtime', 'culture', 'assemblies')}
            if provenance is None:
                provenance = current
            require(current == provenance, 'outbound DoT provenance drift')
            normalized.append(validate(header, observed, inputs, trial))
        require(normalized[0] == normalized[1], 'outbound DoT independent captures differ')
        trials.append(normalized[0])
    header, observed = load(run, 'a', 0)
    for label, mutate in (
        (CONTROLS[0], lambda h, o: o['routes'][0]['routes'][0].update(endpoint='tls://wrong.test:853')),
        (CONTROLS[1], lambda h, o: o['peer_requests'].clear()),
        (CONTROLS[2], lambda h, o: o['replies'][0].update(address='192.0.2.99')),
        (CONTROLS[3], lambda h, o: h['assemblies'][0].update(sha256='0' * 64)),
    ):
        changed_header, changed_observed = copy.deepcopy((header, observed))
        mutate(changed_header, changed_observed)
        try:
            validate(changed_header, changed_observed, inputs, inputs['trials'][0])
        except ValueError:
            pass
        else:
            raise ValueError(f'outbound DoT control accepted: {label}')
    first, _ = load(run, 'a', 0)
    second, _ = load(run, 'b', 0)
    second['process'] = first['process']
    try:
        require(first['process'] != second['process'], 'outbound DoT process identity reused')
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoT control accepted: {CONTROLS[4]}')
    bad_header, bad_observed = copy.deepcopy(load(run, 'a', 1))
    bad_observed['replies'][0]['ede'][0]['text'] = 'changed'
    try:
        validate(bad_header, bad_observed, inputs, inputs['trials'][1])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoT control accepted: {CONTROLS[5]}')
    wire_header, wire_observed = copy.deepcopy(load(run, 'a', 0))
    wire_observed['peer_requests'][0]['query_hex'] = '0000'
    try:
        validate(wire_header, wire_observed, inputs, inputs['trials'][0])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoT control accepted: {CONTROLS[6]}')
    handshake_header, handshake_observed = copy.deepcopy(load(run, 'a', 1))
    handshake_observed['handshakes'] = []
    try:
        validate(handshake_header, handshake_observed, inputs, inputs['trials'][1])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoT control accepted: {CONTROLS[7]}')
    return {'provenance': provenance, 'trials': trials, 'controls_rejected': list(CONTROLS)}


def validate_report(report, inputs):
    require(report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == len(inputs['trials'])
            and report['provenance']['runtime'] == '10.0.16'
            and report['provenance']['culture'] == 'en-US',
            'outbound DoT submitted report provenance differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256']
              for item in report['provenance']['assemblies']}
    require(len(report['provenance']['assemblies']) == 4 and loaded == expected_assemblies(),
            'outbound DoT submitted loaded assemblies differ')
    for row, trial in zip(report['trials'], inputs['trials'], strict=True):
        valid = trial['scenario'] == 'tls-valid'
        endpoint = f"tls://{trial['host']}:{inputs['peer'].rsplit(':', 1)[1]} ({inputs['peer']})"
        require(row['case_id'] == inputs['case_id']
                and row['scenario'] == trial['scenario'] and row['endpoint'] == endpoint
                and row['route_count'] == 2 and row['peer_request_count'] == int(valid)
                and row['handshake_observed'] is True
                and row['peer_id_normalization'] == 'masked first two DNS wire bytes; request and response IDs matched'
                and row['tls_protocol'] == ('Tls13' if valid else None)
                and len(row['replies']) == 2 and row['quiet_ms'] == inputs['quiet_ms'],
                'outbound DoT submitted trial differs')
        for index, reply in enumerate(row['replies']):
            wire, ede = expected_reply(inputs, trial['query_id'] + index, valid)
            require(reply['phase'] == ('cold' if index == 0 else 'warm')
                    and reply['id'] == trial['query_id'] + index
                    and reply['rcode'] == (0 if valid else 2)
                    and reply['address'] == ('192.0.2.45' if valid else None)
                    and reply['ttl'] == (60 if valid else None)
                    and reply['ad'] is False and reply['cd'] is False and reply['ra'] is True
                    and reply['ede'] == ede and bytes.fromhex(reply['wire_hex']) == wire,
                    'outbound DoT submitted client wire or EDE differs')


if __name__ == '__main__':
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)
