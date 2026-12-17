#!/usr/bin/env python3
"""Check isolated pinned outbound DoH forwarding captures and reject mutations."""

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
    'HTTP version changed',
    'peer request removed',
    'client answer changed',
    'wrong-name peer request invented',
    'loaded assembly digest changed',
    'process identity reused',
    'response media type changed',
    'redirect hop removed',
    'Age header changed',
    'client TTL changed',
)


def load(run, capture, index):
    path = run / f'{capture}-{index}' / 'reference.jsonl'
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    require(len(rows) == 2, 'missing outbound DoH reference observation')
    return rows


def expected_reply(inputs, identifier, valid):
    name = inputs['name']
    qname = question(inputs)
    answer = (b'\xc0\x0c\x00\x01\x00\x01' + struct.pack('!IH', 60, 4)
              + ipaddress.IPv4Address('192.0.2.45').packed) if valid else b''
    ede = [] if valid else [
        {'code': 0, 'text': f'Resolver exception for {name}. A IN: '
                            'The SSL connection could not be established, see inner exception.'},
        {'code': 13, 'text': f'{name}. A IN'},
    ]
    options = b''.join(struct.pack('!HHH', 15, len(item['text'].encode()) + 2, item['code'])
                       + item['text'].encode() for item in ede)
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0, len(options)) + options
    wire = (struct.pack('!6H', identifier, 0x8180 | (0 if valid else 2), 1,
                        int(valid), 0, 1) + qname + answer + opt)
    return wire, ede


def validate(header, observed, inputs, trial):
    scenario = trial['scenario']
    valid = scenario != 'wrong-name'
    count = 0 if not valid else 2 if scenario == 'redirect' else 1
    expected_endpoint = (f"https://{trial['host']}:{inputs['peer'].rsplit(':', 1)[1]}"
                         f"/dns-query")
    if trial.get('bootstrap', True):
        expected_endpoint += f" ({inputs['peer']})"
    require(header['case_id'] == inputs['case_id'] == 'S05-FORWARD-002'
            and header['scenario'] == scenario and header['protocol'] == trial['protocol']
            and header['host'] == trial['host'] and header['endpoint'] == expected_endpoint
            and header['quiet_ms'] == inputs['quiet_ms'] and header['runtime'] == '10.0.16'
            and header['culture'] == 'en-US', 'outbound DoH capture provenance differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256'] for item in header['assemblies']}
    require(len(header['assemblies']) == 4 and loaded == expected_assemblies(),
            'outbound DoH loaded assembly digest differs')
    client_ip = inputs['client'].rsplit(':', 1)[0]
    expected_route = {'client': client_ip, 'shadow': f'{client_ip}/32', 'public_ecs': False,
                      'routes': [{'protocol': 'Https', 'endpoint': expected_endpoint,
                                  'validation': False}]}
    require(observed['routes'] == [expected_route, expected_route],
            'outbound DoH selected route changed')
    requests = observed['peer_requests']
    require(observed['peer_request_count'] == len(requests) == count,
            'outbound DoH peer request count differs')
    if valid:
        expected_http = 'HTTP/1.1' if trial['protocol'] == 'http1' else 'HTTP/2'
        expected_query = (struct.pack('!6H', 0, 0x0100, 1, 0, 0, 1)
                          + question(inputs) + struct.pack('!BHHIH', 0, 41, 1232, 0, 0))
        expected_peer_reply = (struct.pack('!6H', 0, 0x8180, 1, 1, 0, 0)
                               + question(inputs) + b'\xc0\x0c\x00\x01\x00\x01'
                               + struct.pack('!IH', 60, 4) + ipaddress.IPv4Address('192.0.2.45').packed)
        for index, peer in enumerate(requests):
            redirect = scenario == 'redirect' and index == 0
            path = '/redirected' if scenario == 'redirect' and index == 1 else '/dns-query'
            media = 'text/plain' if scenario == 'wrong-media' else 'application/dns-message'
            require(peer['http_version'] == expected_http and peer['method'] == 'POST'
                    and peer['path'] == path and peer['query'] == ''
                    and peer['host'] == f"{trial['host']}:{inputs['peer'].rsplit(':', 1)[1]}"
                    and peer['content_type'] == peer['accept'] == 'application/dns-message'
                    and peer['http_status'] == (307 if redirect else 200)
                    and peer['age_header'] == trial.get('age')
                    and peer['response_content_type'] == (None if redirect else media),
                    'outbound DoH HTTP version or request envelope differs')
            require(bytes.fromhex(peer['query_hex']) == expected_query
                    and (peer['response_hex'] is None if redirect
                         else bytes.fromhex(peer['response_hex']) == expected_peer_reply),
                    'outbound DoH peer DNS wire differs')
    normalized_replies = []
    require(len(observed['replies']) == 2, 'outbound DoH client reply count differs')
    for offset, reply in enumerate(observed['replies']):
        identifier = trial['query_id'] + offset
        phase = 'cold' if offset == 0 else 'warm'
        expected_wire, ede = expected_reply(inputs, identifier, valid)
        require(reply['phase'] == phase and reply['id'] == identifier
                and reply['rcode'] == (0 if valid else 2)
                and reply['address'] == ('192.0.2.45' if valid else None)
                and reply['ttl'] == (60 if valid else None)
                and reply['ad'] is False and reply['cd'] is False and reply['ra'] is True
                and reply['ede'] == ede and bytes.fromhex(reply['wire_hex']) == expected_wire,
                'outbound DoH client answer or diagnostic changed')
        normalized_replies.append({key: reply[key] for key in
                                   ('phase', 'id', 'rcode', 'address', 'ttl', 'ad', 'cd', 'ra', 'ede')})
    return {'case_id': inputs['case_id'], 'scenario': scenario, 'endpoint': expected_endpoint,
            'http_version': ('HTTP/1.1' if trial['protocol'] == 'http1' else 'HTTP/2') if valid else None,
            'route_count': len(observed['routes']), 'peer_request_count': len(requests),
            'response_media_type': 'text/plain' if scenario == 'wrong-media' else (
                'application/dns-message' if valid else None),
            'redirect_hops': 1 if scenario == 'redirect' else 0,
            'age_header': trial.get('age'),
            'replies': normalized_replies, 'quiet_ms': inputs['quiet_ms']}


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
                    'outbound DoH process identity reused')
            used.add(pid)
            current = {key: header[key] for key in ('runtime', 'culture', 'assemblies')}
            if provenance is None:
                provenance = current
            require(current == provenance, 'outbound DoH reference provenance drift')
            normalized.append(validate(header, observed, inputs, trial))
        require(normalized[0] == normalized[1], 'outbound DoH independent captures differ')
        trials.append(normalized[0])
    require(len(used) == 2 * len(inputs['trials']), 'outbound DoH case membership differs')

    header, observed = load(run, 'a', 0)
    for label, mutate in (
        (CONTROLS[0], lambda h, o: o['routes'][0]['routes'][0].update(endpoint='https://wrong.test/dns-query')),
        (CONTROLS[1], lambda h, o: o['peer_requests'][0].update(http_version='HTTP/1.1')),
        (CONTROLS[2], lambda h, o: o['peer_requests'].clear()),
        (CONTROLS[3], lambda h, o: o['replies'][0].update(address='192.0.2.99')),
        (CONTROLS[5], lambda h, o: h['assemblies'][0].update(sha256='0' * 64)),
    ):
        changed_header, changed_observed = copy.deepcopy((header, observed))
        mutate(changed_header, changed_observed)
        try:
            validate(changed_header, changed_observed, inputs, inputs['trials'][0])
        except ValueError:
            pass
        else:
            raise ValueError(f'outbound DoH control accepted: {label}')
    bad_header, bad_observed = copy.deepcopy(load(run, 'a', 2))
    bad_observed['peer_request_count'] = 1
    bad_observed['peer_requests'] = copy.deepcopy(observed['peer_requests'])
    try:
        validate(bad_header, bad_observed, inputs, inputs['trials'][2])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[4]}')
    first, _ = load(run, 'a', 0)
    second, _ = load(run, 'b', 0)
    second['process'] = first['process']
    try:
        require(first['process'] != second['process'], 'outbound DoH process identity reused')
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[6]}')
    media_header, media_observed = copy.deepcopy(load(run, 'a', 3))
    media_observed['peer_requests'][0]['response_content_type'] = 'application/dns-message'
    try:
        validate(media_header, media_observed, inputs, inputs['trials'][3])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[7]}')
    redirect_header, redirect_observed = copy.deepcopy(load(run, 'a', 4))
    redirect_observed['peer_requests'].pop()
    redirect_observed['peer_request_count'] = 1
    try:
        validate(redirect_header, redirect_observed, inputs, inputs['trials'][4])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[8]}')
    age_header, age_observed = copy.deepcopy(load(run, 'a', 5))
    age_observed['peer_requests'][0]['age_header'] = 0
    try:
        validate(age_header, age_observed, inputs, inputs['trials'][5])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[9]}')
    ttl_header, ttl_observed = copy.deepcopy(load(run, 'a', 5))
    ttl_observed['replies'][0]['ttl'] = 30
    try:
        validate(ttl_header, ttl_observed, inputs, inputs['trials'][5])
    except ValueError:
        pass
    else:
        raise ValueError(f'outbound DoH control accepted: {CONTROLS[10]}')
    return {'provenance': provenance, 'trials': trials, 'controls_rejected': list(CONTROLS)}


def validate_report(report, inputs):
    require(report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == len(inputs['trials']),
            'outbound DoH submitted report case membership differs')
    loaded = {item['identity'].split(', ', 1)[0]: item['sha256']
              for item in report['provenance']['assemblies']}
    require(len(report['provenance']['assemblies']) == 4 and loaded == expected_assemblies()
            and report['provenance']['runtime'] == '10.0.16'
            and report['provenance']['culture'] == 'en-US',
            'outbound DoH submitted provenance differs')
    for observed, trial in zip(report['trials'], inputs['trials'], strict=True):
        valid = trial['scenario'] != 'wrong-name'
        require(observed['case_id'] == inputs['case_id']
                and observed['scenario'] == trial['scenario']
                and observed['route_count'] == 2
                and observed['peer_request_count'] == (0 if not valid else 2 if trial['scenario'] == 'redirect' else 1)
                and observed['quiet_ms'] == inputs['quiet_ms']
                and observed['http_version'] == (
                    ('HTTP/1.1' if trial['protocol'] == 'http1' else 'HTTP/2') if valid else None)
                and observed['response_media_type'] == ('text/plain' if trial['scenario'] == 'wrong-media' else
                    'application/dns-message' if valid else None)
                and observed['redirect_hops'] == int(trial['scenario'] == 'redirect')
                and observed['age_header'] == trial.get('age')
                and len(observed['replies']) == 2,
                'outbound DoH submitted trial differs')
        for index, reply in enumerate(observed['replies']):
            require(reply['id'] == trial['query_id'] + index
                    and reply['phase'] == ('cold' if index == 0 else 'warm')
                    and reply['rcode'] == (0 if valid else 2)
                    and reply['address'] == ('192.0.2.45' if valid else None)
                    and reply['ttl'] == (60 if valid else None)
                    and reply['ad'] is False and reply['cd'] is False and reply['ra'] is True
                    and reply['ede'] == expected_reply(inputs, reply['id'], valid)[1],
                    'outbound DoH submitted client reply differs')


if __name__ == '__main__':
    run = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    result = compare(run, inputs)
    output = run / 'comparison.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(output)
