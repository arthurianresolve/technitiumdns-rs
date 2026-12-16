#!/usr/bin/env python3
"""Compare concurrent original-server view routing with two observed peers."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare import ROOT
from compare_policy_lists import require
from policy_report_wire import sections


CONTROLS = (
    'swapped the equal-answer peer labels',
    'removed overlap between the held misses',
    'invented an extra warm peer request',
    'reused a reference process',
)


def load(run, capture, index):
    rows = [json.loads(line) for line in (run / f'{capture}-{index}' / 'reference.jsonl').read_text().splitlines()]
    require(len(rows) == 2, 'missing resolver view observation row')
    return rows


def question(inputs):
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in inputs['name'].split('.')) + b'\x00\x00\x01\x00\x01'


def peer_wire(value, inputs):
    wire = bytes.fromhex(value)
    require(len(wire) >= 12, 'truncated resolver view peer query')
    ident = struct.unpack_from('!H', wire)[0]
    expected = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question(inputs)
                + struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0))
    require(wire == expected, 'resolver view peer query differs')


def client_wire(row, inputs):
    wire = bytes.fromhex(row['response_hex'])
    answer, authority, additional = sections(wire, answer_owner=inputs['name'])
    ident, flags, questions = struct.unpack_from('!HHH', wire)
    require(questions == 1 and wire[12:12 + len(question(inputs))] == question(inputs)
            and ident == row['id'] and flags == 0x8180 and not authority and not additional,
            'uncorrelated resolver view client reply')
    require(len(answer) == 1 and answer[0][0] == 1 and len(answer[0][2]) == 4,
            'resolver view client answer shape differs')
    address = str(ipaddress.IPv4Address(answer[0][2]))
    ttl = answer[0][1]
    require(row['rcode'] == 0 and row['ad'] is False and row['cd'] is False
            and row['public_ecs'] is False and row['address'] == address and row['ttl'] == ttl,
            'resolver view client decoded fields differ from wire')
    return address, ttl


def expected_assemblies():
    pins = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())['build_sha256']
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_text())['provenance']['assemblies']
    app = json.loads((ROOT / 'evidence/s04/forwarding-reference.json').read_text())['provenance']['assemblies']
    return {
        'DnsServerCore': pins['DnsServerCore'],
        'TechnitiumLibrary.Net': pins['TechnitiumLibrary.Net'],
        'DnsServerCore.ApplicationCommon': next(row['sha256'] for row in core
                                                if row['identity'].startswith('DnsServerCore.ApplicationCommon, ')),
        'AdvancedForwardingApp': next(row['sha256'] for row in app
                                      if row['identity'].startswith('AdvancedForwardingApp, ')),
    }


def validate(header, observed, inputs, spec, assemblies):
    require(header['case_id'] == spec['case'] and header['scenario'] == spec['scenario']
            and header['first_held_view'] == spec['order'][0] and header['overlap'] is True
            and header['warm_settle_ms'] == inputs['warm_settle_ms']
            and header['quiet_ms'] == inputs['quiet_ms'] and header['culture'] == 'en-US'
            and header['runtime'].startswith('10.'), 'resolver view provenance or overlap differs')
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in header['assemblies']}
    require(len(header['assemblies']) == 4 and loaded == assemblies, 'resolver view loaded assembly digest differs')
    clients, peers, addresses = inputs['clients'], inputs['peers'], spec['addresses']
    routes = observed['routes']
    require(len(routes) == 4, 'resolver view route trace count differs')
    for offset, view in enumerate([*spec['order'], 0, 1]):
        route = routes[offset]
        require(route == {'client': clients[view], 'shadow': f'{clients[view]}/32', 'public_ecs': False,
                          'routes': [{'protocol': 'Udp', 'endpoint': peers[view], 'validation': False}]},
                'resolver view route differs')
    upstream = observed['upstream']
    require(len(upstream) == 2, 'resolver view cold peer count differs')
    for view, row in enumerate(upstream):
        peer_wire(row['query_hex'], inputs)
        require({key: value for key, value in row.items() if key != 'query_hex'} ==
                {'peer': peers[view], 'source': '127.0.0.1', 'question': inputs['name'],
                 'type': 1, 'rd': True, 'public_ecs': False},
                'resolver view cold request reached the wrong peer')
    for phase in ('cold', 'warm'):
        replies = observed[phase]
        require(len(replies) == 2, 'resolver view reply count differs')
        for view, row in enumerate(replies):
            address, ttl = client_wire(row, inputs)
            require(row['view'] == view and row['phase'] == phase
                    and row['id'] == inputs['first_id'] + view and address == addresses[view]
                    and ttl == inputs['ttl'], 'resolver view answer differs')
    before = observed['cache_after_cold']
    after = observed['cache_after_warm']
    missing = [view for view, address in enumerate(before) if address is None]
    require(len(before) == 2 and len(missing) <= 1 and
            all(address is None or address == addresses[view] for view, address in enumerate(before))
            and after == addresses, 'resolver view cache state differs')
    warm = observed['warm_upstream']
    require(type(observed['warm_peer_requests']) is int and observed['warm_peer_requests'] == len(missing)
            and len(warm) == len(missing), 'resolver view warm peer count differs')
    if missing:
        peer_wire(warm[0]['query_hex'], inputs)
        require({key: value for key, value in warm[0].items() if key != 'query_hex'} ==
                {'peer': peers[missing[0]], 'source': '127.0.0.1'},
                'resolver view warm request reached the wrong peer')
    return {
        'case': spec['case'], 'scenario': spec['scenario'], 'send_order': spec['order'],
        'cold_answers': addresses, 'warm_answers': addresses, 'cold_peer_requests': 2,
        'route_by_view': sorted(routes[:2], key=lambda route: route['client']),
        'cold_upstream': [{key: value for key, value in peer.items() if key != 'query_hex'} for peer in upstream],
        'cold_ttls': [row['ttl'] for row in observed['cold']],
        'warm_ttls': [row['ttl'] for row in observed['warm']],
        'warm_cache_entries': 2,
    }, missing[0] if missing else None


def compare(first, second, inputs):
    require(len(first) == len(second) == len(inputs['trials']), 'resolver view trial count differs')
    assemblies = expected_assemblies()
    used = set()
    result = []
    provenance = None
    for index, spec in enumerate(inputs['trials']):
        rows = []
        missing = []
        for capture in (first, second):
            header, observed = capture[index]
            process = header['process']
            require(type(process) is int and process > 0 and process not in used,
                    'resolver view capture did not use independent processes')
            used.add(process)
            current = {key: header[key] for key in ('runtime', 'culture', 'assemblies')}
            if provenance is None:
                provenance = current
            require(current == provenance, 'resolver view process provenance drift')
            row, absent = validate(header, observed, inputs, spec, assemblies)
            rows.append(row)
            missing.append(absent)
        require(rows[0] == rows[1], 'resolver view observations differ beyond the bounded cache race')
        result.append(rows[0] | {'cold_cache_missing_view_by_capture': missing,
                                 'warm_peer_requests_by_capture': [int(view is not None) for view in missing]})
    return {'provenance': provenance, 'trials': result}


def validate_report(report, inputs):
    provenance = report['provenance']
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in provenance['assemblies']}
    require(len(provenance['assemblies']) == 4 and loaded == expected_assemblies()
            and provenance['culture'] == 'en-US' and provenance['runtime'].startswith('10.'),
            'submitted resolver view provenance differs')
    require(report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == len(inputs['trials']), 'submitted resolver view cases differ')
    for row, spec in zip(report['trials'], inputs['trials'], strict=True):
        require({key: row[key] for key in ('case', 'scenario', 'send_order', 'cold_answers', 'warm_answers')} ==
                {'case': spec['case'], 'scenario': spec['scenario'], 'send_order': spec['order'],
                 'cold_answers': spec['addresses'], 'warm_answers': spec['addresses']}
                and row['cold_peer_requests'] == row['warm_cache_entries'] == 2,
                'submitted resolver view answers or peer counts differ')
        require(row['cold_ttls'] == row['warm_ttls'] == [inputs['ttl']] * 2,
                'submitted resolver view TTLs differ')
        require(len(row['route_by_view']) == len(row['cold_upstream']) == 2,
                'submitted resolver view peer attribution differs')
        for view, (client, peer) in enumerate(zip(inputs['clients'], inputs['peers'], strict=True)):
            require(row['route_by_view'][view] == {
                'client': client, 'shadow': f'{client}/32', 'public_ecs': False,
                'routes': [{'protocol': 'Udp', 'endpoint': peer, 'validation': False}],
            } and row['cold_upstream'][view] == {
                'peer': peer, 'source': '127.0.0.1', 'question': inputs['name'],
                'type': 1, 'rd': True, 'public_ecs': False,
            }, 'submitted resolver view peer attribution differs')
        missing = row['cold_cache_missing_view_by_capture']
        warm = row['warm_peer_requests_by_capture']
        require(len(missing) == len(warm) == 2
                and all(view is None or (type(view) is int and view in (0, 1)) for view in missing)
                and all(type(count) is int for count in warm)
                and warm == [int(view is not None) for view in missing],
                'submitted resolver view cache variation differs')


def validate_candidate(candidate, reference, inputs):
    require(candidate['mode'] == 'forwarding' and candidate['question'] == inputs['name'] + '.',
            'candidate view mode or question differs')
    rows = candidate['views']
    require(len(rows) == 2 * len(reference), 'candidate view trial count differs')
    for backend, group in zip(('hickory', 'mock'),
                              (rows[:len(reference)], rows[len(reference):]), strict=True):
        for observed, expected in zip(group, reference, strict=True):
            require(observed['backend'] == backend and observed['case'] == expected['case']
                    and observed['first_held_view'] == expected['send_order'][0]
                    and observed['both_waiting_before_release'] is True
                    and observed['swapped_peer_labels_rejected'] is True,
                    'candidate view identity or overlap differs')
            require(observed['cold_answers'] == expected['cold_answers']
                    and observed['warm_answers'] == expected['warm_answers'],
                    'candidate view client answers differ from the original')
            require(type(observed['warm_peer_requests']) is int and observed['warm_peer_requests'] == 0,
                    'candidate view warm peer activity differs')
            require(len(observed['cold']) == 2, 'candidate view cold peer count differs')
            for view, events in enumerate(observed['cold']):
                require(events == [{'source': f'127.0.0.{21 + view}',
                                    'peer': f'127.0.0.{11 + view}',
                                    'question': candidate['question'], 'record_type': 'A'}],
                        'candidate view cold request reached the wrong peer')


def negative_controls(first, second, inputs):
    swapped = copy.deepcopy(second)
    swapped[0][1]['upstream'][0]['peer'], swapped[0][1]['upstream'][1]['peer'] = (
        swapped[0][1]['upstream'][1]['peer'], swapped[0][1]['upstream'][0]['peer'])
    no_overlap = copy.deepcopy(second)
    no_overlap[0][0]['overlap'] = False
    no_warm = copy.deepcopy(second)
    no_warm[0][1]['warm_peer_requests'] += 1
    reused = copy.deepcopy(second)
    reused[0][0]['process'] = first[0][0]['process']
    for label, changed, reason in zip(CONTROLS, (swapped, no_overlap, no_warm, reused),
                                      ('cold request reached the wrong peer', 'provenance or overlap differs',
                                       'warm peer count differs', 'independent processes'), strict=True):
        try:
            compare(first, changed, inputs)
        except ValueError as error:
            require(reason in str(error), f'view control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    captures = [[load(args.run, capture, index) for index in range(len(inputs['trials']))]
                for capture in ('a', 'b')]
    result = compare(*captures, inputs)
    negative_controls(*captures, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-views-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    for label, capture in zip(('a', 'b'), captures, strict=True):
        print(f"Capture {label} server processes: {', '.join(str(header['process']) for header, _ in capture)}")
    print(f"{len(result['trials'])} view trials agreed within the recorded cache race; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
