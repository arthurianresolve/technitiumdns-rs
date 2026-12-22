"""Verify paired original cache-pressure or explicit DoQ connection observations."""
import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_cache_admission import packet


def verify_trial(header, trial, spec, *, frozen):
    doq = spec['case'] == 'S05-FORWARD-005'
    cases = Path(__file__).resolve().parents[2] / 'evidence/s05'
    baseline = 'resolver-ecs-unsolicited-doq' if doq else 'resolver-cache-admission'
    expected = json.loads((cases / f'{baseline}-reference.json').read_text())['provenance'].copy()
    expected.update(case_id=spec['case'], observation_ms=spec['observation_ms'])
    if not doq:
        expected['max_entries'] = 2
    require(header == expected, 'reference provenance or observer control changed')
    require(trial['case'] == spec['case'], 'unexpected case')
    counts = [1, 1, 0] if doq else [1, 1, 1, 0]
    rows = trial['rows']
    require(len(rows) == len(counts), 'unexpected row count')
    endpoints = set()
    for i, (row, count) in enumerate(zip(rows, counts, strict=True)):
        if doq:
            name = spec['second_name'] if i == 1 else spec['name']
            address = spec['plain_answer']
            ttl = spec['ttl']
            port(row['client'], '127.0.0.31', frozen)
            row['client'] = '127.0.0.31:*'
            peers = row['peers']
        else:
            label = spec['steps'][i]
            require(row['step'] == label, 'unexpected pressure step')
            k = 'abc'.index(label)
            name, address, ttl = spec['names'][k], spec['answers'][k], spec['ttls'][k]
            retained = row['retained']
            indexes = [[0], [0, 1], [0, 2, 1], [0, 2, 1]][i]
            require(row['cache_entries'] == len(indexes) == len(retained), 'retention count changed')
            for entry, j in zip(retained, indexes, strict=True):
                expired = i >= 2 and j == 1
                expected_ttl = 30 if expired else spec['ttls'][j] - int(i >= 2 and j == 0)
                require(entry == dict(name=spec['names'][j], address=spec['answers'][j],
                                      expired=expired, ttl=expected_ttl), 'retained RR changed')
            if i == 3:
                ttl -= 1
            peers = [] if row['peer'] is None else [row['peer']]
        ident = spec['first_id'] + i
        packet(row['query_hex'], row['response_hex'], name, address, ident, dict(spec, ttl=ttl))
        require(row['peer_requests'] == len(peers) == count, 'peer count changed')
        for peer in peers:
            port(peer['requester'], '127.0.0.1', frozen)
            endpoints.add(peer['requester'])
            peer_id = int(peer['query_hex'][:4], 16)
            if doq or frozen:
                require(peer_id == 0, 'unexpected peer DNS ID')
            packet(peer['query_hex'], peer['response_hex'], name, address, peer_id,
                   dict(spec, ttl=ttl), peer=True)
            peer['requester'] = '127.0.0.1:*'
            for field in ('query_hex', 'response_hex'):
                peer[field] = '0000' + peer[field][4:]
        if doq:
            require(row['id'] == ident and all(p['scoped'] is False for p in peers),
                    'unexpected DoQ row')
    if doq:
        require(trial['quic_connections'] == 1 and len(endpoints) == 1
                and trial['alpn'] == 'doq' and trial['peer_requests'] == 2,
                'DoQ connection observations changed')
        require(trial['cache_lookup'] == dict(address=spec['plain_answer'], ttl=spec['ttl'],
                                              ecs_source=None, ecs_scope=None), 'DoQ cache changed')


def port(endpoint, host, frozen):
    address, number = endpoint.rsplit(':', 1)
    require(address == host and (number == '*' if frozen else
            number.isdecimal() and 0 < int(number) <= 65535), 'unexpected endpoint')


def verify_views(header, trial, spec, *, frozen):
    evidence = Path(__file__).resolve().parents[2] / 'evidence'
    expected = json.loads((evidence / 's05/resolver-doq-reuse-reference.json').read_bytes())['provenance']
    assemblies = json.loads((evidence / 's04/forwarding-reference.json').read_bytes())['provenance']['assemblies']
    app, = [a for a in assemblies if a['identity'].startswith('AdvancedForwardingApp,')]
    expected['assemblies'].append(app)
    expected['path'] = 'Advanced Forwarding UDP/DoQ'
    require(header == expected and trial['case'] == spec['case'], 'unexpected DoQ view observer or assembly')
    counts = [1, 1, 1, 1, 0, 1, 0]
    peer_sources = set()
    clients = [set(), set()]
    forwarder, = spec['forwarding']['forwarders']
    endpoint, = forwarder['forwarderAddresses']
    for i, (step, row, route, count) in enumerate(zip(
            spec['steps'], trial['rows'], trial['routes'], counts, strict=True)):
        host = ['127.0.0.31', '127.0.0.32'][step['client']]
        port(row['client'], host, frozen)
        clients[step['client']].add(row['client'])
        row['client'] = host + ':*'
        require(route == dict(client=host, shadow=host + '/32', public_ecs=False, routes=[
            dict(protocol='Quic', endpoint=endpoint, validation=False)]), 'unexpected view route')
        ident = spec['first_id'] + i
        require(row['id'] == ident and row['peer_requests'] == len(row['peers']) == count,
                'wrong DoQ view work or ID')
        packet(row['query_hex'], row['response_hex'], step['name'], spec['plain_answer'], ident, spec)
        for peer in row['peers']:
            port(peer['requester'], '127.0.0.1', frozen)
            peer_sources.add(peer['requester'])
            peer['requester'] = '127.0.0.1:*'
            require(peer['scoped'] is False, 'unexpected scoped peer reply')
            packet(peer['query_hex'], peer['response_hex'], step['name'], spec['plain_answer'], 0,
                   spec, peer=True)
    require(trial['peer_requests'] == sum(counts) and trial['quic_connections'] == len(peer_sources) == 1
            and all(len(group) == 1 for group in clients) and trial['alpn'] == 'doq',
            'wrong connection or client counts across views')
    require(trial['cache_lookup'] == dict(address=None, ttl=None, ecs_source=None, ecs_scope=None),
            'unexpected unscoped cache result for view-private answer')


def verify_record(record, inputs):
    require(record['input_sha256'] == hashlib.sha256(inputs).hexdigest(), 'input digest changed')
    spec = json.loads(inputs)
    verify = verify_views if 'forwarding' in spec else verify_trial
    verify(record['provenance'], copy.deepcopy(record['trial']), spec, frozen=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    inputs = args.inputs.read_bytes()
    spec = json.loads(inputs)
    reports, processes = [], set()
    for sample in 'ab':
        if 'forwarding' in spec:
            header, (trial, routes) = read_capture(args.run / f'{sample}-0/reference.jsonl')
            trial['routes'] = routes['routes']
            verify = verify_views
        else:
            header, (trial,) = read_capture(args.run / f'reference-{sample}.jsonl')
            verify = verify_trial
        processes.add(header.pop('process'))
        verify(header, trial, spec, frozen=False)
        reports.append(dict(provenance=header, trial=trial,
                            input_sha256=hashlib.sha256(inputs).hexdigest()))
    require(len(processes) == 2 and reports[0] == reports[1], 'independent captures disagree')
    verify_record(reports[0], inputs)
    (args.run / 'comparison.json').write_text(json.dumps(reports[0], indent=2) + '\n')


if __name__ == '__main__':
    main()
