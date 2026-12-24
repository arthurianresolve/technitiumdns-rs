"""Compare independent original observations with index and prior-scan executions."""

import hashlib
import ipaddress
import json
import math
import re
import struct

from compare_authority import provenance, rr
from compare_forwarding import validate_forwarding
from compare_policy_lists import require
import compare_native_routes as common
import forwarding_index_case as case
from replay_forwarding_index import ADDRESSES, query_wire
from policy_report_wire import read_name, record_sections

FIELDS = ('snapshot', 'id', 'network', 'group', 'rule', 'routes', 'local_checks')


def response(row, name, *, dnssec_ok=False):
    request = bytes.fromhex(row['query_hex']); wire = bytes.fromhex(row['response_hex'])
    require(len(request) >= 12 and len(wire) >= 12, 'forwarding-index short exchange')
    ident = int.from_bytes(request[:2], 'big')
    require(struct.unpack_from('!6H', request) == (ident, 0x100, 1, 0, 0, 1),
            'forwarding-index request header differs')
    owner, end = read_name(request, 12)
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0x8000 if dnssec_ok else 0, 0)
    require(owner == name and request[end:] == struct.pack('!HH', 1, 1) + opt,
            'forwarding-index request question or EDNS differs')
    reply, bits, questions = struct.unpack_from('!3H', wire)
    require(reply == ident and bits & 0x8000 and questions == 1,
            'forwarding-index uncorrelated reply')
    owner, end = read_name(wire, 12)
    require(owner == name and wire[end:end + 4] == struct.pack('!HH', 1, 1),
            'forwarding-index reply question differs')
    return [f'{bits:04x}', *[[rr(wire, item) for item in section] for section in record_sections(wire)]]


def same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def execution(value):
    require(type(value) is dict and set(value) == {'pid', 'netns', 'parent_netns'} and
            type(value['pid']) is int and value['pid'] > 0 and
            all(type(value[k]) is str and re.fullmatch(r'net:\[\d+\]', value[k]) for k in ('netns', 'parent_netns')) and
            value['netns'] != value['parent_netns'], 'forwarding-index execution is not namespace qualified')


def read_log(path, role, reflection=False):
    data = [json.loads(line) for line in path.read_text().splitlines()]
    require(type(data[0]) is dict and set(data[0]) == {'execution'}, 'forwarding-index execution header missing')
    actor = data.pop(0)['execution']; execution(actor)
    if role in ('original', 'legacy'):
        expected = provenance('NativeRoutes')['assemblies']
        require(data[:4] == expected, 'forwarding-index original loaded assemblies differ')
        header = data[4]
        require(header == dict(runtime='10.0.16', process=actor['pid'], quiet_ms=case.QUIET_MS),
                'forwarding-index original runtime or quiet window differs')
        data = data[5:]
    elif reflection:
        header = data.pop(0)
        expected = {item['assembly']: item['digest'] for item in provenance('NativeRoutes')['assemblies']}
        require(header['process'] == actor['pid'] and header['runtime'] == '10.0.16' and header['culture'] == 'en-US' and
                {item['identity']: item['sha256'] for item in header['assemblies']} == expected,
                'forwarding-index reflection provenance differs')
    return actor, data


def selector_rows(rows, inputs):
    expected = [(snapshot, query['id']) for snapshot in inputs['snapshots'] for query in inputs['queries']]
    require([(r['snapshot'], r['id']) for r in rows] == expected, 'forwarding-index selector profile differs')
    queries = {query['id']: query for query in inputs['queries']}
    targets = {(forwarder['forwarderProtocol'], address, forwarder['dnssecValidation'])
               for forwarder in inputs['forwarders'] for address in forwarder['forwarderAddresses']}
    for row in rows:
        require(set(row) == {*FIELDS, 'public_ecs'} and row['public_ecs'] is False and
                type(row['local_checks']) is int and row['local_checks'] in (0, 1),
                'forwarding-index original selector fields differ')
        if row['routes'] is None:
            require(all(row[k] is None for k in ('network', 'group', 'rule')), 'fallthrough retained a selected route')
        else:
            require(type(row['rule']) is str and type(row['routes']) is list and row['routes'] and
                    inputs['networkGroupMap'].get(row['network']) == row['group'] and
                    ipaddress.ip_address(queries[row['id']]['client']) in ipaddress.ip_network(row['network']) and
                    all(set(target) == {'protocol', 'forwarder', 'validation'} and type(target['validation']) is bool and
                        (target['protocol'], target['forwarder'], target['validation']) in targets
                        for target in row['routes']), 'forwarding-index selected target fields differ')
    return [{key: row[key] for key in FIELDS} for row in rows]


def required_controls(rows):
    observed = {(row['snapshot'], row['id']): row for row in rows}
    expectations = {
        ('equal-exact', 'q03-1'): 'second',
        ('duplicate-wildcard', 'q02-1'): 'third',
        ('duplicate-catchall', 'q00-1'): 'first',
        ('root-only', 'q06-1'): 'second',
        ('root-and-catchall', 'q06-1'): 'first',
        ('configured-case', 'q07-1'): 'first',
        ('configured-case-lower', 'q07-1'): 'second',
        ('literal-star', 'q11-1'): 'second',
    }
    targets = {p['name']: p['forwarderAddresses'][0] for p in case.inputs()['forwarders']}
    for key, peer in expectations.items():
        row = observed[key]
        require(row['routes'] == [dict(protocol='Udp', forwarder=targets[peer], validation=False)],
                f'forwarding-index original control failed: {key}')


def original_selector_pair(work, fixture):
    basename = fixture.rsplit('/', 1)[-1]
    data = case.inputs() if fixture == 'index-current' else json.loads((case.ROOT / (fixture + '-inputs.json')).read_bytes())
    result, actors = [], []
    for repeat in ('a', 'b'):
        actor, rows = read_log(work / f'reflection-{basename}-{repeat}.log', 'reflection', reflection=True)
        actors.append(actor)
        if fixture != 'index-current':
            frozen = json.loads((case.ROOT / (fixture + '-reference.json')).read_bytes())
            require(frozen['input_sha256'] == case.sha(case.ROOT / (fixture + '-inputs.json')) and
                    rows == frozen['observations'] and validate_forwarding(rows, data) == frozen['impact'],
                    'forwarding-index original common-input observations changed')
        else:
            required_controls(rows)
        result.append(selector_rows(rows, data))
    require(actors[0]['pid'] != actors[1]['pid'] and same(*result), 'forwarding-index original selector runs disagree')
    return actors, result[0]


def internal_requests(row, choice):
    events = row.get('internal_app')
    require(type(events) is list, 'forwarding-index internal callback observations missing')
    fallback = row['order'] != 'setup' and choice['routes'] is None
    require(fallback or not events, 'forwarding-index unexpected internal delegation callback')
    labels = row['name'].split('.') if row['name'] else ['']
    names = ['.'.join(labels[i:]) for i in range(len(labels))]
    seen = []; retained = []
    for event in events:
        require(set(event) == {'id', 'name', 'kind', 'dns_class', 'client', 'protocol',
                              'recursion_allowed', 'response_present', 'query_sha256', 'query_hex'} and
                all(type(event[key]) is int for key in ('id', 'kind', 'dns_class')) and
                event['id'] == 0 and event['dns_class'] == 1 and event['kind'] in (1, 2) and
                event['client'] == '0.0.0.0:0' and event['protocol'] == 'Tcp' and
                event['recursion_allowed'] is (event['kind'] == 1) and event['response_present'] is False and
                event['name'] in (names if event['kind'] == 2 else [row['name']]),
                'forwarding-index internal callback identity differs')
        name = b''.join(bytes([len(part)]) + part.encode('ascii') for part in event['name'].split('.') if part) + b'\0'
        plain = struct.pack('!6H', 0, 0x100, 1, 0, 0, 0) + name + struct.pack('!HH', event['kind'], 1)
        edns = struct.pack('!6H', 0, 0x100, 1, 0, 0, 1) + plain[12:] + struct.pack('!BHHIH', 0, 41, 1232, 0, 0)
        wire = bytes.fromhex(event['query_hex'])
        require(wire in ([plain, edns] if event['kind'] == 1 else [plain]) and
                event['query_sha256'] == hashlib.sha256(wire).hexdigest(), 'forwarding-index internal query differs')
        if event['kind'] == 2: seen.append(event['name'])
        retained.append({key: value for key, value in event.items() if key != 'query_hex'})
    require(len(seen) % len(names) == 0 and seen == names * (len(seen) // len(names)),
            'forwarding-index internal NS suffix walk is incomplete or reordered')
    require(not fallback or row['phase'] != 'cold' or any(e['kind'] == 1 for e in events),
            'forwarding-index cold fallthrough lost internal cache observations')
    return retained


def physical_rows(rows, selected, *, role):
    expected = list(case.cases())
    require(len(rows) == len(expected), 'forwarding-index physical schedule incomplete')
    by_selection = {(r['snapshot'], r['id']): r for r in selected}
    normalized = []
    for ident, (row, (snapshot, query, phase)) in enumerate(zip(rows, expected, strict=True), case.FIRST):
        require((row['id'], row['case_id'], row['order'], row['client'], row['name'], row['phase']) ==
                (ident, 'S05-FORWARD-001', snapshot, query['client'], query['name'], phase) and
                bytes.fromhex(row['query_hex']) == query_wire(ident, query['name']),
                'forwarding-index physical input or order changed')
        choice = None if snapshot == 'setup' else by_selection[snapshot, query['id']]
        peer = 'fallback' if choice is None or choice['routes'] is None else case.PEERS[
            int(choice['routes'][0]['forwarder'].rsplit(':', 1)[1]) - 54161]
        require(response(row, query['name']) ==
                ['8180', [f'{query["name"]}. 60 IN A {ADDRESSES[peer]}'], [], ['OPT 1232']],
                'forwarding-index client response differs from the original-selected peer')
        require(len(row['upstream']) == (1 if phase == 'cold' else 0), 'forwarding-index cold/warm peer work differs')
        for event in row['upstream']:
            require(event['peer'] == peer and response(event, query['name'], dnssec_ok=role != 'original') ==
                    ['8180', [f'{query["name"]}. 60 IN A {ADDRESSES[peer]}'], [], []],
                    'forwarding-index actual peer, upstream DO or exchange differs')
            destination = event['destination']
            source = event['source']
            if role == 'original':
                destination = destination.rsplit(':', 1); source = source.rsplit(':', 1)
                destination[1] = int(destination[1]); source[1] = int(source[1])
            require(destination == ['127.0.0.1', 54161 + case.PEERS.index(peer)] and source[0] == '127.0.0.1' and
                    type(source[1]) is int and 0 < source[1] <= 65535, 'forwarding-index physical socket witness differs')
        if role == 'original':
            app = [] if choice is None or choice['routes'] is None else [dict(
                peer=peer, rule=choice['rule'], shadow=choice['network'])]
            require(row['app'] == app and row['dispatch_ids'] == [ident] and
                    row['cache_before'] == (None if phase == 'cold' else ADDRESSES[peer]) and
                    row['cache_after'] == ADDRESSES[peer], 'forwarding-index original route/view/cache state differs')
            internal = internal_requests(row, choice)
        else:
            internal = None
            require(type(row['daemon_pid']) is int and row['daemon_pid'] > 0 and
                    type(row['quiet_ms']) in (int, float) and math.isfinite(row['quiet_ms']) and
                    row['quiet_ms'] >= case.QUIET_MS, 'forwarding-index daemon identity or quiet window missing')
            selections = row.get('selections', [])
            if role == 'observer' and snapshot != 'setup':
                expected_selection = [] if choice['routes'] is None else [dict(client=query['client'], name=query['name'],
                    network=choice['network'], group=choice['group'], rule=choice['rule'], routes=choice['routes'])]
                require(selections == expected_selection, 'forwarding-index observer route fields differ')
            else:
                require(not selections, 'unmodified stock/linear daemon emitted observer events')
        normalized.append(dict(id=ident, snapshot=snapshot, query=query['id'], phase=phase, peer=peer,
                               reply_sha256=hashlib.sha256(bytes.fromhex(row['response_hex'])).hexdigest(),
                               peer_queries=len(row['upstream']), address=ADDRESSES[peer], reference_internal_callbacks=internal))
    return normalized


def originals(work):
    controls, actors = [], []
    for role, repeat in (('legacy', 'a'), ('original', 'b')):
        actor, rows = read_log(work / f'{role}-common-{repeat}.log', role)
        actors.append(actor); result = common.capture(rows)
        upstream = result.pop('upstream_do')
        require(len(upstream) == 73 and all(row['do'] is False for row in upstream) and result == common.verify(),
                'forwarding-index original daemon common-input control changed')
        controls.append(result)
    require(same(*controls), 'forwarding-index original observer changed its parent outcome')
    selectors = {}
    for fixture in (*case.FIXTURES, 'index-current'):
        processes, rows = original_selector_pair(work, fixture); actors.extend(processes); selectors[fixture] = rows
    native = []
    for repeat in ('a', 'b'):
        actor, rows = read_log(work / f'original-index-current-{repeat}.log', 'original'); actors.append(actor)
        native.append(physical_rows(rows, selectors['index-current'], role='original'))
    require(same(*native) and len({a['pid'] for a in actors}) == len(actors),
            'forwarding-index original physical runs disagree or reused a process')
    return dict(actors=actors, selectors=selectors, physical=native[0])
