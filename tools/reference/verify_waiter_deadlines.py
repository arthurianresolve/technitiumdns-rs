"""Verify paired caller expiry, physical transports and directly retained shared work."""

import hashlib
import json
import math
import re
import struct
import subprocess

from compare_policy_lists import read_capture, require
from runtime_source import validate_runtime_source
import waiter_deadline_case as case

ARCHIVE_FOLDER = case.ROOT / 'evidence/s05/waiter-deadlines'
ARCHIVE_SHA = 'fe9a2ca06eea69d0581511adf2a2656d6780901cd7296852106200b853e033e7'
COUNTER_FOLDER = case.ROOT / 'evidence/s05/waiter-deadlines-counter-refresh'
ARCHIVES = {ARCHIVE_FOLDER: ARCHIVE_SHA, COUNTER_FOLDER: 'ba434ef4a9c31862d7d3daf939227398efd69a0557ed93c23eb7a993afbd2c5b'}
POOL_FOLDER = case.ROOT / 'evidence/s05/waiter-deadlines-pool-refresh'
ARCHIVES[POOL_FOLDER] = '7c2ef027581602353a84d54a32dd326f441b93be2a0f77c111c10879e846a076'
ENCRYPTED_FOLDER = case.ROOT / 'evidence/s05/waiter-deadlines-encrypted-refresh'
ARCHIVES[ENCRYPTED_FOLDER] = 'e747793998faabeff0c305be93afc12432c43bc1ea6cb292ab65e09688a44e4b'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-admission-refresh'] = 'c0eaf2c0291920a78614544b102227a78623aab83c9bd0c7a5b6ad1c1cba0e78'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-accounting-refresh'] = 'ede3d7b255a0d706b635479bd99b58cbf1723b234806237f80b1a2f6a3eeefd3'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-material-refresh'] = '1d45f41dc0346c8b6d02aa79f8709c7b9c529b6c8b29f08bd94bd782d59daae2'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-f698fba4'] = 'b251f6a53b964ea6da9a060d23cf39132039de959a0bd1f26a8f4af415c1f1b5'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-bfd3ce04'] = '0388e43788a0ceb923bfe629753b3f812fe8bfc5c95e0da3f9bb55046cc4fbb8'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-5d958d51'] = 'b1543e0b17d566e2d21ba1a7c1eee9106f792832bc120401ca5336daf8348e3d'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-608c18b5'] = 'fb1fdc63d02709f883884d691585a32a642e2b4cf5d79ed9f39e41b253476d44'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-d91aae8d'] = 'e2bb6c3cd9829656d9ed14064f6ca03a0f61b6fa163660711a1461888126df6f'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-a7330b6f'] = '77479545255d79c1668087511f6bda0ef4f1f739b32408db0f3e6b394a997d68'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-b272ca45'] = '438eeb6fccde6ee314757a38a7fd001dbb254be9cebbe6f02f9a5b09987c2775'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-68dc24e0'] = '1253798ce0f2eb2196cf43ce69924827778de158cdb9d5b0c7996903d92357c8'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-fc809037'] = '0215a222e0501c93b5fac7c930c6167d24bfc022ebbccc74eef6b97377080348'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-c18680fe'] = 'b73a29085528cbc8a39d56ac1a8cc87e481552b884300f018d9c4e7558de6f5a'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-9600a22b'] = '54826d4f7d41faeb54260039aeaa4dbb6b7587d7d2b6b2f4f97866eb2dbc8783'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-1029825c'] = '6606e029f2f933fe32609dc2853e494c332ffc975b9efea50966fd8a20ef569f'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-7212323b'] = '6fc55be7e934f78133c46ec68cf39c4bb21676fa95fae1cdf2811731f86b047f'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-2cb17e64'] = 'e5a6a1e50cfe6151e34cbdb22b1a0c561cd3744fd76e981dbfbdd784e4db2f09'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-c1ee97d7'] = 'b8074d8907dba67959296e62d10b027bbe691a116e95c8ef08d13ce738efc314'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-09b11c12'] = 'af590f4d6c0914ef91a0f968b0401527f48a9d330ebb9b0279455ec7d1085856'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-beb8f437'] = '9020ce980f53d360fa797be16ccbf37bea8f469a9117477d4d9732b9251b1caf'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-bf58869f'] = '7f2dda86c65e19e180a3b44b27224318117c81e6fc0ce4f1ec3269a77ee114d2'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-c354f47f'] = 'ec218e0f97712c1ecae8512c30218e1d22779068331012454034a3df2afe7fe0'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-5ddc37ec'] = 'db5be8d0e4eb933fa54027651130f2d06a19e9914e2594c0320816f2a43854fb'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-df0cf46b'] = '59201e0f1823c61baa81ecb16c652c8eb373534e1105ece19de1c25a5e8a9313'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-4d5426ec'] = 'ab56d5d53053d175cc73e463ea2dd08163a03a00662f76ba7afd95ad45327aeb'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-bc8be5d9'] = 'dd36f5a4706eedbc32b09cb990f5d7af80b097341be6d5af9c7a3c4bfe1570bb'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-989de08f'] = '2d49c2472f20e93fdd62d73e6c30be6ad00d7130dc8f9e12a723dc9bbaf32e71'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-7664bbfc'] = '6234cdee98b64768f757c0485022afd7e3e98196a1edc219dbe7f3c0199b8836'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-6e772bdb'] = '93106352d6b3c06c5a71bb79773e56aeaf57ab28980a507aa3d21476df6605cc'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-97b09ef5'] = '883f10fed860a00981518b8d4eec3a3283dcc959197f3e00b4d43cc5a8ca9f8b'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-6336c082'] = 'd083bce9a9b9d9961dd0008fd468e2538959b1f96fb0397dc422a467c7125249'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-83de0832'] = 'af90e9d48a5a1b5725ec2b7930c9dffd589189e21a0c895226ac41b0bd13de91'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-f0aedd8d'] = '5d393e96035a3339e9afe178131661371ba74923658cb7b58500fbaf677c3c15'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-6dff0228'] = '9f79f30baf0d5abe917d9f7a26884d8857ea90416c41180f4127a8afbff81f12'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-b142287c'] = '43c0f1bcb61eef5140f4703588741f2df2d45d679a6320646f158ace6b4a4183'
ARCHIVES[case.ROOT / 'evidence/s05/waiter-deadlines-63a2c9c9'] = 'ac5edc2a788b383db4b3a2042a61642e23c666e184762e25632ab91a1debc2c0'
FOLDER = case.ROOT / 'evidence/s05/waiter-deadlines-b941cd4b'
GROUP_SHA = '3d10adabc30f5a737ec8d1f149b29d87e380297564d2777ba0c05f943c8a8678'
MARKER = 'synthetic-deadline-state '


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def query_sha(index):
    from capture_waiter_deadlines import query_wire
    return hashlib.sha256(query_wire(index)).hexdigest()


def reply(wire, index):
    flags, (answers, authorities, additions) = case.original.parent.dns_packet(wire, 'held.waiter.example', 32500 + index, response=True)
    require(not authorities and len(answers) <= 1 and len(additions) == 1 and additions[0].kind == 41,
            'deadline reply RRset shape differs')
    options = additions[0].data; errors = []
    while options:
        require(len(options) >= 4, 'deadline reply option truncated')
        code, length = struct.unpack_from('!HH', options)
        value, options = options[4:4 + length], options[4 + length:]
        require(code == 15 and len(value) == length and length >= 2, 'deadline reply diagnostic differs')
        errors.append(dict(code=int.from_bytes(value[:2], 'big'), text=value[2:].decode('utf-8')))
    address = None; ttl = None
    if answers:
        import ipaddress
        record, = answers
        require(record.kind == 1 and record.dns_class == 1 and len(record.data) == 4, 'deadline positive answer differs')
        address, ttl = str(ipaddress.ip_address(record.data)), record.ttl
    return dict(id=32500 + index, flags=flags, rcode=flags & 15, address=address, ttl=ttl, errors=errors,
                query_sha256=query_sha(index), reply_sha256=hashlib.sha256(wire).hexdigest())


def peer(query, response, original):
    parent = case.original.parent
    ident = int.from_bytes(query[:2], 'big')
    parent.query(query, 'held.waiter.example', ident, 1232, peer=True)
    flags, (_, _, options) = parent.dns_packet(query, 'held.waiter.example', ident, response=False)
    require(len(options) == 1 and options[0].kind == 41 and options[0].ttl == (0 if original else 0x8000),
            'deadline upstream DO or options differ')
    flags, (answers, authority, additions) = parent.dns_packet(response, 'held.waiter.example', ident, response=True)
    require(flags == 0x8180 and len(answers) == 1 and answers[0].ttl == 60 and answers[0].data == b'\xc0\0\x02I' and
            not authority and len(additions) == 1 and additions[0].kind == 41 and additions[0].data == b'',
            'deadline independent peer response differs')
    return dict(query_sha256=hashlib.sha256(query).hexdigest(), reply_sha256=hashlib.sha256(response).hexdigest(),
                do=not original, exchanges=1, source='127.0.0.1')


def normalize_original(path, mode, pair):
    header, rows = read_capture(path); row, = rows
    require(header['netns'] != header['parent_netns'] and header['peer_observer_control'] is True and
            header['runtime'] == '10.0.16' and header['processors'] == header['active_limit'] == 1,
            'deadline original process or namespace differs')
    baseline = json.loads((case.ROOT / case.spec()['parents']['reference']['path']).read_bytes())['process_headers'][0]
    require(header['assemblies'] == baseline['assemblies'] and header['culture'] == baseline['culture'],
            'deadline original loaded assemblies or culture differ')
    expected_count = 2 if mode == 'deadline' else 3
    require(len(row['client_queries']) == len(row['replies']) == expected_count and row['peer_requester'].startswith('127.0.0.1:'),
            'deadline original workload missing')
    for index, value in enumerate([*row['client_queries'], row['warm_query_hex']]):
        require(hashlib.sha256(bytes.fromhex(value)).hexdigest() == query_sha(index), 'deadline original client inputs changed')
    common = None
    if mode == 'common':
        common = case.original.parent.validate_run((header, rows), case.original.parent.EXPECTED_INPUT) == json.loads(
            (case.ROOT / case.spec()['parents']['reference']['path']).read_bytes())['comparison']
    result = dict(pid=header['process'], isolated_loopback=True,
                  header={k: v for k, v in header.items() if k not in ('netns', 'parent_netns')},
                  replies=[reply(bytes.fromhex(v['wire_hex']), i) for i, v in enumerate([*row['replies'], row['warm_reply']])],
                  peer=peer(bytes.fromhex(row['peer_query_hex']), bytes.fromhex(row['peer_response_hex']), True),
                  held=row['held'], native_states=[], common_parent_equal=common,
                  cleanup={k: row[k] for k in ('late_peer_datagrams', 'tasks_after', 'queue_after', 'cache_entries')})
    validate_wire(result, mode)
    if mode == 'deadline': validate_original_state(result, pair)
    require(result['cleanup'] == dict(late_peer_datagrams=0, tasks_after=0, queue_after=0, cache_entries=1),
            'deadline original cleanup differs')
    return result


def normalize_native(trial, mode, pair):
    events = [json.loads(line) for line in (trial / 'raw.jsonl').read_text().splitlines()]
    ready, = [e for e in events if e['event'] == 'ready']
    stopped, = [e for e in events if e['event'] == 'stopped']
    require(ready['netns'] != ready['parent_netns'] and stopped == dict(event='stopped', pid=ready['pid'], exit_code=0),
            'deadline native namespace or shutdown differs')
    sends = [e for e in events if e['event'] == 'client-send']
    require(len(sends) == (2 if mode == 'deadline' else 3), 'deadline native offered caller missing')
    for index, event in enumerate(sends):
        require(event['index'] == index and hashlib.sha256(bytes.fromhex(event['wire_hex'])).hexdigest() == query_sha(index),
                'deadline native client input changed')
    upstream, = [e for e in events if e['event'] == 'peer-query']
    released, = [e for e in events if e['event'] == 'release-peer']
    warm, = [e for e in events if e['event'] == 'warm']
    require(hashlib.sha256(bytes.fromhex(warm['query_hex'])).hexdigest() == query_sha(2 if mode == 'deadline' else 3),
            'deadline native warm client input changed')
    complete, = [e for e in events if e['event'] == 'complete']
    responses = [e for e in events if e['event'] in ('client-reply-before-release', 'client-reply')]
    if mode == 'deadline':
        early, = [e for e in events if e['event'] == 'client-reply-before-release']
        require(events.index(early) < events.index(released), 'deadline peer released before first caller failed')
    states = [json.loads(line[len(MARKER):]) for line in (trial / 'daemon.stderr').read_text().splitlines() if line.startswith(MARKER)]
    result = dict(pid=ready['pid'], isolated_loopback=True, header=dict(peer_observer_control=ready['peer_observer_control']),
                  replies=[reply(bytes.fromhex(e['wire_hex']), e['index']) for e in responses] +
                          [reply(bytes.fromhex(warm['reply_hex']), 2 if mode == 'deadline' else 3)],
                  peer=peer(bytes.fromhex(upstream['wire_hex']), bytes.fromhex(released['wire_hex']), False),
                  held=dict(clocks=complete['clocks'], clients=complete['clients']), native_states=states,
                  common_parent_equal=None, cleanup=dict(exit_code=stopped['exit_code'], no_late_work=True),
                  raw_sha256=hashlib.sha256((trial / 'raw.jsonl').read_bytes()).hexdigest(),
                  trace_sha256=hashlib.sha256((trial / 'daemon.stderr').read_bytes()).hexdigest())
    require(upstream['source'] == '127.0.0.1', 'deadline native upstream source differs')
    validate_wire(result, mode)
    if mode == 'deadline': validate_clock(result['held']['clocks']); validate_clients(result['held']['clients'], pair)
    return result


class DeadlineExpectations:
    """Load independently checked client and packet inputs for one report only."""

    def __init__(self):
        spec = case.spec()
        self.clients = spec['clients']
        self.ede_text = spec['expected_deadline']['ede_text']
        # Three callers and a warm read in the common control, one fewer on timeout.
        self.query_hashes = tuple(query_sha(index) for index in range(4))


def validate_wire(observation, mode, *, expected=None):
    if expected is None:
        expected = DeadlineExpectations()
    expected_count = 3 if mode == 'deadline' else 4
    require(len(observation['replies']) == expected_count, 'deadline caller or warm reply missing')
    for index, response in enumerate(observation['replies']):
        require(all(type(response[key]) is int for key in ('id', 'flags', 'rcode')), 'deadline reply numeric value missing/mistyped')
        failed = mode == 'deadline' and index == 0
        require(response['id'] == 32500 + index and response['query_sha256'] == expected.query_hashes[index] and digest(response['reply_sha256']) and
                response['flags'] == (0x8182 if failed else 0x8180) and response['rcode'] == (2 if failed else 0) and
                response['address'] == (None if failed else '192.0.2.73') and
                response['errors'] == ([dict(code=0, text=expected.ede_text)] if failed else []) and
                (response['ttl'] is None if failed else type(response['ttl']) is int and 58 <= response['ttl'] <= 60),
                'deadline response, ID, diagnostic, lifetime or warm result differs')


def validate_clock(clock, *, caller_ms=2000):
    require(set(clock) == {'second_sent_ms', 'first_reply_ms', 'release_ms', 'second_reply_ms'} and
            all(type(v) in (int, float) and math.isfinite(v) for v in clock.values()), 'deadline clock missing or nonfinite')
    second, first, release, last = [clock[k] for k in ('second_sent_ms', 'first_reply_ms', 'release_ms', 'second_reply_ms')]
    require(500 <= second <= 1100 and caller_ms - 100 <= first <= caller_ms + 400 and 150 <= release - first <= 400 and
            first < release <= last < second + caller_ms, 'deadline peer release or independent caller window differs')


def validate_clients(clients, pair, *, expected=None):
    sources = case.spec()['clients'] if expected is None else expected.clients
    require(clients == [dict(socket_type='Dgram' if p == 'udp' else 'Stream', protocol='Udp' if p == 'udp' else 'Tcp',
                            source=source, destination='127.0.0.1') for p, source in zip([*pair, 'udp'], sources, strict=True)],
            'deadline physical client transport/source differs')


def validate_original_state(observation, pair, *, expected=None, caller_ms=2000):
    held = observation['held']
    validate_clock(held['clocks'], caller_ms=caller_ms)
    validate_clients(held['clients'], pair, expected=expected)
    for phase, count in (('both_attached', 2), ('after_first_timeout', 1), ('before_release', 1)):
        require(held[phase] == dict(task_status='WaitingForActivation', continuation_shape='list', active_when_any=count,
                                    each_first_task_is_root=True, each_delay_is_pending=True) and
                type(held[phase]['active_when_any']) is int and held[phase]['each_first_task_is_root'] is True and
                held[phase]['each_delay_is_pending'] is True, 'deadline original caller/worker lost')
    require(held['root_identity_stable'] is True and type(held['task_map_before_release']) is int and held['task_map_before_release'] == 1 and
            type(held['queue_before_release']) is int and held['queue_before_release'] == 0,
            'deadline original shared task identity or queue differs')


def validate_native_state(observation, mode, role, *, worker_ms=None, caller_ms=2000):
    worker_ms = case.spec()['worker_ms'] if worker_ms is None else worker_ms
    rows = observation['native_states']
    if role == 'stock':
        require(rows == [], 'deadline stock substituted observer state'); return
    if mode == 'common':
        require(len(rows) == 7 and [r['phase'] for r in rows].count('attach') == 3 and rows[-1]['phase'] == 'warm',
                'deadline observer common caller state missing')
        return
    require(len(rows) == 5, 'deadline native caller lifecycle phase missing')
    expected = [('attach', '127.0.0.31', 1, 2, False), ('attach', '127.0.0.32', 2, 3, False),
                ('detach', '127.0.0.31', 1, 2, False), ('detach', '127.0.0.32', 0, None, True),
                ('warm', '127.0.0.33', 0, None, True)]
    charge = None
    for index, (row, (phase, client, waiters, receivers, complete)) in enumerate(zip(rows, expected, strict=True)):
        require(all(type(row[k]) is int for k in ('pid', 'route', 'generation', 'client_ms', 'worker_ms', 'waiters', 'flights',
                                                  'workers', 'entries', 'order', 'bytes', 'failures', 'since_first_ms')) and
                (row['receivers'] is None or type(row['receivers']) is int), 'deadline native count missing/mistyped')
        require(row['phase'] == phase and row['client'] == client and row['pid'] == observation['pid'] and
                row['name'] == 'held.waiter.example.' and row['route'] == row['generation'] == 0 and
                row['client_ms'] == caller_ms and row['worker_ms'] == worker_ms and
                row['waiters'] == waiters and row['receivers'] == receivers and row['flights'] == int(not complete) and
                row['task_finished'] is (None if complete else False) and row['failures'] == 0 and
                row['entries'] == row['order'] == int(complete) and
                row['workers'] in ((0, 1) if index == 0 else (0,) if complete else (1,)),
                'deadline native attachment, deadline, task or surviving worker differs')
        require(row['bytes'] == sum(row['charges']) and len(row['charges']) == int(complete) and
                all(type(c) is int and c > 0 for c in row['charges']), 'deadline native cache reservation differs')
        if complete:
            if charge is None: charge = row['bytes']
            require(row['bytes'] == charge, 'deadline native warm accounting churned')
        require(row['cached'] is (True if phase == 'warm' else None) and row['selected_entries'] == (1 if phase == 'warm' else None),
                'deadline native warm selection differs')
    require(caller_ms - 100 <= rows[2]['since_first_ms'] <= caller_ms + 400 and 500 <= rows[1]['since_first_ms'] <= 1100,
            'deadline native observed caller timing differs')


def comparison(rows):
    differences = dict(flags=0, rcode=0, address=0, errors=0)
    compared = wire_matches = maximum_ttl_delta = upstream_do = 0
    originals = {(r['mode'], tuple(r['transports']), r['repeat']): r['observation'] for r in rows if r['role'] == 'original'}
    observers = {(r['mode'], tuple(r['transports']), r['repeat']): r['observation'] for r in rows if r['role'] == 'observer'}
    for row in rows:
        if row['role'] != 'stock': continue
        key = row['mode'], tuple(row['transports']), row['repeat']
        original, stock, observed = originals[key], row['observation'], observers[key]
        upstream_do += original['peer']['do'] != stock['peer']['do']
        for a, b, c in zip(original['replies'], stock['replies'], observed['replies'], strict=True):
            compared += 1
            require(a['query_sha256'] == b['query_sha256'] == c['query_sha256'], 'deadline comparison substituted client input')
            require({k: v for k, v in b.items() if k not in ('reply_sha256', 'ttl')} ==
                    {k: v for k, v in c.items() if k not in ('reply_sha256', 'ttl')}, 'deadline observer changed native outcome')
            require(b['reply_sha256'] == c['reply_sha256'] or b['ttl'] != c['ttl'],
                    'deadline observer changed bytes outside the declared TTL variation')
            for field in differences: differences[field] += a[field] != b[field]
            if a['ttl'] is not None: maximum_ttl_delta = max(maximum_ttl_delta, abs(a['ttl'] - b['ttl']), abs(b['ttl'] - c['ttl']))
            wire_matches += a['reply_sha256'] == b['reply_sha256']
    return dict(paired_replies=compared, differences=differences, matching_reply_hashes=wire_matches,
                maximum_ttl_delta=maximum_ttl_delta, upstream_do_differences=upstream_do,
                approval='pending independent review')


def validate(report, *, require_current=True):
    import capture_waiter_deadlines as capture
    build = report['build']; commit = build['source_commit']
    require((report['schema'], report['case'], report['schedule']) == (1, case.spec()['case'], case.spec()['schedule']), 'deadline campaign identity differs')
    require(build['source_sha256'] == capture.source(commit, current=False), 'deadline capture source identity differs')
    reference = json.loads((case.ROOT / case.spec()['parents']['reference']['path']).read_bytes())
    require(build['legacy']['binary_sha256'] == reference['provenance']['runner_dll_sha256'], 'deadline legacy original binary substituted')
    for role in ('legacy', 'original', 'stock', 'observer'):
        require(digest(build[role]['binary_sha256']), 'deadline executable identity missing')
    require(build['original']['sdk'] == '10.0.405' and build['observer']['rustc'].startswith('rustc 1.99.1 ') and
            build['stock']['rustc'].startswith('rustc 1.99.1 ') and
            build['observer']['binary_sha256'] != build['stock']['binary_sha256'] and
            build['observer']['cargo'] == ['cargo', '+1.99.1', 'build', '-p', 'tdnsd', '--locked', '--offline', '--features',
                                         'tdns-resolver/fixture-roots', '--message-format=json'] and
            build['observer']['environment'] == dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4'),
            'deadline compiler, feature, observer or build configuration differs')
    validate_runtime_source(build['runtime_source'], case.ROOT, commit, require_current=require_current)
    validate_runtime_source(build['stock']['runtime_source'], case.ROOT, build['stock']['source_commit'],
                            require_current=require_current)
    if subprocess.check_output(['git', 'ls-tree', commit, '--', 'tools/reference/native_stock_build.py'], cwd=case.ROOT):
        from native_stock_build import validate as validate_stock_build
        validate_stock_build(build['stock'], require_current=require_current)
    for path, key, modifier in ((case.POOL, 'pool_sha256', case.pool_source), (case.NATIVE, 'native_sha256', case.native_source)):
        original = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=case.ROOT, text=True)
        require(hashlib.sha256(modifier(original).encode()).hexdigest() == build['observer'][key], 'deadline native overlay differs')
    program = subprocess.check_output(['git', 'show', f'{commit}:{case.original.BASE}'], cwd=case.ROOT, text=True)
    require(hashlib.sha256(case.original_source(program).encode()).hexdigest() == build['original']['program_sha256'], 'deadline original observer source differs')
    require([(r['role'], r['mode'], r['transports'], r['repeat']) for r in report['results']] == capture.profiles(), 'deadline profile missing')
    expected = DeadlineExpectations()
    ids = set()
    for row in report['results']:
        observation = row['observation']; pid = observation['pid']
        require(type(pid) is int and pid > 0 and pid not in ids and observation['isolated_loopback'] is True and digest(row['log_sha256']),
                'deadline process reused or provenance missing')
        ids.add(pid); validate_wire(observation, row['mode'], expected=expected)
        require(observation['peer']['exchanges'] == 1 and observation['peer']['source'] == '127.0.0.1' and
                observation['peer']['do'] is (row['role'] in ('stock', 'observer')), 'deadline peer work or disclosure differs')
        if row['role'] in ('legacy', 'original'):
            header = observation['header']
            baseline = json.loads((case.ROOT / case.spec()['parents']['reference']['path']).read_bytes())['process_headers'][0]
            require(header['assemblies'] == baseline['assemblies'] and header['runtime'] == '10.0.16' and
                    header['processors'] == header['active_limit'] == 1, 'deadline original runtime, assemblies or worker differs')
            if row['role'] == 'original':
                from verify_original_waiter_lifecycle import CALIBRATION
                require(header['runner_sha256'] == build['original']['binary_sha256'] and header['waiter_calibration'] == CALIBRATION and
                        digest(header['corelib']['sha256']) and header['corelib']['identity'].startswith('System.Private.CoreLib, Version=10.0.0.0,') and
                        header['client_timeout_ms'] == (case.spec()['caller_ms'] if row['mode'] == 'deadline' else 3000) and
                        header['forwarder_timeout_ms'] == (case.spec()['original_peer_ms'] if row['mode'] == 'deadline' else 1000),
                        'deadline original observation calibration/settings/runner differ')
            require(observation['cleanup'] == dict(late_peer_datagrams=0, tasks_after=0, queue_after=0, cache_entries=1) and
                    all(type(v) is int for v in observation['cleanup'].values()), 'deadline original cleanup differs')
            if row['mode'] == 'deadline': validate_original_state(observation, row['transports'], expected=expected)
            else: require(observation['common_parent_equal'] is True, 'deadline original common input changed')
        else:
            require(observation['cleanup'] == dict(exit_code=0, no_late_work=True) and
                    type(observation['cleanup']['exit_code']) is int and observation['cleanup']['no_late_work'] is True,
                    'deadline native cleanup differs')
            if row['mode'] == 'deadline': validate_clock(observation['held']['clocks']); validate_clients(observation['held']['clients'], row['transports'], expected=expected)
            validate_native_state(observation, row['mode'], row['role'])
    require(report['comparison'] == comparison(report['results']), 'deadline measured comparison differs')
    return len(ids)


def verify_archive(folder=ARCHIVE_FOLDER):
    from reviewed_evidence import verify_group
    require(folder in ARCHIVES, 'unregistered paired deadline archive')
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'],
                 ARCHIVES[folder], 'historical paired caller deadlines')
    return validate(json.loads((folder / 'report.json').read_bytes()), require_current=False)


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'deadline qualification mode must be boolean')
    from reviewed_evidence import verify_group
    for archived in ARCHIVES:
        require(verify_archive(archived) == 32, 'deadline historical matrix incomplete')
    require(GROUP_SHA is not None, 'deadline campaign not qualified')
    verify_group(case.ROOT, [folder / 'inputs.json', folder / 'report.json'], GROUP_SHA, 'paired caller deadlines')
    require((folder / 'inputs.json').read_bytes() == (ARCHIVE_FOLDER / 'inputs.json').read_bytes(),
            'deadline refresh changed the frozen input schedule')
    return validate(json.loads((folder / 'report.json').read_bytes()), require_current=require_current)


if __name__ == '__main__':
    print(verify(), 'current-source paired caller deadline processes and the frozen prior matrix verified.')
