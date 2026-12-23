"""Retain and validate packet-free witnesses for held broad-first publication."""

from collections import Counter
import hashlib

from replay_resolver_service import require


def wire_sha(event, key='query_hex'):
    return hashlib.sha256(bytes.fromhex(event[key])).hexdigest()


def observe(events, row, spec, role):
    phases = {step['id']: index for index, step in enumerate(spec['steps'])}
    witness = dict(schema=1, process=row['process'], raw_capture_sha256=row['raw_capture_sha256'],
                   sends=[], held=[], releases=[], arrivals=[], completed=[], clients=[], snapshots=[])
    for position, event in enumerate(events):
        kind = event['event']
        if kind == 'client-send':
            witness['sends'].append([position, event['index'], wire_sha(event)])
        elif kind == 'held-leaf':
            witness['held'].append([position, event['index'], event['query_sha256']])
        elif kind == 'release-leaf':
            witness['releases'].append([position, event['index']])
        elif kind in ('upstream-arrival', 'peer-exchange'):
            witness['arrivals' if kind == 'upstream-arrival' else 'completed'].append([position, wire_sha(event)])
        elif kind == 'client-exchange':
            witness['clients'].append([position, phases[event['phase']], wire_sha(event), wire_sha(event, 'response_hex')])
        elif kind == 'cache-snapshot':
            witness['snapshots'].append([position])
    validate(witness, row, spec, role)
    return witness


def validate(witness, row, spec, role):
    require(set(witness) == {'schema', 'process', 'raw_capture_sha256', 'sends', 'held', 'releases',
                             'arrivals', 'completed', 'clients', 'snapshots'} and type(witness['schema']) is int and witness['schema'] == 1 and
            witness['process'] == row['process'] and witness['raw_capture_sha256'] == row['raw_capture_sha256'],
            'broad-first order witness identity differs')
    all_positions = []
    widths = dict(sends=3, held=3, releases=2, arrivals=2, completed=2, clients=4, snapshots=1)
    for key, width in widths.items():
        values = witness[key]
        require(type(values) is list and all(type(v) is list and len(v) == width and type(v[0]) is int and v[0] >= 0 for v in values),
                'broad-first event position missing or boolean')
        if key in ('sends', 'held', 'releases', 'clients'):
            require(all(type(v[1]) is int for v in values), 'broad-first event phase is boolean or missing')
        positions = [v[0] for v in values]
        require(positions == sorted(set(positions)), 'broad-first event sequence reordered or duplicated')
        all_positions.extend(positions)
    require(len(all_positions) == len(set(all_positions)), 'broad-first witness aliases distinct events')
    sends, held, releases, clients = [witness[key] for key in ('sends', 'held', 'releases', 'clients')]
    count = len(spec['steps'])
    require([v[1] for v in sends] == list(range(count)) and [v[1] for v in clients] == list(range(count)) and
            [v[1] for v in held] == [0, 1] and [v[1] for v in releases] == [0, 1],
            'broad-first hold, release, send or client phase missing')
    require([v[2] for v in sends] == [r['query_sha256'] for r in row['replies']] and
            [[v[2], v[3]] for v in clients] == [[r['query_sha256'], r['reply_sha256']] for r in row['replies']],
            'broad-first order witness lost client packet binding')
    leaves = [q['query_sha256'] for q in row['queries'] if q['type'] == 'A']
    require(len(leaves) == 2 and [v[2] for v in held] == leaves and
            Counter(v[1] for v in witness['arrivals']) == Counter(q['query_sha256'] for q in row['queries']) and
            [v[1] for v in witness['completed']] == [q['query_sha256'] for q in row['queries']],
            'broad-first order witness lost leaf or trust traffic')
    arrival = {value: position for position, value in witness['arrivals'] if value in leaves}
    complete = {value: position for position, value in witness['completed'] if value in leaves}
    chain = [sends[0][0], arrival[leaves[0]], held[0][0], sends[1][0], arrival[leaves[1]], held[1][0],
             releases[0][0], complete[leaves[0]], clients[0][0], releases[1][0], complete[leaves[1]], clients[1][0]]
    require(chain == sorted(set(chain)), 'broad-first both-arrived or broad-before-narrow publication witness differs')
    for index in range(2, count):
        require(clients[index - 1][0] < sends[index][0] < clients[index][0],
                'broad-first warm read preceded completed cold publication')
    for client, reply in zip(clients, row['replies'], strict=True):
        require(sum(position < client[0] for position, _ in witness['arrivals']) == reply['peer_arrivals'] and
                sum(position < client[0] for position, _ in witness['completed']) == reply['peer_queries'],
                'broad-first prefix arrivals or completions differ')
    snapshots = witness['snapshots']
    require(len(snapshots) == (count if role == 'original' else 0), 'broad-first original order snapshots missing')
    for index, snapshot in enumerate(snapshots):
        end = releases[1][0] if index == 0 else sends[index + 1][0] if index + 1 < count else float('inf')
        require(clients[index][0] < snapshot[0] < end,
                'broad-first state observation escaped its held or warm window')


def validate_orders(record, captures):
    from broad_first_case import load_spec, workload

    require(type(record['schema']) is int and record['schema'] == 1 and record['case'] == load_spec()['case'] and
            record['schedule'] == load_spec()['schedule'], 'broad-first order campaign identity differs')
    expected = [(role, position, row) for (role, position), capture in captures.items() for row in capture['results']]
    require(len(record['orders']) == len(expected), 'broad-first campaign order witness missing')
    for item, (role, position, row) in zip(record['orders'], expected, strict=True):
        require(set(item) == {'role', 'position', 'source_commit', 'witness'} and
                (item['role'], item['position'], item['source_commit']) == (role, position, captures[role, position]['source_commit']),
                'broad-first order profile or source binding differs')
        validate(item['witness'], row, workload(load_spec(), row['family'], row['kind'], position == 'legacy'), role)
