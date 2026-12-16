"""Replay recursion permission, concurrent views and forwarding through S06 authority.

On isolated Linux loopback with Python 3 and OpenSSL run
python3 -B tools/reference/replay_authority_forwarding.py target/debug/tdnsd
For the signed UDP cases also run independent_dnssec.py with its fixture
binary and --native-forwarder. The DoT cases here test source, flags, cache
and failure handling. They do not authenticate a DNSSEC chain over DoT.
"""
import contextlib
from pathlib import Path
import select
import socket
import struct
import sys

from replay_resolver_service import (OPT, channel, daemon, encrypted, fixture, forwarding_zone,
                                     hold, packet, question, receive, release, require,
                                     sections, send, target)

APEX = 'lab.example.com'
HOSTS = [APEX, 'y.' + APEX, 'x.' + APEX]
ADDRESS = '192.0.2.2'
SOURCES = {name: f'127.0.0.{i}' for i, name in enumerate(
    ('catchall', 'wildcard', 'exact', 'default', 'native-a', 'native-b'), 21)}


def primary():
    ns = 'ns.' + APEX
    records = [dict(name=name + '.', type='A', value=ADDRESS, ttl=60) for name in [ns, *HOSTS]]
    return dict(origin=APEX + '.', serial=1, primary=ns + '.', records=records)


def check_local(exchange, expected, flags=0x8580):
    wire = bytes.fromhex(exchange['response_hex'])
    require(struct.unpack_from('!5H', wire, 2) == (flags, 1, 1, 0, 1)
            and wire[12:].startswith(question(expected)), 'wrong local flags, counts or question')
    answers, authority, extra = sections(wire, answer_owner=expected['name'])
    require(answers == [(1, 60, socket.inet_aton(ADDRESS))] and not authority
            and extra == [(41, 0, b'')] and wire.endswith(OPT), 'wrong local RRset or EDNS')


def recursion():
    """S03-RECURSE. Check the client and peer separately from the Rust entry counter."""
    outside = 'outside.example.com'
    with channel() as peer, daemon(peer, zone=primary()) as (allowed, addr), channel('127.0.0.5') as denied:
        denied.connect(addr)
        sockets = [allowed, denied, peer]
        # Keep the miss cold for all three refusals, then prove the peer is reachable.
        for index, (client, rd, ra) in enumerate(((allowed, 0, 0x80), (denied, 0x100, 0),
                                                  (denied, 0, 0), (allowed, 0x100, 0x80))):
            ident = 41100 + 2 * index
            query = send(client, outside, ident, rd)
            if rd and ra:
                release(peer, hold(peer, outside), ADDRESS, 60)
                packet(receive(client, query), dict(name=outside, ttl=60, address=ADDRESS, udp_limit=1232), ident, 0)
            else:
                wire = bytes.fromhex(receive(client, query)['response_hex'])
                expected = struct.pack('!6H', ident, 0x8005 | rd | ra, 1, 0, 0, 1) + query[12:]
                require(wire == expected, 'wrong permission flags, question or refusal sections')
            require(not select.select(sockets, [], [], 0.05)[0], 'extra miss or refused peer traffic')
            local = send(client, APEX, ident + 1, rd)
            check_local(receive(client, local), dict(name=APEX), 0x8400 | rd | ra)
            require(not select.select(sockets, [], [], 0.05)[0], 'local answer caused peer traffic')
    print('S03-RECURSE-001/002/003/004 S06 matched four misses, four local answers and one peer call.')


def lookup(client, peers, name, local):
    expected = dict(name=name, address=ADDRESS, ttl=60, udp_limit=1232)
    cold = send(client, name, 41001)
    selected = 'local'
    if not local:
        ready, _, _ = select.select([*peers.values(), client], [], [], 4)
        require(len(ready) == 1 and ready[0] != client, f'expected one cold peer for {name}')
        selected = next(key for key, peer in peers.items() if peer == ready[0])
        peer = peers[selected]
        release(peer, hold(peer, name, SOURCES[selected]), ADDRESS, 60)
    for ident in (41001, 41002):
        exchange = receive(client, cold if ident == 41001 else send(client, name, ident))
        if local:
            check_local(exchange, expected)
        else:
            packet(exchange, expected, ident, 0)
    require(not select.select([*peers.values(), client], [], [], 0.05)[0],
            f'unexpected follow-up request or extra response for {name}')
    return selected


def check_routes(actual, expected):
    require(actual == expected, f'wrong peer sequence {actual}, expected {expected}')


def reject_swap(actual, expected, i, j):
    changed = actual.copy()
    changed[i], changed[j] = changed[j], changed[i]
    try:
        check_routes(changed, expected)
    except ValueError:
        return
    raise ValueError('accepted swapped peer attribution with identical data')


def concurrent_views():
    """S05-VIEW. Hold both cold misses on separate native targets before replying."""
    spec, _ = fixture('views')
    names = ('native-a', 'native-b')
    # Repeat the equal-answer case in the opposite order as an extra Rust control.
    equal = spec['trials'][0]
    for trial in [*spec['trials'], dict(equal, scenario='equal-reverse', order=equal['order'][::-1])]:
        with contextlib.ExitStack() as stack:
            peers = {key: stack.enter_context(channel()) for key in (*names, 'default')}
            routes = {key: target(peer, SOURCES[key]) for key, peer in peers.items()}
            views = [dict(clients=ip + '/32', default=routes['default'],
                          forwarders=[dict(name='blue', target=routes[key])])
                     for ip, key in zip(spec['clients'], names, strict=True)]
            _, addr = stack.enter_context(daemon(None, views=views, zone=forwarding_zone(spec['name'])))
            clients = [stack.enter_context(channel(ip)) for ip in spec['clients']]
            for i, client in enumerate(clients):
                client.connect(addr)
                require(lookup(client, peers, f'control{i}.example.com', False) == 'default',
                        'fallback peer control failed')
            sockets = [*clients, *peers.values()]
            pending = []
            observed = []
            for i in trial['order']:
                query = send(clients[i], spec['name'], spec['first_id'] + i)
                ready, _, _ = select.select(sockets, [], [], 4)
                require(len(ready) == 1 and ready[0] in peers.values(), 'missing independent cold miss')
                key = next(k for k, peer in peers.items() if peer == ready[0])
                observed.append(key)
                pending.append((i, query, ready[0], hold(ready[0], spec['name'], SOURCES[key])))
            expected = [names[i] for i in trial['order']]
            check_routes(observed, expected)
            if trial['case'] == 'S05-VIEW-001':
                reject_swap(observed, expected, 0, 1)
            require(not select.select(sockets, [], [], 0)[0], 'duplicate miss or premature reply')
            for i, query, peer, held in reversed(pending):
                address = trial['addresses'][i]
                release(peer, held, address, spec['ttl'])
                require(select.select(sockets, [], [], 4)[0] == [clients[i]], 'wrong client after release')
                answer = dict(spec, address=address)
                packet(receive(clients[i], query), answer, spec['first_id'] + i, 0)
            require(not select.select(sockets, [], [], spec['warm_settle_ms'] / 1000)[0],
                    'unexpected traffic while warming view caches')
            for i, client in enumerate(clients):
                ident = spec['first_id'] + 2 + i
                warm = receive(client, send(client, spec['name'], ident))
                packet(warm, dict(spec, address=trial['addresses'][i]), ident, 0)
            require(not select.select(sockets, [], [], spec['quiet_ms'] / 1000)[0],
                    'unexpected peer work or extra client reply')
            print(trial['case'], 'S06', trial['scenario'], 'cold', observed, 'warm peer calls 0')


def attribution():
    with contextlib.ExitStack() as stack:
        peers = {key: stack.enter_context(channel()) for key in SOURCES}
        routes = {key: target(peer, SOURCES[key]) for key, peer in peers.items()}
        rules = [dict(domains=[pattern], target=routes[key]) for pattern, key in
                 [('*', 'catchall'), ('*.' + APEX, 'wildcard'), ('x.' + APEX, 'exact')]]
        for order in (rules, rules[::-1]):
            # Keep the resolver configuration fixed. Only the authority manifest changes.
            views = [dict(clients='127.0.0.1/32', default=routes['default'], rules=order,
                          forwarders=[dict(name='blue', target=routes['native-a'])]),
                     dict(clients='127.0.0.2/32', default=routes['default'],
                          forwarders=[dict(name='blue', target=routes['native-b'])])]
            for mode, zone, expected in (
                ('control', None, ['catchall', 'wildcard', 'exact', 'default']),
                ('forwarder', forwarding_zone(APEX), ['native-a'] * 3 + ['native-b']),
                ('primary', primary(), ['local'] * 4),
            ):
                with daemon(None, views=views, zone=zone) as (a, addr), channel('127.0.0.2') as b:
                    b.connect(addr)
                    check_routes([lookup(client, peers, 'outside.example.com', False) for client in (a, b)],
                                 ['catchall', 'default'])
                    actual = [lookup(a, peers, name, mode == 'primary') for name in HOSTS]
                    actual.append(lookup(b, peers, HOSTS[-1], mode == 'primary'))
                    check_routes(actual, expected)
                    if mode == 'control':
                        reject_swap(actual, expected, 1, 2)
                    print('S05-FORWARD-001 S06', mode, 'first rule', order[0]['domains'][0], actual)


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_authority_forwarding.py path-to-tdnsd')
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable Linux network namespace containing only lo')
    recursion()
    concurrent_views()
    attribution()
    encrypted(native=True)
