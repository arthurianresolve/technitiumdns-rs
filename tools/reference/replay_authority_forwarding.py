"""Opt-in Q033 overlays for S05-FORWARD-001 and S05-FORWARD-002.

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

from replay_resolver_service import (channel, daemon, encrypted, forwarding_zone, hold,
                                     packet, question, receive, release, require, sections,
                                     send, target)

APEX = 'lab.example.com'
HOSTS = [APEX, 'y.' + APEX, 'x.' + APEX]
ADDRESS = '192.0.2.2'
SOURCES = {name: f'127.0.0.{i}' for i, name in enumerate(
    ('catchall', 'wildcard', 'exact', 'default', 'native-a', 'native-b'), 21)}


def primary():
    ns = 'ns.' + APEX
    records = [dict(name=name + '.', type='A', value=ADDRESS, ttl=60) for name in [ns, *HOSTS]]
    return dict(origin=APEX + '.', serial=1, primary=ns + '.', records=records)


def check_local(exchange, expected):
    wire = bytes.fromhex(exchange['response_hex'])
    require(struct.unpack_from('!5H', wire, 2) == (0x8580, 1, 1, 0, 1)
            and wire[12:].startswith(question(expected)), 'wrong local flags, counts or question')
    answers, authority, extra = sections(wire, answer_owner=expected['name'])
    require(answers == [(1, 60, socket.inet_aton(ADDRESS))] and not authority
            and extra == [(41, 0, b'')], 'wrong local RRset or EDNS')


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
                        changed = actual.copy()
                        changed[1], changed[2] = changed[2], changed[1]
                        try:
                            check_routes(changed, expected)
                        except ValueError:
                            pass
                        else:
                            raise ValueError('accepted swapped peer attribution with identical data')
                    print('S05-FORWARD-001 S06', mode, 'first rule', order[0]['domains'][0], actual)


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_authority_forwarding.py path-to-tdnsd')
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable Linux network namespace containing only lo')
    attribution()
    encrypted(native=True)
