"""S04-IMPACT-001/002 and S05-FORWARD-001 with native zones and application rules."""
from contextlib import ExitStack
from itertools import product
import json
from pathlib import Path
import select
import sys

from replay_authority import RD, exchange
from replay_resolver_service import channel, daemon, forwarding_zone, require, target

APEX = 'lab.example.com'
EXACT = 'x.' + APEX
NAMES = ('outside.example.com', APEX, 'y.' + APEX, EXACT)
CLIENTS = ('127.0.0.1', '127.0.0.2')
PREFIXES = ('127.0.0.0/8', '127.0.0.2/32')
ORDERS = ('wild-first', 'exact-first')
MODES = ('control', 'native', 'rerouted', 'local', 'edited')
PHASES = ('cold', 'warm')
FIRST = 44001
CASE = 'S05-FORWARD-001'
ADDRESS = '192.0.2.2'
EDIT = '192.0.2.3'
ADDRESSES = dict.fromkeys(('catchall', 'wildcard', 'exact', 'default', 'native', 'alternate', 'fallback'), ADDRESS)


def cases():
    yield 'setup', 'fallback', CLIENTS[0], 'probe.example.com', 'cold'
    yield from product(ORDERS, MODES, CLIENTS, NAMES, PHASES)


def views(targets, order):
    rules = [dict(domains=[pattern], target=targets[peer]) for pattern, peer in
             [('*', 'catchall'), ('*.' + APEX, 'wildcard'), (EXACT, 'exact')]]
    if order == 'exact-first':
        rules.reverse()
    bindings = [dict(name=name, target=targets[name]) for name in ('native', 'alternate')]
    return [dict(clients=prefix, default=targets['fallback'], forwarders=bindings,
                 rules=rules if i == 0 else [dict(domains=['*'], target=targets['default'])])
            for i, prefix in enumerate(PREFIXES)]


def zone(mode):
    if mode == 'control':
        return None
    data = forwarding_zone(APEX)
    data['forwarder'] = 'alternate' if mode == 'rerouted' else 'native'
    if mode in ('local', 'edited'):
        data['records'].append(dict(name=EXACT + '.', type='A', ttl=60,
                                    value=EDIT if mode == 'edited' else ADDRESS))
    return data


def capture():
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable network namespace containing only lo')
    with ExitStack() as stack:
        peers = {stack.enter_context(channel()): peer for peer in ADDRESSES}
        targets = {peer: target(sock) for sock, peer in peers.items()}
        with daemon(None, views=[dict(clients=PREFIXES[0], default=targets['fallback'])]) as (client, _):
            row = exchange(client, peers, FIRST - 1, CASE, 'probe.example.com', 1, RD, addresses=ADDRESSES)
            yield dict(order='setup', mode='fallback', client=client.getsockname()[0],
                       name='probe.example.com', phase='cold', **row)
        ident = FIRST
        for order, mode in product(ORDERS, MODES):
            with daemon(None, views=views(targets, order), zone=zone(mode)) as (a, addr), channel(CLIENTS[1]) as b:
                b.connect(addr)
                for client, name, phase in product((a, b), NAMES, PHASES):
                    row = exchange(client, peers, ident, CASE, name, 1, RD, addresses=ADDRESSES)
                    yield dict(order=order, mode=mode, client=client.getsockname()[0], name=name, phase=phase, **row)
                    ident += 1
            require(not select.select(list(peers), [], [], 0)[0], 'late upstream after shutdown')


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_native_routes.py path-to-tdnsd')
    for item in capture():
        print(json.dumps(item, separators=(',', ':')))
