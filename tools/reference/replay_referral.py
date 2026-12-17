"""S06-REFERRAL-001. Observe authority, delegation and native forwarding separately."""
from itertools import product
import json
from pathlib import Path
import select
import socket
import sys

from compare_authority import response
from replay_authority import ADDRESSES, APEX, FORWARD, HOST, RD, exchange, query, respond
from replay_resolver_service import channel, daemon, forwarding_zone, receive, require, target

PEERS = dict(ADDRESSES, child='192.0.2.7')
FIRST = 46001
CASE = 'S06-REFERRAL-001'
CLIENTS = ('127.0.0.1', '127.0.0.2')
CUT = 'child.' + APEX
GLUE = 'ns.' + CUT
CHILD = 'x.' + CUT
CHILD_IP = '127.0.0.19'
OUTSIDE = 'outside.example.com'
FWD = 'miss.' + FORWARD
NAMES = (HOST, OUTSIDE, CHILD, FWD)


def cases():
    return product(CLIENTS, (False, True), NAMES, ('cold', 'repeat'))


def capture(*, bound):
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable network namespace containing only lo')
    primary = dict(origin=APEX + '.', primary='ns.' + APEX + '.', serial=1, records=[
        dict(name=HOST + '.', type='A', value='192.0.2.2', ttl=60),
        dict(name=CUT + '.', type='NS', value=GLUE + '.', ttl=60),
        dict(name=GLUE + '.', type='A', value=CHILD_IP, ttl=60),
    ])
    manifest = dict(generation=1, zones=[primary, forwarding_zone(FORWARD)])
    with channel() as base, channel() as native, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as child:
        child.bind((CHILD_IP, 53))
        child.settimeout(4)
        # Verify that a real child query would be observable at the glue address.
        with channel() as probe:
            wire = query(FIRST - 1, CHILD, 1, 0)
            probe.connect(child.getsockname())
            probe.send(wire)
            event = respond('child', child, CHILD, PEERS)
            observed = receive(probe, wire)
            require(observed == {k: event[k] for k in observed} and response(observed, CHILD, 1, 0) ==
                    ['8400', [f'{CHILD}. 60 IN A {PEERS["child"]}'], [], []], 'failed child control')
        views = [dict(clients=CLIENTS[0] + '/32', default=target(base),
                      forwarders=[dict(name='blue', target=target(native))])]
        if bound:
            views[0]['delegations'] = [dict(zone=CUT + '.', address=CHILD_IP + ':53', validate=False)]
        peers = {base: 'default', native: 'native', child: 'child'}
        ident = FIRST
        for ip, rd in product(CLIENTS, (False, True)):
            with daemon(None, views=views, manifest=manifest) as (_, addr), channel(ip) as client:
                client.connect(addr)
                for name, phase in product(NAMES, ('cold', 'repeat')):
                    item = exchange(client, peers, ident, CASE, name, 1, RD if rd else 0, addresses=PEERS)
                    yield dict(bound=bound, client=ip, rd=rd, name=name, phase=phase, **item)
                    ident += 1
            require(not select.select(list(peers), [], [], 0)[0], 'late upstream after shutdown')


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_referral.py path-to-tdnsd')
    # Keep the parent and child glue identical across the two view configurations.
    for bound in (False, True):
        for item in capture(bound=bound):
            print(json.dumps(item, separators=(',', ':')))
