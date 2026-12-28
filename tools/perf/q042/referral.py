"""Q027 / S05-STALE-002. Separate an NS-only refresh from a disjoint ECS hit."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time

from diagnostic import channel, process, require, sha
from policy_report_wire import record_sections
from replay_native_stale_referral import original, wire_packets
from replay_resolver_service import daemon, quiet, target


def require_loopback():
    """Check the namespace after CI enables loopback and drops privileges."""
    parent = os.environ.get('TDNS_STALE_PARENT_NETNS')
    require(parent and parent.startswith('net:[') and os.readlink('/proc/self/ns/net') != parent,
            'distinct network namespace required')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show']))
    require(len(links) == 1 and links[0]['ifname'] == 'lo' and 'UP' in links[0]['flags'],
            'only active loopback is permitted')
    for family in ('-4', '-6'):
        require(json.loads(subprocess.check_output(['ip', '-j', family, 'route', 'show'])) == [],
                'unexpected network route')


def scope(wire, subnet, response=False):
    option = struct.pack('!HHHBB3B', 8, 7, 1, 24, 24 if response else 0, 198, 51, subnet)
    return wire[:-2] + struct.pack('!H', len(option)) + option


def exchange(client, peer, spec, ident, subnet, answer, *, hold_until_reply=False):
    request = scope(wire_packets(spec)['query'](ident), subnet)
    client.send(request)
    attempts = 0
    while True:
        ready = select.select([peer, client], [], [], 3)[0]
        require(ready, 'ECS referral reply timed out')
        if peer in ready:
            query, remote = peer.recvfrom(4096)
            require(not attempts and answer and remote[0] == '127.0.0.1', 'unexpected peer work')
            expected = query[:2] + request[2:]
            require(query in (expected, expected[:-17] + b'\x00\x00\x80\x00' + expected[-13:]),
                    f'changed peer query {query.hex()}')
            response = scope(answer(int.from_bytes(query[:2], 'big')), subnet, True)
            if not hold_until_reply:
                peer.sendto(response, remote)
            attempts += 1
        if client in ready:
            reply = client.recv(4096)
            break
    require(attempts == int(answer is not None), 'missing peer query')
    if hold_until_reply:
        require(attempts == 1, 'no held refresh')
        peer.sendto(response, remote)
    quiet(peer)
    quiet(client)
    require(reply[:2] == request[:2] and reply[2:6] == b'\x81\x80\x00\x01'
            and reply[12:len(request)-22] == request[12:-22], 'client query changed')
    answers, auth, opt = record_sections(reply)
    require(len(answers) <= 1 and not auth and len(opt) == 1 and opt[0].kind == 41,
            'unexpected sections')
    options = opt[0].data
    codes = []
    while options:
        require(len(options) >= 4, 'short option header')
        code, size = struct.unpack_from('!HH', options)
        data = options[4:4+size]
        require(len(data) == size, 'short option')
        if code == 8:
            require(data[:3] == b'\x00\x01\x18' and data[4:] == bytes([198, 51, subnet]),
                    'wrong ECS client')
            codes.append(['ecs', data[3]])
        elif code == 15:
            require(size >= 2, 'missing EDE code')
            codes.append(['ede', int.from_bytes(data[:2], 'big')])
        else:
            raise ValueError('unexpected EDNS option')
        options = options[4+size:]
    if answers:
        rr, = answers
        require((rr.owner, rr.kind, rr.dns_class) == (spec['name'], 1, 1), 'wrong A record')
    return dict(subnet=subnet, peer=attempts, address=socket.inet_ntoa(rr.data) if answers else None,
                ttl=rr.ttl if answers else None, options=sorted(codes))


def trial(binary, actor, ttl):
    spec, _ = original()
    packets = wire_packets(spec)
    disjoint = wire_packets(dict(spec, old_address='192.0.2.2', prime_ttl=60))
    fresh = wire_packets(dict(spec, old_address='192.0.2.9', prime_ttl=60))
    with ExitStack() as stack:
        peer = stack.enter_context(channel())
        if actor == 'technitium':
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            _, address = stack.enter_context(process(actor, binary, folder, peer,
                                                    os.environ['TDNS_STALE_PARENT_NETNS'], 'referral'))
            client = stack.enter_context(channel())
            client.connect(address)
        else:
            view = dict(clients='127.0.0.0/8', default=dict(target(peer), ecs=True))
            client, address = stack.enter_context(daemon(peer, views=[view], binary=binary, stale_secs=20,
                stale_reply_ttl=ttl, stale_wait_ms=600, stale_retry_secs=10, worker_ms=1000))
        rows = []
        def ask(subnet, answer=None):
            rows.append(exchange(client, peer, spec, spec['first_id'] + len(rows), subnet, answer))
        ask(100, packets['prime'])
        ask(101, disjoint['prime'])
        time.sleep(1.1)
        ask(100, packets['referral'])
        ask(101)
        ask(100)
        downstream = []
        if actor == 'stock':
            forwarding = dict(target(peer), address=f'{address[0]}:{address[1]}', ecs=True)
            leaf, _ = stack.enter_context(daemon(peer, binary=binary, views=[
                dict(clients='127.0.0.0/8', default=forwarding)]))
            downstream.append(exchange(leaf, peer, spec, 20011, 100, None))
            time.sleep(10.1)
            ask(100, fresh['prime'])
            ask(100)
            ask(101)
            downstream.append(exchange(leaf, peer, spec, 20012, 100, None))
    result = dict(actor=actor, configured_ttl=ttl, rows=rows, downstream=downstream)
    validate(result, actor, ttl)
    return result


def validate(result, actor, ttl):
    """Check the reviewed original observation separately from the intended Rust policy."""
    require(result['actor'] == actor and type(result['configured_ttl']) is int and result['configured_ttl'] == ttl, 'wrong ECS profile')
    original_server = actor == 'technitium'
    old, other, fresh = '192.0.2.1', '192.0.2.2', '192.0.2.9'
    ecs = [['ecs', 24]]
    stale = ecs + [['ede', 3]]
    retained = (None, None, ecs) if original_server else (old, ttl, stale)
    expected = [(100, 1, old, 1, ecs), (101, 1, other, 60, ecs),
                (100, 1, *retained), (101, 0, other, (55, 60), ecs), (100, 0, *retained)]
    if not original_server:
        expected += [(100, 1, fresh, 60, ecs), (100, 0, fresh, (59, 60), ecs),
                     (101, 0, other, (40, 50), ecs)]
    downstream = []
    if not original_server:
        downstream = [(100, 0, old, ttl, stale),
                      (100, 0, fresh, (59, 60), ecs) if ttl <= 10 else
                      (100, 0, old, (ttl - 15, ttl - 10), ecs)]
    for name, sequence in [('rows', expected), ('downstream', downstream)]:
        require(len(result[name]) == len(sequence), f'{name} schedule differs')
        for row, (subnet, peer, address, lifetime, options) in zip(result[name], sequence):
            actual = row['ttl']
            if isinstance(lifetime, tuple):
                require(type(actual) is int and lifetime[0] <= actual <= lifetime[1], 'TTL out of range')
                lifetime = actual
            expected_row = dict(subnet=subnet, peer=peer, address=address, ttl=lifetime, options=options)
            require(json.dumps(row, sort_keys=True) == json.dumps(expected_row, sort_keys=True),
                    f'{name} changed: {row}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('original', type=Path, nargs='?')
    args = parser.parse_args()
    require_loopback()
    profiles = [('stock', args.stock, ttl) for ttl in (30, 0, 7, 86400)]
    if args.original:
        profiles.insert(0, ('technitium', args.original, 30))
    for actor, binary, ttl in profiles:
        row = trial(binary.resolve(), actor, ttl)
        print(json.dumps(dict(row, binary=sha(binary))), flush=True)
