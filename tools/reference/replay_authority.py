"""Replay the S06 authority cases on isolated loopback and emit disposable JSONL.

python3 -B tools/reference/replay_authority.py target/debug/tdnsd

Only the wire exchanges are observable here. Never infer resolver entry counts
or cache contents from a silent peer.
"""
import json
from pathlib import Path
import select
import socket
import struct
import sys
import time

from replay_resolver_service import (OPT, channel, daemon, forwarding_zone, labels,
                                    read_name, receive, require, target)

OPT_DO = struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0)
APEX = 'lab.example.com'
HOST = 'host.' + APEX
FORWARD = 'fwd.example.com'
FIRST_ID = 41001
QUIET_MS = 100
ADDRESSES = {'default': '192.0.2.9', 'native': '192.0.2.8'}
RD = 0x0100
CASES = (
    ('S06-LOCAL-001', HOST, 1, RD),
    ('S06-LOCAL-001', HOST, 1, RD),
    ('S06-LOCAL-002', HOST, 1, RD),
    ('S06-LOCAL-002', HOST, 1, RD),
    ('S06-WILDCARD-001', 'x.wild.' + APEX, 1, RD),
    ('S06-NXDOMAIN-001', 'absent.' + APEX, 1, RD),
    ('S06-NODATA-001', HOST, 28, RD),
    ('S06-CNAME-001', 'alias.' + APEX, 1, RD),
    ('S06-SOA-001', APEX, 6, RD),
    ('S06-NS-001', APEX, 2, RD),
    ('S06-DELEG-002', 'x.child.' + APEX, 1, 0),
    ('S06-FORWARD-001', 'local.' + FORWARD, 1, RD),
    ('S06-FORWARD-002', 'miss.' + FORWARD, 1, RD),
    ('S06-FORWARD-002', 'miss.' + FORWARD, 1, RD),
    ('S06-FORWARD-003', 'outside.example.com', 1, RD),
    ('S06-SPECIAL-001', 'localhost', 1, RD),
    ('S06-SPECIAL-002', 'localhost', 28, RD),
    ('S06-SPECIAL-003', '1.0.0.127.in-addr.arpa', 12, RD),
    ('S06-SPECIAL-004', 'router.home.arpa', 1, RD),
    ('S06-SPECIAL-005', 'missing.invalid', 1, RD),
    ('S06-DS-001', APEX, 43, 0),
)


def zones():
    def record(name, kind, value):
        return dict(name=name + '.', type=kind, value=value, ttl=60)

    primary = dict(origin=APEX + '.', primary='ns.' + APEX + '.', serial=100, records=[
        record(HOST, 'A', '192.0.2.2'),
        record('*.wild.' + APEX, 'A', '192.0.2.3'),
        record('alias.' + APEX, 'CNAME', HOST + '.'),
        record('ns.' + APEX, 'A', '192.0.2.4'),
        record('child.' + APEX, 'NS', 'ns.child.' + APEX + '.'),
        record('ns.child.' + APEX, 'A', '192.0.2.5'),
    ])
    forwarder = forwarding_zone(FORWARD)
    forwarder['records'].append(record('local.' + FORWARD, 'A', '192.0.2.6'))
    return [primary, forwarder]


def query(ident, name, kind, flags, *, edns=True, dnssec_ok=False):
    header = struct.pack('!6H', ident, flags, 1, 0, 0, int(edns))
    opt = OPT_DO if dnssec_ok else OPT
    return header + labels(name) + struct.pack('!HH', kind, 1) + (opt if edns else b'')


def respond(peer, sock, expected, addresses, *, observer=None):
    wire, source = sock.recvfrom(65535)
    name, end = read_name(wire, 12)
    request_flags, reply_flags = (0, 0x8400) if peer == 'child' else (RD, 0x8180)
    require(source[0] == '127.0.0.1' and struct.unpack_from('!HH', wire, 2) == (request_flags, 1)
            and name == expected and struct.unpack_from('!HH', wire, end) == (1, 1),
            f'unexpected {peer} question')
    header = wire[:2] + struct.pack('!5H', reply_flags, 1, 1, 0, 0)
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton(addresses[peer])
    reply = header + wire[12:end + 4] + answer
    sent = sock.sendto(reply, source)
    if observer is not None:
        observer(dict(peer=peer, source=list(source), destination=list(sock.getsockname()), sent_bytes=sent,
                      query_hex=wire.hex(), response_hex=reply.hex()))
    return dict(peer=peer, query_hex=wire.hex(), response_hex=reply.hex())


def exchange(client, peers, ident, case_id, name, kind, flags, *, addresses=ADDRESSES, observer=None):
    sockets = [client, *peers]
    require(not select.select(sockets, [], [], 0)[0], f'pending packet before {ident}')
    wire = query(ident, name, kind, flags)
    client.send(wire)
    upstream = []
    while True:
        ready = select.select(sockets, [], [], 4)[0]
        require(ready, f'no reply for {ident}')
        if client in ready:
            break
        require(kind == 1 and len(upstream) < 4, f'unexpected peer work for {ident}')
        sock = ready[0]
        upstream.append(respond(peers[sock], sock, name, addresses))
    result = receive(client, wire)
    started = time.monotonic()
    require(not select.select(sockets, [], [], QUIET_MS / 1000)[0],
            f'extra peer request or reply after {ident}')
    if observer is not None:
        observer(dict(id=ident, quiet_ms=(time.monotonic() - started) * 1000))
    return dict(id=ident, case_id=case_id, upstream=upstream, **result)


def capture():
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable Linux network namespace containing only lo')
    with channel() as base, channel() as native:
        views = [dict(clients='127.0.0.1/32', default=target(base),
                      forwarders=[dict(name='blue', target=target(native))])]
        peers = {base: 'default', native: 'native'}
        # A fresh process drops the control's cached address. Keep the two
        # live peers, their routes and the client's question unchanged.
        for start, cases, active in ((0, CASES[:2], []), (2, CASES[2:], zones())):
            manifest = dict(generation=1, locally_served_zones=True, zones=active)
            with daemon(None, views=views, manifest=manifest) as (client, _):
                for ident, case in enumerate(cases, FIRST_ID + start):
                    yield exchange(client, peers, ident, *case)
            require(not select.select(list(peers), [], [], 0)[0], 'late peer request at shutdown')


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_authority.py path-to-tdnsd')
    for row in capture():
        print(json.dumps(row, separators=(',', ':')))
