"""Exercise the actual Rust daemon with private, loopback-only peers and reviewed replies."""
import contextlib
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from compare_resolver_sharing import packet, question
from compare_resolver_stale import packets, check_record
from policy_report_wire import read_name, sections

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05'
OPT = struct.pack('!BHHIH', 0, 41, 1232, 0, 0)


def fixture(name):
    return tuple(json.loads((FOLDER / f'resolver-{name}-{kind}.json').read_bytes())
                 for kind in ('inputs', 'reference'))


def labels(name):
    return question({'name': name})[:-4]


def quiet(sock, duration=0.05):
    require(not select.select([sock], [], [], duration)[0], 'unexpected response or peer traffic')


def channel(ip='127.0.0.1'):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, 0))
    sock.settimeout(4)
    return sock


def target(peer, source='127.0.0.1'):
    ip, port = peer.getsockname()
    return dict(mode='udp', address=f'{ip}:{port}', validate=False, source=source)


@contextlib.contextmanager
def daemon(peer, views=None, **limits):
    if views is None:
        views = [dict(clients='127.0.0.1/32', default=target(peer))]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / 'resolver.json'
        path.write_text(json.dumps(dict(views=views, limits=limits)))
        cmd = [sys.argv[1], '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--resolver-config', str(path)]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
            try:
                require(proc.stdout.readline().startswith('admin listening on '), 'no admin readiness')
                line = proc.stdout.readline()
                require(line.startswith('DNS listening on 127.0.0.1:'), 'no DNS readiness')
                addr = ('127.0.0.1', int(line.rsplit(':', 1)[1]))
                with channel() as client:
                    client.connect(addr)
                    yield client, addr
            finally:
                proc.terminate()
                try:
                    proc.wait(4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        require(proc.returncode == 0, 'daemon shutdown failed')


def send(client, name, ident, flags=0x100):
    wire = struct.pack('!6H', ident, flags, 1, 0, 0, 1) + question(dict(name=name)) + OPT
    if client.type == socket.SOCK_STREAM:
        client.sendall(struct.pack('!H', len(wire)) + wire)
    else:
        client.send(wire)
    return wire


def receive(client, query):
    if client.type == socket.SOCK_STREAM:
        size, = struct.unpack('!H', client.recv(2, socket.MSG_WAITALL))
        reply = client.recv(size, socket.MSG_WAITALL)
    else:
        reply = client.recv(4096)
    require(reply[:2] == query[:2], 'uncorrelated daemon response')
    return dict(query_hex=query.hex(), response_hex=reply.hex())


def hold(peer, expected, source='127.0.0.1'):
    data, remote = peer.recvfrom(4096)
    name, end = read_name(data, 12)
    _, flags, qd, an, ns, ar = struct.unpack_from('!6H', data)
    require(remote[0] == source and name.lower() == expected and flags == 0x100 and
            (qd, an, ns, ar) == (1, 0, 0, 1) and data[end:end + 4] == b'\0\1\0\1',
            f'unexpected question, flags or source for {expected}')
    require(sections(data)[2] == [(41, 0, b'')], 'unrequested EDNS option or DO bit')
    return data[:2], data[12:end + 4], remote


def release(peer, request, address, ttl, kind='positive', zone=None, serial=1):
    ident, q, remote = request
    status = dict(positive=0, servfail=2, nxdomain=3, nodata=0)[kind]
    answer = authority = b''
    if kind == 'positive':
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4) + ipaddress.ip_address(address).packed
    elif kind != 'servfail':
        body = labels('ns.' + zone) + labels('hostmaster.' + zone) + struct.pack('!5I', serial, 60, 60, 600, ttl)
        authority = labels(zone) + struct.pack('!HHIH', 6, 1, ttl, len(body)) + body
    header = ident + struct.pack('!5H', 0x8180 | status, 1, bool(answer), bool(authority), 1)
    peer.sendto(header + q + answer + authority + OPT, remote)


def match(client, query, spec, expected):
    actual = packet(receive(client, query), spec, expected['id'], expected['rcode'])
    check_record(actual, expected, spec['name'])


def admission():
    spec, report = fixture('admission')
    name, ident = spec['name'], spec['first_id']
    prime, first, second, warm, retry = report['trial']['replies']
    active = dict(spec, name='active.' + name)
    other = dict(spec, name='other.' + name)
    with channel() as peer, daemon(peer, workers=1, queue=0, waiters=2) as (a, addr), \
            socket.create_connection(addr, timeout=4) as b, channel() as observer:
        observer.connect(addr)
        q = send(a, name, ident)
        release(peer, hold(peer, name), spec['address'], spec['ttl'])
        match(a, q, spec, prime)
        lead = send(a, active['name'], ident + 1)
        blocked = hold(peer, active['name'])
        joined = send(b, active['name'], ident + 2)
        match(observer, send(observer, name, ident + 3), spec, warm)
        send(observer, other['name'], ident + 4)
        quiet(observer)
        quiet(peer)
        quiet(b)
        release(peer, blocked, spec['address'], spec['ttl'])
        match(a, lead, active, first)
        match(b, joined, active, second)
        q = send(observer, other['name'], ident + 5)
        release(peer, hold(peer, other['name']), spec['address'], spec['ttl'])
        match(observer, q, other, retry)
        quiet(peer)
    print('S05-ADMISSION-001/002 matched drop, warm hit, UDP/TCP join, IDs and retry with zero queue.')


def sharing():
    spec, report = fixture('sharing')
    row, = report['trials']
    name, ident = spec['name'], spec['first_id']
    with channel() as peer, daemon(peer, client_ms=spec['client_timeout_ms'],
                                  worker_ms=spec['forwarder_timeout_ms']) as (a, addr), channel() as b:
        b.connect(addr)
        lead = send(a, name, ident)
        held = hold(peer, name)
        time.sleep(spec['join_delay_ms'] / 1000)
        joined = send(b, name, ident + 1)
        match(a, lead, spec, row['first'])
        quiet(b)
        quiet(peer)
        release(peer, held, spec['address'], spec['ttl'])
        match(b, joined, spec, row['second'])
        match(a, send(a, name, ident + 2), spec, row['warm'])
        quiet(peer)
    print('S05-SHARING-001 matched first deadline, later caller and warm hit.')


def stale():
    spec, report = fixture('stale')
    name = spec['name']
    for case, row in zip(spec['scenarios'], report['trials'], strict=True):
        window = spec['short_stale_window' if case.get('short_window') else 'stale_window']
        with channel() as peer, daemon(peer, stale_secs=window, stale_wait_ms=spec['refresh_wait_ms']) as (client, _):
            def check(query, phase):
                actual = packets(receive(client, query), row[phase]['id'], spec)
                require(actual == row[phase], f"{case['name']} {phase} differs: {actual} expected {row[phase]}")
            if row['prime']:
                query = send(client, name, row['prime']['id'])
                release(peer, hold(peer, name), spec['old_address'], spec['prime_ttl'],
                        case['prime'], spec['negative_zone'])
                check(query, 'prime')
                time.sleep(spec['prime_ttl'] + 0.1 + (window if case.get('short_window') else 0))
            query = send(client, name, row['first']['id'])
            held = hold(peer, name)
            if row['reply_before_release']:
                check(query, 'first')
            elif case['release'] == 'after_wait':
                quiet(client, spec['refresh_wait_ms'] / 1000 + 0.05)
            release(peer, held, spec['new_address'], spec['refresh_ttl'], case['refresh'], spec['negative_zone'], 2)
            if not row['reply_before_release']:
                check(query, 'first')
            else:
                quiet(peer)
            check(send(client, name, row['next']['id']), 'next')
            quiet(peer)
        print(row['case'], case['name'], 'matched first and next replies, SOA, TTL, EDE and peer requests.')


def views():
    spec, _ = fixture('admission')
    name = 'host.lab.example.com'
    with channel() as base, channel() as conditional, channel() as second:
        rules = [dict(domains=['*.example.com'], target=target(conditional, '127.0.0.23')),
                 dict(domains=[name], target=target(second, '127.0.0.24'))]
        for order in (rules, rules[::-1]):
            routes = [dict(clients='127.0.0.0/30', default=target(base), rules=order),
                      dict(clients='127.0.0.2/32', default=target(base, '127.0.0.22'))]
            with daemon(base, views=routes) as (a, addr), channel('127.0.0.2') as b, channel('127.0.0.5') as denied:
                b.connect(addr)
                denied.connect(addr)
                for client, flags in ((a, 0), (denied, 0x100)):
                    wire = bytes.fromhex(receive(client, send(client, name, 41, flags))['response_hex'])
                    require(wire[3] & 15 == 5, 'policy or RD refusal missing')
                for peer in (base, conditional, second):
                    quiet(peer)
                for client, peer, label, source, value in (
                    (a, second, name, '127.0.0.24', '192.0.2.3'),
                    (b, base, name, '127.0.0.22', '192.0.2.1'),
                    (a, conditional, 'test.example.com', '127.0.0.23', '192.0.2.2'),
                ):
                    cold = send(client, label, 42)
                    held = hold(peer, label, source)
                    release(peer, held, value, 60)
                    for ident in (42, 43):
                        query = cold if ident == 42 else send(client, label, ident)
                        packet(receive(client, query), dict(spec, name=label, address=value), ident, 0)
                for peer in (base, conditional, second):
                    quiet(peer)
    print('Q009/Q010/Q031/Q033 UDP matched refusals, reversed exact and wildcard rules, source and view-specific cache.')


def prefetch():
    spec, report = fixture('prefetch')
    row = report['trial']['replies']
    with channel() as peer, daemon(peer, prefetch_trigger=spec['ttl'], prefetch_eligibility=spec['ttl']) as (a, addr), channel() as b:
        b.connect(addr)
        q = send(a, spec['name'], row['prime']['id'])
        release(peer, hold(peer, spec['name']), spec['address'], spec['ttl'])
        match(a, q, spec, row['prime'])
        match(a, send(a, spec['name'], row['trigger']['id']), spec, row['trigger'])
        held = hold(peer, spec['name'])
        match(b, send(b, spec['name'], row['pending']['id']), spec, row['pending'])
        quiet(peer)
        release(peer, held, spec['replacement'], spec['replacement_ttl'])
        quiet(peer)
        match(a, send(a, spec['name'], row['replacement']['id']),
              dict(spec, address=spec['replacement'], ttl=spec['replacement_ttl']), row['replacement'])
        quiet(peer)
    print('S05-PREFETCH-001 matched eligible trigger, pending answer and replacement.')


if __name__ == '__main__':
    admission()
    sharing()
    prefetch()
    views()
    stale()
