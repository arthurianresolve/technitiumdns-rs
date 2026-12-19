"""Replay recursion permission, concurrent views and forwarding through S06 authority.

On isolated Linux loopback with Python 3 and OpenSSL run
python3 -B tools/reference/replay_authority_forwarding.py target/debug/tdnsd
For the signed UDP cases also run independent_dnssec.py with its fixture
binary and --native-forwarder. The DoT cases here test source, flags, cache
and failure handling. They do not authenticate a DNSSEC chain over DoT.
"""
import contextlib
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

from policy_report_wire import read_name
from replay_resolver_service import (OPT, channel, daemon, fixture, forwarding_zone,
                                     packet, question, quiet, receive, release,
                                     require, sections, send, target)

APEX = 'lab.example.com'
HOSTS = [APEX, 'y.' + APEX, 'x.' + APEX]
ADDRESS = '192.0.2.2'
SOURCES = {name: f'127.0.0.{i}' for i, name in enumerate(
    ('catchall', 'wildcard', 'exact', 'default', 'native-a', 'native-b'), 21)}


def check_recursive_query(data, validate, *, tls=False):
    opt = sections(data)[2]
    cd = bool(data[3] & 16)
    require(cd is validate and len(opt) == 1 and opt[0][:2] == (41, 0x8000),
            f'recursive query flags changed: tls={tls}, validate={validate}, cd={cd}, '
            f'additional={[(kind, flags, len(body)) for kind, flags, body in opt]}')
    # The UDP fixture requires an empty OPT. The encrypted transport may pad
    # queries. Only accept one complete zero-filled EDNS Padding option.
    body = opt[0][2]
    if tls and body:
        require(len(body) >= 4 and struct.unpack_from('!HH', body) == (12, len(body) - 4)
                and not any(body[4:]), f'unexpected DoT option header {body[:4].hex()} size {len(body)}')
        print('DoT peer padding bytes', len(body) - 4, 'DO=1 CD=', int(cd))
    else:
        require(not body, 'unexpected recursive UDP options')


def check_fallback(client, base):
    outside = 'outside.example.com'
    control = send(client, outside, 116)
    release(base, hold(base, outside), '192.0.2.4', 60)
    packet(receive(client, control),
           dict(name=outside, address='192.0.2.4', ttl=60, udp_limit=1232), 116, 0)


def hold(peer, expected, source='127.0.0.1'):
    data, remote = peer.recvfrom(4096)
    name, end = read_name(data, 12)
    _, flags, questions, answers, authorities, additionals = struct.unpack_from('!6H', data)
    require(remote[0] == source and name.lower() == expected and flags == 0x100
            and (questions, answers, authorities, additionals) == (1, 0, 0, 1)
            and data[end:end + 4] == b'\0\1\0\1',
            f'unexpected question, flags or source for {expected}')
    check_recursive_query(data, False)
    return data[:2], data[12:end + 4], remote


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


def encrypted_forwarder(*, native=True):
    # Keep the native DoT matrix independent of the historical DO=0 helper.
    with tempfile.TemporaryDirectory() as folder, socket.socket() as listener, channel() as base:
        folder = Path(folder)
        private, cert, ca, key, req, ext = (folder / name for name in
                                       ('server.key', 'server.crt', 'ca.crt', 'ca.key',
                                        'server.csr', 'extension'))
        ext.write_text('subjectAltName=DNS:resolver.example\nbasicConstraints=CA:FALSE\n'
                       'extendedKeyUsage=serverAuth\n')

        def openssl(*args):
            subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE)

        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=Test CA', '-keyout', key, '-out', ca)
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=resolver.example',
                '-keyout', private, '-out', req)
        openssl('x509', '-req', '-in', req, '-CA', ca, '-CAkey', key, '-CAcreateserial',
                '-days', '1', '-extfile', ext, '-out', cert)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, private)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(4)
        environment = dict(os.environ, SSL_CERT_FILE=str(ca), SSL_CERT_DIR=str(folder))

        for validate in (False, True):
            for tls_name in ('resolver.example', 'mismatch.example'):
                secure = dict(target(listener, '127.0.0.29'), mode='tls',
                              tls_name=tls_name, validate=validate)
                name = 'secure.example.com'
                rule = dict(domains=[name], target=target(base) if native else secure)
                view = dict(clients='127.0.0.1/32', default=target(base),
                            rules=[dict(domains=['*.example.com'], target=target(base)), rule])
                if native:
                    view['forwarders'] = [dict(name='blue', target=secure)]
                with daemon(base, views=[view], environment=environment,
                            zone=forwarding_zone(name) if native else None) as (client, _):
                    if native:
                        check_fallback(client, base)
                    wire = send(client, name, 117)
                    conn, remote = listener.accept()
                    require(remote[0] == '127.0.0.29', 'encrypted route source changed')
                    with conn:
                        conn.settimeout(4)
                        try:
                            tls = context.wrap_socket(conn, server_side=True)
                        except ssl.SSLError as error:
                            require(tls_name == 'mismatch.example' and
                                    ('ALERT' in str(error) or isinstance(error, ssl.SSLEOFError)),
                                    f'unexpected TLS failure {tls_name}, validation={validate}: {error}')
                        else:
                            require(tls_name == 'resolver.example', 'TLS accepted wrong hostname')
                            with tls:
                                def read(count):
                                    data = b''
                                    while len(data) < count:
                                        part = tls.recv(count - len(data))
                                        require(part, 'unexpected TLS EOF')
                                        data += part
                                    return data

                                size, = struct.unpack('!H', read(2))
                                data = read(size)
                                actual, pos = read_name(data, 12)
                                require(actual.lower() == name and
                                        data[pos:pos + 4] == b'\0\1\0\1',
                                        'wrong DoT question')
                                check_recursive_query(data, validate, tls=True)
                                answer = (b'' if validate else b'\xc0\x0c' +
                                          struct.pack('!HHIH', 1, 1, 60, 4) + b'\xc0\0\2\4')
                                result = data[:2] + struct.pack('!5H',
                                    0x8182 if validate else 0x8180, 1, bool(answer), 0, 1)
                                result += data[12:pos + 4] + answer + OPT
                                tls.sendall(struct.pack('!H', len(result)) + result)
                                if not validate:
                                    expected = dict(name=name, address='192.0.2.4', ttl=60,
                                                    udp_limit=1232)
                                    packet(receive(client, wire), expected, 117, 0)
                                    packet(receive(client, send(client, name, 118)),
                                           expected, 118, 0)
                                    require(not tls.pending(), 'unexpected warm query over TLS')
                                    quiet(tls)
                    if validate or tls_name == 'mismatch.example':
                        failed = bytes.fromhex(receive(client, wire)['response_hex'])
                        require(failed[3] & 15 == 2 and not sections(failed)[0],
                                'encrypted failure was accepted')
                    quiet(base)
                    quiet(listener)
    print('Q033 S06 native' if native else 'Q033 S05 application',
          'matched encrypted route, peer source, CD/DO, warm reply, '
          'name mismatch and no UDP fallback.')


if __name__ == '__main__':
    require(len(sys.argv) == 2, 'usage: replay_authority_forwarding.py path-to-tdnsd')
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    require([line.split(':', 1)[0].strip() for line in interfaces] == ['lo'],
            'use a disposable Linux network namespace containing only lo')
    recursion()
    concurrent_views()
    attribution()
    encrypted_forwarder()
