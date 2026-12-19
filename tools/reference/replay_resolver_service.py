"""Exercise the actual Rust daemon with private, loopback-only peers and reviewed replies."""
import contextlib
import hashlib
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
    stem = 'resolver-service-admission' if name == 'admission' else f'resolver-{name}'
    inputs = (FOLDER / f'{stem}-inputs.json').read_bytes()
    report = json.loads((FOLDER / f'{stem}-reference.json').read_bytes())
    require(hashlib.sha256(inputs).hexdigest() == report['input_sha256'],
            f'{stem} reference input digest differs')
    return json.loads(inputs), report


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


def forwarding_zone(origin):
    return dict(origin=origin + '.', serial=1, forwarder='blue', records=[])


@contextlib.contextmanager
def daemon(peer, views=None, environment=None, processes=None, zone=None, manifest=None, **limits):
    if views is None:
        views = [dict(clients='127.0.0.1/32', default=target(peer))]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / 'resolver.json'
        path.write_text(json.dumps(dict(views=views, limits=limits)))
        cmd = [sys.argv[1], '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--resolver-config', str(path)]
        if zone is not None:
            require(manifest is None, 'duplicate authority configuration')
            manifest = dict(generation=1, zones=[zone])
        if manifest is not None:
            candidate = Path(folder) / 'candidate.json'
            candidate.write_text(json.dumps(manifest))
            cmd.extend(['--authority-config', str(candidate)])
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, env=environment) as proc:
            try:
                require(proc.stdout.readline().startswith('admin listening on '), 'no admin readiness')
                line = proc.stdout.readline()
                require(line.startswith('DNS listening on 127.0.0.1:'), 'no DNS readiness')
                addr = ('127.0.0.1', int(line.rsplit(':', 1)[1]))
                with channel() as client:
                    client.connect(addr)
                    if processes is not None:
                        processes.append(proc)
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


def check_recursive_query(data, validate, dnssec_ok=True):
    # Shared recursive entries retain signatures even for a DO-clear client.
    # DO is always sent upstream; CD only applies when validation is enabled.
    expected_do = 0x8000 if dnssec_ok else 0
    require(bool(data[3] & 16) is validate and sections(data)[2] == [(41, expected_do, b'')],
            'recursive query requires DO, no EDNS options and CD matching validation')


def hold(peer, expected, source='127.0.0.1', *, dnssec_ok=True):
    data, remote = peer.recvfrom(4096)
    name, end = read_name(data, 12)
    _, flags, qd, an, ns, ar = struct.unpack_from('!6H', data)
    require(remote[0] == source and name.lower() == expected and flags == 0x100 and
            (qd, an, ns, ar) == (1, 0, 0, 1) and data[end:end + 4] == b'\0\1\0\1',
            f'unexpected question, flags or source for {expected}')
    check_recursive_query(data, False, dnssec_ok)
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


def check_fallback(client, peer, *, dnssec_ok=False):
    """Prove the competing UDP route works before testing its silence."""
    other = 'outside.example.com'
    control = send(client, other, 116)
    release(peer, hold(peer, other, dnssec_ok=dnssec_ok), '192.0.2.4', 60)
    packet(receive(client, control), dict(name=other, address='192.0.2.4', ttl=60, udp_limit=1232), 116, 0)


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


def attribution():
    spec, _ = fixture('admission')
    with channel() as base, channel() as wildcard, channel() as exact, channel() as alternate:
        rules = [dict(domains=[pattern], target=target(peer)) for pattern, peer in
                 [('*', base), ('*.lab.example.com', wildcard), ('x.lab.example.com', exact)]]
        for order in (rules, rules[::-1]):
            views = [dict(clients='127.0.0.1/32', default=target(alternate), rules=order),
                     dict(clients='127.0.0.2/32', default=target(alternate))]
            with daemon(base, views=views) as (a, addr), channel('127.0.0.2') as b:
                b.connect(addr)
                for client, peer, label in ((a, base, 'lab.example.com'), (a, wildcard, 'y.lab.example.com'),
                                            (a, exact, 'x.lab.example.com'), (b, alternate, 'x.lab.example.com')):
                    q = send(client, label, 41001)
                    release(peer, hold(peer, label), spec['address'], spec['ttl'])
                    for ident, wire in ((41001, q), (41002, send(client, label, 41002))):
                        packet(receive(client, wire), dict(spec, name=label), ident, 0)
                for peer in (base, wildcard, exact, alternate):
                    quiet(peer)
    print('S05-FORWARD-001 apex, wildcard, exact and alternate view selected distinct peers with equal data.')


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


def source_changes(context, environment, sync):
    # The privileged namespace supervisor changes only the two disposable
    # source addresses. The DNS peers and children stay unprivileged.
    def transition(phase):
        (sync / phase).touch()
        end = time.monotonic() + 4
        while not (sync / (phase + '.done')).exists():
            require(time.monotonic() < end, f'address transition {phase} timed out')
            time.sleep(0.01)

    def read(stream, size):
        data = bytearray()
        while len(data) < size:
            part = stream.recv(size - len(data))
            require(part, 'connection closed before response')
            data.extend(part)
        return bytes(data)

    with contextlib.ExitStack() as stack:
        sessions = []
        for family, host, source in ((socket.AF_INET, '127.0.0.1', '192.0.2.77'),
                                     (socket.AF_INET6, '::1', '2001:db8::77')):
            for mode in ('udp', 'tcp', 'tls'):
                udp = mode == 'udp'
                peer = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
                peer.bind((host, 0))
                peer.settimeout(4)
                if not udp:
                    peer.listen()
                port = peer.getsockname()[1]
                target_addr = f'[{host}]:{port}' if family == socket.AF_INET6 else f'{host}:{port}'
                secure = dict(tls_name='resolver.example') if mode == 'tls' else {}
                route = dict(mode=mode, address=target_addr, validate=False, source=source, **secure)
                views = [dict(clients='127.0.0.1/32', default=route)]
                sessions.append((peer, views, source, mode))

        def transaction(peer, client, source, mode, ident, stream=None):
            name = f'source{ident}.example.com'
            wire = send(client, name, ident)
            if mode == 'udp':
                data, remote = peer.recvfrom(4096)
                require(remote[0] == source, 'wrong UDP source')
            else:
                if stream is None:
                    conn, remote = peer.accept()
                    require(remote[0] == source, 'wrong stream source')
                    conn.settimeout(4)
                    stream = stack.enter_context(context.wrap_socket(conn, server_side=True) if mode == 'tls' else conn)
                data = read(stream, struct.unpack('!H', read(stream, 2))[0])
                require(stream.getpeername()[0] == source, 'reused source changed')
            owner, pos = read_name(data, 12)
            require(owner.lower() == name, 'wrong source trial question')
            answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + b'\xc0\x00\x02\x04'
            result = data[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 1) + data[12:pos + 4] + answer + OPT
            if stream is None:
                peer.sendto(result, remote)
            else:
                stream.sendall(struct.pack('!H', len(result)) + result)
            packet(receive(client, wire), dict(name=name, address='192.0.2.4', ttl=60, udp_limit=1232), ident, 0)
            return stream

        active = []
        for peer, views, source, mode in sessions:
            client, _ = stack.enter_context(daemon(None, views=views, environment=environment))
            stream = transaction(peer, client, source, mode, 42001)
            if stream is not None:
                active.append((peer, client, source, mode, stream))
        for peer, client, source, mode, stream in active:
            transaction(peer, client, source, mode, 42002, stream)
            quiet(peer)
        transition('remove')
        for peer, views, source, mode in sessions:
            with daemon(None, views=views, environment=environment) as (client, _):
                wire = bytes.fromhex(receive(client, send(client, 'removed.example.com', 42003))['response_hex'])
                require(wire[3] & 15 == 2 and not sections(wire)[0], 'missing source silently changed route')
                quiet(peer)
        transition('restore')
        for peer, views, source, mode in sessions:
            with daemon(None, views=views, environment=environment) as (client, _):
                transaction(peer, client, source, mode, 42004)
        print('Q031 IPv4/IPv6 UDP, TCP and TLS fresh binds failed during removal and recovered after restoration.')
        print('Q031 four established TCP and TLS streams retained connection identity before fresh-bind removal tests.')


def encrypted(sync=None, *, native=False):
    # Test-only roots in the child process. Do not edit the OS certificate store.
    import os
    import ssl

    with tempfile.TemporaryDirectory() as folder, socket.socket() as listener, channel() as base:
        private = Path(folder) / 'server.key'
        cert = Path(folder) / 'server.crt'
        ca = Path(folder) / 'ca.crt'
        key = Path(folder) / 'ca.key'
        req = Path(folder) / 'server.csr'
        ext = Path(folder) / 'extension'
        ext.write_text('subjectAltName=DNS:resolver.example\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
        def openssl(*args):
            subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=Test CA',
                '-keyout', key, '-out', ca)
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=resolver.example',
                '-keyout', private, '-out', req)
        openssl('x509', '-req', '-in', req, '-CA', ca, '-CAkey', key, '-CAcreateserial', '-days', '1',
                '-extfile', ext, '-out', cert)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, private)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(4)
        environment = dict(os.environ, SSL_CERT_FILE=str(ca), SSL_CERT_DIR=folder)
        if sync is not None:
            return source_changes(context, environment, sync)
        for validate in (False, True):
            for tls_name in ('resolver.example', 'mismatch.example'):
                secure = dict(target(listener, '127.0.0.29'), mode='tls', tls_name=tls_name, validate=validate)
                name = 'secure.example.com'
                rules = [dict(domains=['*.example.com'], target=target(base)),
                         dict(domains=[name], target=target(base) if native else secure)]
                route = [dict(clients='127.0.0.1/32', default=target(base), rules=rules)]
                zone = None
                if native:
                    zone = forwarding_zone(name)
                    route[0]['forwarders'] = [dict(name='blue', target=secure)]
                with daemon(base, views=route, environment=environment, zone=zone) as (client, _):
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
                            # A client rejecting the leaf can close the socket before the
                            # server receives a TLS alert. The matching-name control must
                            # still succeed and the client must receive failure below.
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
                                require(actual.lower() == name and data[pos:pos + 4] == b'\0\1\0\1', 'wrong DoT question')
                                check_recursive_query(data, validate)
                                # A SERVFAIL for the validation case must not fall through to UDP.
                                answer = b'' if validate else b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + b'\xc0\x00\x02\x04'
                                result = data[:2] + struct.pack('!5H', 0x8182 if validate else 0x8180, 1, bool(answer), 0, 1)
                                result += data[12:pos + 4] + answer + OPT
                                tls.sendall(struct.pack('!H', len(result)) + result)
                                if not validate:
                                    expected = dict(name=name, address='192.0.2.4', ttl=60, udp_limit=1232)
                                    packet(receive(client, wire), expected, 117, 0)
                                    packet(receive(client, send(client, name, 118)), expected, 118, 0)
                                    require(not tls.pending(), 'unexpected warm query over TLS')
                                    if native:
                                        quiet(tls)
                    if validate or tls_name == 'mismatch.example':
                        failed = bytes.fromhex(receive(client, wire)['response_hex'])
                        require(failed[3] & 15 == 2 and not sections(failed)[0], 'encrypted failure was accepted')
                    quiet(base)
                    if native:
                        quiet(listener)
    print(('Q033 S06 native' if native else 'Q033'),
          'matched encrypted route, peer source, CD/DO, warm reply, name mismatch and no UDP fallback.')


def disconnect():
    spec, report = fixture('disconnect')
    row, = report['trials']
    name, ident = spec['name'], spec['first_id']
    with channel() as peer, daemon(peer, workers=1, waiters=1, client_ms=spec['client_timeout_ms'],
                                  worker_ms=spec['forwarder_timeout_ms']) as (a, addr):
        with socket.create_connection(addr, timeout=4) as conn:
            wire = send(conn, name, ident)
            require(len(wire) + 2 == row['tcp_query']['framed_bytes'], 'disconnect framing differs')
            held = hold(peer, name)
        quiet(peer, spec['disconnect_wait_ms'] / 1000)
        release(peer, held, spec['address'], spec['ttl'])
        quiet(peer)
        match(a, send(a, name, ident + 1), spec, row['warm'])
        quiet(peer)
    print('S05-SHARING-002 matched TCP departure, one held lookup and UDP recovery after the deadline.')


def iterative():
    spec, _ = fixture('admission')
    name = spec['name']
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as root:
        root.bind(('127.0.0.19', 53))
        root.settimeout(4)
        mode = dict(mode='iterative', roots=['127.0.0.19'], validate=False, source='127.0.0.21')
        routes = [dict(clients='127.0.0.1/32', default=mode)]
        with daemon(root, views=routes) as (client, _):
            wire = send(client, name, 24500)
            for expected, kind in [('com', 2), ('example.com', 2), (name, 2), (name, 1)]:
                data, peer = root.recvfrom(4096)
                owner, offset = read_name(data, 12)
                require(peer[0] == '127.0.0.21' and owner.lower() == expected and not data[2] & 1 and
                        struct.unpack_from('!HH', data, offset) == (kind, 1),
                        f'wrong iterative peer or query {peer} {owner} {kind}')
                q = data[12:offset + 4]
                if kind == 2:
                    body = labels('ns') + labels('hostmaster') + struct.pack('!5I', 1, 60, 60, 600, 60)
                    record = b'\0' + struct.pack('!HHIH', 6, 1, 60, len(body)) + body
                else:
                    record = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + ipaddress.ip_address(spec['address']).packed
                root.sendto(data[:2] + struct.pack('!5H', 0x8400, 1, kind == 1, kind == 2, 1) + q + record + OPT, peer)
            packet(receive(client, wire), spec, 24500, 0)
            packet(receive(client, send(client, name, 24501)), spec, 24501, 0)
            quiet(root)
    print('Q031 daemon iterative backend matched three minimized NS questions, terminal A, source and warm hit.')


def pressure():
    """Sample the isolated child's RSS, never the CI runner or the parent process."""
    spec, _ = fixture('admission')
    samples = []
    processes = []
    with channel() as peer, daemon(peer, workers=1, queue=0, waiters=2, entries=16,
                                  processes=processes) as (client, addr), channel() as other:
        other.connect(addr)
        status = Path('/proc') / str(processes[0].pid) / 'status'

        def sample():
            values = {line.split(':')[0]: int(line.split()[1]) for line in status.read_text().splitlines()
                      if line.startswith(('VmRSS:', 'VmHWM:'))}
            require(0 < values['VmRSS'] <= values['VmHWM'], 'missing child memory accounting')
            samples.append((values['VmRSS'], values['VmHWM']))

        def complete(label, ident):
            query = send(client, label, ident)
            release(peer, hold(peer, label), spec['address'], spec['ttl'])
            packet(receive(client, query), dict(spec, name=label), ident, 0)

        complete('baseline.' + spec['name'], 30000)
        sample()
        latencies = []
        for batch in range(16):
            for i in range(128):
                ident = 30001 + batch * 128 + i
                start = time.monotonic_ns()
                complete(f'n{ident}.' + spec['name'], ident)
                latencies.append(time.monotonic_ns() - start)
            sample()
        # The first entry must have been evicted, even though its TTL is still live.
        complete('baseline.' + spec['name'], 33000)
        for i in range(8):
            label = f'held{i}.' + spec['name']
            q = send(client, label, 34000 + i)
            held = hold(peer, label)
            for j in range(32):
                send(other, f'excess{j}.' + spec['name'], 34100 + j)
            quiet(other)
            quiet(peer)
            sample()
            release(peer, held, spec['address'], spec['ttl'])
            packet(receive(client, q), dict(spec, name=label), 34000 + i, 0)
            quiet(other)
        start = time.monotonic_ns()
        complete('recovered.' + spec['name'], 35000)
        recovery = time.monotonic_ns() - start
        quiet(peer)
        sample()
        print('Q025 2048 cold lookups, 256 excess requests, 8 held workers in sequence,',
              'p99_us', sorted(latencies)[2027] // 1000, 'recovery_us', recovery // 1000,
              'baseline/end/peak_KiB', samples[0][0], samples[-1][0], max(x[1] for x in samples))


def overlap():
    spec, _ = fixture('admission')
    name = spec['name']
    with channel() as left, channel() as right:
        routes = [dict(clients='127.0.0.1/32', default=target(left)),
                  dict(clients='127.0.0.2/32', default=target(right, '127.0.0.22'))]
        for reverse in (False, True):
            with daemon(left, views=routes) as (a, addr), channel('127.0.0.2') as b:
                b.connect(addr)
                for i, value in enumerate((spec['address'], '192.0.2.3')):
                    label = f'view{i}.' + name
                    clients = [(a, left, '127.0.0.1', spec['address']), (b, right, '127.0.0.22', value)]
                    pending = []
                    for j, (client, peer, source, answer) in enumerate(clients[::-1] if reverse else clients):
                        query = send(client, label, 35100 + j)
                        pending.append((client, peer, hold(peer, label, source), query, answer, j))
                    for client, peer, held, query, answer, j in reversed(pending):
                        release(peer, held, answer, spec['ttl'])
                        expected = dict(spec, name=label, address=answer)
                        packet(receive(client, query), expected, 35100 + j, 0)
                        packet(receive(client, send(client, label, 35200 + j)), expected, 35200 + j, 0)
                    quiet(left)
                    quiet(right)
    print('Q010 concurrent cold and warm views matched both sources and peers in both orders.')


def staggered():
    spec, report = fixture('stale')
    row = next(r for r in report['trials'] if r['scenario'] == 'late_positive')
    name = spec['name']
    with channel() as peer, daemon(peer, stale_secs=spec['stale_window'],
                                  stale_wait_ms=spec['refresh_wait_ms']) as (a, addr), channel() as b:
        b.connect(addr)
        prime = send(a, name, row['prime']['id'])
        release(peer, hold(peer, name), spec['old_address'], spec['prime_ttl'])
        require(packets(receive(a, prime), row['prime']['id'], spec) == row['prime'], 'wrong prime')
        time.sleep(spec['prime_ttl'] + 0.1)
        first = send(a, name, row['first']['id'])
        held = hold(peer, name)
        time.sleep(spec['refresh_wait_ms'] / 2000)
        second = send(b, name, row['next']['id'])
        require(packets(receive(a, first), row['first']['id'], spec) == row['first'], 'first caller stale mismatch')
        quiet(b, 0)
        quiet(peer, 0)
        release(peer, held, spec['new_address'], spec['refresh_ttl'])
        require(packets(receive(b, second), row['next']['id'], spec) == row['next'], 'second caller missed refresh')
        warm = send(a, name, 35500)
        require(packets(receive(a, warm), 35500, spec) == dict(row['next'], id=35500), 'late write lost')
        quiet(peer)
    print('Q026/Q027 staggered stale and fresh callers shared one refresh, then read the new generation.')


def abandoned():
    spec, report = fixture('sharing')
    row, = report['trials']
    name = spec['name']
    with channel() as peer, daemon(peer, client_ms=spec['client_timeout_ms'],
                                  worker_ms=spec['forwarder_timeout_ms'], waiters=2) as (a, addr), channel() as b:
        b.connect(addr)
        start = time.monotonic()
        first = send(a, name, row['first']['id'])
        held = hold(peer, name)
        time.sleep(spec['join_delay_ms'] / 1000)
        joined = time.monotonic()
        second = send(b, name, row['second']['id'])
        match(a, first, spec, row['first'])
        first_elapsed = time.monotonic() - start
        quiet(b, 0)
        match(b, second, spec, dict(row['first'], id=row['second']['id']))
        second_elapsed = time.monotonic() - joined
        budget = spec['client_timeout_ms'] / 1000
        require(all(budget - 0.02 <= t < budget + spec['join_delay_ms'] / 2000
                    for t in (first_elapsed, second_elapsed)), 'a waiter deadline restarted or expired early')
        quiet(peer)
        release(peer, held, spec['address'], spec['ttl'])
        quiet(peer)
        match(a, send(a, name, row['warm']['id']), spec, row['warm'])
        quiet(peer)
        fresh_name = 'new.' + name
        fresh = send(b, fresh_name, 35900)
        independent = hold(peer, fresh_name)
        quiet(b, budget / 2)
        release(peer, independent, spec['address'], spec['ttl'])
        packet(receive(b, fresh), dict(spec, name=fresh_name), 35900, 0)
        quiet(peer)
    print('Q026 both waiters expired, one fill survived, warm hit and independent fresh lookup succeeded.')


if __name__ == '__main__':
    if len(sys.argv) == 3:
        encrypted(Path(sys.argv[2]))
        sys.exit(0)
    admission()
    pressure()
    overlap()
    staggered()
    abandoned()
    sharing()
    disconnect()
    prefetch()
    views()
    attribution()
    stale()
    encrypted()
    iterative()
