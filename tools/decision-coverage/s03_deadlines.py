#!/usr/bin/env python3
"""Measure deadline checks between two stages of one upstream DNS exchange."""

import argparse
import asyncio
from contextlib import ExitStack
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_upstreams as upstream
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_deadline_cases import CASES, QUERY, QUESTION, OPT, delay, expected, inputs


def respond(proto, packet, requests, *, final=False, truncated=False):
    # The first REFUSED response triggers the RFC 7871 retry without ECS.
    # A truncated UDP reply instead changes transport and preserves ECS.
    ecs = not requests or proto == 'tcp'
    query = QUERY if ecs else QUERY[:len(QUESTION)] + OPT + b'\0\0'
    if proto in ('https', 'doq'):
        query = b'\0\0' + query[2:]
    if packet != query:
        raise ValueError(f'{proto} upstream query differs')
    requests.append(proto + ('/ecs' if ecs else '/plain'))
    if final or not ecs:
        return upstream.answer(packet, QUESTION, 'default')
    flags = b'\x83\x80' if truncated else b'\x81\x85'
    return packet[:2] + flags + QUESTION[4:]


def h2_reply(stream, state, requests):
    from h2.events import DataReceived, StreamEnded, RequestReceived

    packet = bytearray()
    headers = None
    while data := stream.recv(16384):
        for event in state.receive_data(data):
            if isinstance(event, RequestReceived):
                headers = dict(event.headers)
            elif isinstance(event, DataReceived):
                packet.extend(event.data)
            elif isinstance(event, StreamEnded):
                if not headers or headers[b':method'] != b'POST' or headers[b':path'] != b'/dns-query':
                    raise ValueError('unexpected HTTP/2 headers')
                reply = respond('https', packet, requests)
                state.send_headers(event.stream_id, [(b':status', b'200'),
                                   (b'content-type', b'application/dns-message'),
                                   (b'content-length', str(len(reply)).encode())])
                state.send_data(event.stream_id, reply, end_stream=True)
                stream.sendall(state.data_to_send())
                return
    raise ValueError('missing HTTP/2 request')


def serve_stream(stack, listener, proto, expired, requests):
    from h2.config import H2Configuration
    from h2.connection import H2Connection

    tcp, source = listener.accept()
    stack.enter_context(tcp)
    if source[0] != ('127.0.0.1' if proto == 'tcp' else '192.0.2.1'):
        raise ValueError('unexpected local source')
    tcp.settimeout(7)
    if proto == 'handshake' and expired:
        if tcp.recv(1):
            raise ValueError('TLS started after expiry')
        return
    stream = tcp
    if proto != 'tcp':
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Keep the first application read distinct from session tickets.
        context.num_tickets = 0
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        context.load_cert_chain('cert', 'key')
        alpn = 'h2' if proto == 'https' else 'dot'
        context.set_alpn_protocols([alpn])
        stream = stack.enter_context(context.wrap_socket(tcp, server_side=True))
        if stream.selected_alpn_protocol() != alpn:
            raise ValueError('unexpected TLS protocol')
    if proto == 'https':
        state = H2Connection(config=H2Configuration(client_side=False))
        state.initiate_connection()
    else:
        reader = stack.enter_context(stream.makefile('rb'))
    for _ in range(1 if expired or proto in ('tcp', 'handshake') else 2):
        if proto == 'https':
            h2_reply(stream, state, requests)
        else:
            packet = reader.read(int.from_bytes(reader.read(2), 'big'))
            reply = respond('tcp' if proto == 'tcp' else 'tls', packet, requests,
                            final=proto in ('tcp', 'handshake'))
            # Start the body read before expiring it. Delaying the prefix
            # instead stops framed_exchange before it can consume the reply.
            stream.sendall(len(reply).to_bytes(2, 'big'))
            time.sleep(.12)
            stream.sendall(reply)
    return stream


def exchange(client, proto, expired, requests):
    with ExitStack() as stack:
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.bind(('127.0.0.1', 54054))
        udp.settimeout(7)
        listener = stack.enter_context(socket.socket())
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1' if proto in ('udp', 'tcp') else '192.0.2.1', 54054))
        listener.listen()
        listener.settimeout(7)
        client.send(QUERY)
        if proto in ('udp', 'tcp'):
            for _ in range(1 if expired or proto == 'tcp' else 2):
                packet, addr = udp.recvfrom(4096)
                udp.sendto(respond('udp', packet, requests, truncated=proto == 'tcp'), addr)
        stream = None
        if proto != 'udp' and not (expired and proto == 'tcp'):
            stream = serve_stream(stack, listener, proto, expired, requests)
        reply = client.recv(4096)
        if select.select([listener, udp, client], [], [], .15)[0]:
            raise ValueError('unexpected additional upstream or client work')
        if stream and proto in ('https', 'tls') and expired:
            # The peer can receive HTTP/2 settings acknowledgements.
            stream.settimeout(.1)
            try:
                while data := stream.recv(16384):
                    if proto != 'https' or data != bytes.fromhex('000000040100000000'):
                        raise ValueError('unexpected work on expired lease')
            except socket.timeout:
                pass
        return reply


async def quic(client, requests):
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

    accepted, errors = [], []

    class Peer(QuicConnectionProtocol):
        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                if event.alpn_protocol != 'doq' or accepted:
                    errors.append('unexpected DoQ handshake')
                accepted.append(self)
            if isinstance(event, StreamDataReceived):
                if (accepted != [self] or event.stream_id != 4 * len(requests) or not event.end_stream
                        or int.from_bytes(event.data[:2], 'big') != len(event.data) - 2):
                    errors.append('unexpected DoQ frame')
                    return
                reply = respond('doq', event.data[2:], requests)
                self._quic.send_stream_data(event.stream_id, len(reply).to_bytes(2, 'big') + reply, end_stream=True)
                self.transmit()

    config = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
    config.load_cert_chain('cert', 'key')
    server = await serve('127.0.0.11', 54054, configuration=config, create_protocol=Peer)
    try:
        client.setblocking(False)
        client.send(QUERY)
        reply = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(client, 4096), 9)
        await asyncio.sleep(.2)
        if errors or len(accepted) != 1 or select.select([client], [], [], 0)[0]:
            raise ValueError('DoQ work differs')
        return reply
    finally:
        server.close()


def observe(binary, case, folder, raw):
    proto, kind = case.split('/')
    if proto in ('udp', 'tcp'):
        args = matrix.config('peer-v4', folder)
    elif proto == 'doq':
        args = matrix.config('fwd-quic', folder)
        path = folder / 'forward.json'
        doc = json.loads(path.read_bytes())
        doc['forwarders'][0]['forwarderAddresses'] = ['s03.invalid:54054 (127.0.0.11:54054)']
        path.write_text(json.dumps(doc))
        args.append('--forwarder-doq-reuse')
    else:
        args = upstream.command(folder, 'tls' if proto == 'handshake' else proto, 'default', '192.0.2.1')
    trace = raw.with_suffix('.trace')
    command = ['strace', '-D', '-o', trace, '-e', 'trace=network']
    scenario = delay(case)
    if scenario:
        command.extend(['-e', 'inject=' + scenario])
    proc = subprocess.Popen([*command, binary, *args, '--dns-request-timeout-ms', '8500'], cwd=folder,
                            env=dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw)),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    requests = []
    try:
        for marker in (b'admin listening on ', b':54053'):
            if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                raise ValueError('listener not ready')
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.connect(('127.0.0.1', 54053))
            client.settimeout(9)
            reply = (asyncio.run(quic(client, requests)) if proto == 'doq'
                     else exchange(client, proto, kind == 'expired', requests))
        proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out or err or proc.returncode:
            raise ValueError('unexpected daemon exit')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    delayed = [line for line in trace.read_text().splitlines() if '(DELAYED)' in line]
    if len(delayed) != int(bool(scenario)):
        raise ValueError('wrong number of delayed operations')
    if scenario:
        line, = delayed
        if not line.startswith(scenario.split(':')[0] + '(') or not re.search(r'= \d+ \(DELAYED\)$', line):
            raise ValueError('delay missed successful operation')
        if proto == 'handshake' and 'SO_ERROR, [0]' not in line:
            raise ValueError('delay missed successful TCP connection')
        if proto == 'doq' and 'htons(54054)' not in line:
            raise ValueError('delay missed DoQ upstream')
    return dict(delay=scenario, requests=requests, reply=reply.hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, ordinary, directory = args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'deadlines'
    versions = dict(h2='4.3.0', aioquic='1.3.0')
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')] or any(version(k) != v for k, v in versions.items()):
            raise ValueError('use a fresh namespace and the pinned peers')
        work.mkdir(mode=0o700)
    llvm = llvm_tools()
    report = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), map_sha256=sha(directory / 'map.json'),
                  inputs=inputs(ROOT), strace=run('strace', '-V').splitlines()[0], **versions)
    if report['binary_sha256'] != base['binary_sha256']:
        raise ValueError('binary differs')
    identity = work / 'identity.json'
    if not args.replay:
        identity.write_text(json.dumps(report))
    if report != json.loads(identity.read_bytes()):
        raise ValueError('deadline inputs changed')
    report['trials'] = [{}, {}]
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            upstream.setup(folder)
            os.chdir(folder)
        for n, trial in enumerate(report['trials']):
            for case in CASES:
                name = case.replace('/', '-') + f'-{n}'
                raw = work / (name + '.profraw')
                log = raw.with_suffix('.json')
                print(n, case, flush=True)
                if not args.replay:
                    control = observe(ordinary, case, folder, work / (name + '-ordinary.profraw'))
                    outcome = observe(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
                row = json.loads(log.read_bytes())
                if (sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case)
                        or row['ordinary'] != expected(case)):
                    raise ValueError((case, row, expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                trial[case] = row
        os.chdir(directory)
    target = directory / 'deadlines.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('deadline replay differs')
    else:
        target.write_text(encoded)


if __name__ == '__main__':
    main()
