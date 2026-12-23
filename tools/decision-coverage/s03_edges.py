#!/usr/bin/env python3
"""Measure delivered HTTP/2 task pressure, UDP no-reply and DoT checkout controls."""

import argparse
from contextlib import ExitStack
from importlib.metadata import version
import json
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_streams as streams
import s03_upstreams as upstream
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools
from s03_edge_cases import CASES, expected, inputs


def h2_exchange(kind):
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset

    context = ssl.create_default_context(cafile='cert')
    context.set_alpn_protocols(['h2'])
    count = 16 if kind == 'full' else 15
    probe = 2 * count + 1
    with socket.create_connection(('127.0.0.1', 54053), timeout=3) as tcp, \
            context.wrap_socket(tcp, server_hostname='s03.invalid') as sock:
        connection = H2Connection()
        connection.initiate_connection()
        headers = [(b':method', b'POST'), (b':scheme', b'https'), (b':authority', b's03.invalid'),
                   (b':path', b'/dns-query'), (b'content-type', b'application/dns-message')]
        # One TLS write. Release a protocol slot before the daemon has polled
        # the corresponding task completion, then send a complete DNS request.
        for i in range(count):
            connection.send_headers(2*i+1, headers)
        connection.reset_stream(1)
        connection.send_headers(probe, headers)
        connection.send_data(probe, matrix.question('plain'), end_stream=True)
        sock.sendall(connection.data_to_send())
        status, body = None, bytearray()
        while data := sock.recv(16384):
            for event in connection.receive_data(data):
                if isinstance(event, (ResponseReceived, DataReceived, StreamEnded, StreamReset)):
                    if event.stream_id != probe:
                        raise ValueError('unexpected HTTP/2 stream')
                    if isinstance(event, StreamReset):
                        if status or body or not event.remote_reset:
                            raise ValueError('late or local reset')
                        return [probe, 'reset', int(event.error_code)]
                    if isinstance(event, ResponseReceived):
                        status = int(dict(event.headers)[b':status'])
                    elif isinstance(event, DataReceived):
                        body.extend(event.data)
                    elif isinstance(event, StreamEnded):
                        return [probe, status, body.hex()]
            sock.sendall(connection.data_to_send())
    raise ValueError('incomplete HTTP/2 response')


def tls_exchange(listener, kind):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('cert', 'key')
    if kind != 'none':
        context.set_alpn_protocols(['dot'])
    # Renew at 5s. The 10s reaper retains the entry. At 16s the idle age
    # exceeds 10s, while the next scheduled reap is still four seconds away.
    schedule = {'live': [0, 5, 12], 'stale': [0, 5, 16]}.get(kind, [0])
    start = time.monotonic()
    with ExitStack() as stack:
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(4)
        client.connect(('127.0.0.1', 54053))
        connections, replies = 0, []
        for i, offset in enumerate(schedule):
            time.sleep(max(0, start + offset - time.monotonic()))
            query = bytearray(next(upstream.questions('default')))
            query[13] += i
            client.send(query)
            if i == 0 or (i == 2 and kind == 'stale'):
                tcp, source = listener.accept()
                stack.enter_context(tcp)
                if source[0] != '192.0.2.1':
                    raise ValueError('wrong source')
                tcp.settimeout(4)
                stream = stack.enter_context(context.wrap_socket(tcp, server_side=True))
                reader = stack.enter_context(stream.makefile('rb'))
                connections += 1
            packet = reader.read(int.from_bytes(reader.read(2), 'big'))
            data = upstream.answer(packet, query, 'default')
            stream.sendall(len(data).to_bytes(2, 'big') + data)
            replies.append(client.recv(4096).hex())
        if select.select([listener], [], [], .08)[0]:
            raise ValueError('unaccounted TLS connection')
        return dict(connections=connections, alpn=stream.selected_alpn_protocol(), replies=replies)


def capture(binary, case, folder, raw):
    kind = case.split('/')[-1]
    with ExitStack() as stack:
        if case.startswith('tls/'):
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('192.0.2.1', 54054))
            listener.listen()
            listener.settimeout(4)
            args = upstream.command(folder, 'tls', 'default', '192.0.2.1')
        else:
            mode, proto, _ = case.split('/')
            args = streams.command(mode, 'doh2' if proto == 'h2' else 'udp', kind, folder)
        proc = subprocess.Popen([binary, *args], cwd=folder, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            for marker in (b'admin listening on ', b':54053'):
                if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                    raise ValueError('listener not ready')
            if case.startswith('tls/'):
                result = tls_exchange(listener, kind)
            elif proto == 'h2':
                result = h2_exchange(kind)
            else:
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.connect(('127.0.0.1', 54053))
                    client.send(matrix.question('plain' if kind == 'query' else 'tcp-ignore'))
                    result = client.recv(4096).hex() if select.select([client], [], [], .35)[0] else 'silent'
            time.sleep(.15)
            proc.terminate()
            out, err = proc.communicate(timeout=6)
            if proc.returncode or out or err:
                raise ValueError('unexpected daemon exit')
            return result
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, directory = args.binary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'edges'
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')] or version('h2') != '4.3.0':
            raise ValueError('use a fresh namespace and h2 4.3.0')
        work.mkdir(mode=0o700)
    llvm = llvm_tools()
    report = dict(binary_sha256=sha(binary), map_sha256=sha(directory / 'map.json'),
                  inputs=inputs(ROOT), h2='4.3.0', trials=[{}, {}])
    if report['binary_sha256'] != base['binary_sha256']:
        raise ValueError('binary differs')
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            upstream.setup(folder)
            os.chdir(folder)
        for n, trial in enumerate(report['trials']):
            for case in CASES:
                raw = work / (case.replace('/', '-') + f'-{n}.profraw')
                log = raw.with_suffix('.json')
                if not args.replay:
                    outcome = capture(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
                row = json.loads(log.read_bytes())
                if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case):
                    raise ValueError((case, row['outcome'], expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                trial[case] = row
                print(n, case, flush=True)
        os.chdir(directory)
    target = directory / 'edges.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('edge replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
