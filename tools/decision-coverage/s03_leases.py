#!/usr/bin/env python3
"""Measure DoT and HTTP/2 eviction, idle expiry and age on isolated loopback."""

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
import s03_upstreams as upstream
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_lease_cases import CASES, expected, inputs


def connect(stack, listener, proto):
    from h2.config import H2Configuration
    from h2.connection import H2Connection

    tcp, source = listener.accept()
    stack.enter_context(tcp)
    if source[0] != '192.0.2.1':
        raise ValueError('unexpected upstream source')
    tcp.settimeout(4)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('cert', 'key')
    alpn = 'dot' if proto == 'tls' else 'h2'
    ctx.set_alpn_protocols([alpn])
    stream = stack.enter_context(ctx.wrap_socket(tcp, server_side=True))
    if stream.selected_alpn_protocol() != alpn:
        raise ValueError('wrong ALPN')
    if proto == 'tls':
        return stream, stack.enter_context(stream.makefile('rb'))
    h2 = H2Connection(config=H2Configuration(client_side=False))
    h2.initiate_connection()
    stream.sendall(h2.data_to_send())
    return stream, h2


def exchange(listener, case):
    proto, kind = case.split('/')
    schedule = {
        'age': [*range(0, 57, 8), 59],
        'renew': [0, 5], 'idle': [0],
        'full': [0] * 16, 'evict': [0] * 17,
    }[kind]
    distinct = kind in ('full', 'evict')
    start = time.monotonic()
    with ExitStack() as stack:
        connections = []
        replies = []
        for i, offset in enumerate(schedule):
            time.sleep(max(0, start + offset - time.monotonic()))
            client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            client.settimeout(6)
            client.bind((f'127.0.0.{i + 1 if distinct else 1}', 0))
            client.connect(('127.0.0.1', 54053))
            query = bytearray(next(upstream.questions('default')))
            query[13] += i
            client.send(query)
            if distinct or i == 0:
                connections.append(connect(stack, listener, proto))
            stream, state = connections[-1]
            if kind == 'age' and i == len(schedule) - 1:
                if not select.select([stream], [], [], .6)[0]:
                    raise ValueError('last lease unavailable before age boundary')
                time.sleep(max(0, start + 60.5 - time.monotonic()))
            if proto == 'tls':
                packet = state.read(int.from_bytes(state.read(2), 'big'))
                data = upstream.answer(packet, query, 'default')
                stream.sendall(len(data).to_bytes(2, 'big') + data)
            else:
                upstream.h2_exchange(state, stream, query, 'default')
            replies.append(client.recv(4096).hex())
        if kind in ('idle', 'renew'):
            time.sleep(max(0, start + 11 - time.monotonic()))
        if select.select([listener], [], [], .1)[0]:
            raise ValueError('unexpected extra connection')
        # HTTP/2 may still have acknowledgments queued. Drain them before
        # distinguishing clean closure from an idle socket.
        closed = []
        for i, (stream, _) in enumerate(connections):
            stream.settimeout(.01)
            try:
                while stream.recv(16384):
                    pass
                closed.append(i)
            except socket.timeout:
                pass
        return dict(connections=len(connections), replies=replies, closed=closed)


def observe(binary, folder, case, raw):
    proto, _ = case.split('/')
    args = upstream.command(folder, proto, 'default', '192.0.2.1')
    path = folder / 'forward.json'
    config = json.loads(path.read_bytes())
    routes = config['groups'][0]['forwardings']
    config['networkGroupMap'] = {f'127.0.0.{i}/32': f'g{i}' for i in range(1, 18)}
    config['groups'] = [dict(name=f'g{i}', forwardings=routes) for i in range(1, 18)]
    path.write_text(json.dumps(config))
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('192.0.2.1', 54054))
        listener.listen()
        listener.settimeout(4)
        proc = subprocess.Popen([binary, *args, '--dns-request-timeout-ms', '6000'],
                                cwd=folder, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            for marker in (b'admin listening on ', b':54053'):
                if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                    raise ValueError('listener not ready')
            result = exchange(listener, case)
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
    parser.add_argument('case', choices=CASES)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, directory, case = args.binary.resolve(), args.directory.resolve(), args.case
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'leases' / case
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')] or version('h2') != '4.3.0':
            raise ValueError('use a fresh namespace and h2 4.3.0')
        work.mkdir(parents=True, mode=0o700)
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
            raw = work / f'{n}.profraw'
            log = raw.with_suffix('.json')
            if not args.replay:
                outcome = observe(binary, folder, case, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
            row = json.loads(log.read_bytes())
            if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case):
                raise ValueError((case, row['outcome'], expected(case)))
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            trial[case] = row
            print(n, case, flush=True)
        os.chdir(directory)
    target = work / 'report.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('lease replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
