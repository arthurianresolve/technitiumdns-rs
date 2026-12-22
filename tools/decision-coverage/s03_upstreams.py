#!/usr/bin/env python3
"""Measure S03 TCP, DoT and DoH decisions with namespace-local upstreams."""

import argparse
from contextlib import ExitStack
import json
import lzma
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time

import s03_matrix as matrix
from s03_upstream_stimuli import CASES, addresses, questions, upstream_expected, upstream_inputs

ROOT = matrix.ROOT
REPORT = ROOT / 'evidence/s03/daemon-upstreams.json'


def setup(work):
    matrix.run('ip', 'link', 'set', 'lo', 'up')
    for variant in ('bound', 'v6'):
        for ip in addresses(variant):
            matrix.run('ip', 'addr', 'add', ip + ('/128' if ':' in ip else '/32'), 'dev', 'lo', 'nodad')
    matrix.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
               '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
               '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', work / 'key', '-out', work / 'cert')


def command(work, proto, variant, host):
    args = matrix.config('fwd-' + ('tls' if proto == 'tcp' else proto), work)
    path = work / 'forward.json'
    config = json.loads(path.read_bytes())
    peer = config['forwarders'][0]
    target = f'[{host}]:54054' if ':' in host else f'{host}:54054'
    if proto == 'tcp':
        peer['forwarderProtocol'] = 'Tcp'
        args = args[:-2]
    elif proto == 'tls':
        target = f's03.invalid:54054 ({target})'
    else:
        target = f'https://s03.invalid:54054/dns-query ({target})'
        if variant != 'no-pool':
            args.append('--forwarder-doh-reuse')
    peer['forwarderAddresses'] = [target]
    path.write_text(json.dumps(config))
    _, source = addresses(variant)
    if source != host:
        args.extend(['--outbound-v6' if ':' in host else '--outbound-v4', source])
    return args


def answer(packet, query, variant):
    end = len(query)
    if packet[12:end].lower() != query[12:] or not packet[2] & 1:
        raise ValueError('unexpected upstream question')
    question = packet[12:end]
    if variant == 'wrong':
        question = b'\x01x' + question[2:]
    flags = b'\x83\x80' if variant == 'truncated' else b'\x81\x80'
    data = bytes.fromhex('c00c000100010000003c0004c0000235')
    count, extra = 1, 0
    if variant in ('glue', 'no-glue', 'other'):
        mx = variant != 'other'
        prefix = bytes.fromhex('c00c000f00010000003c0007000a' if mx else 'c00c000200010000003c0005')
        count, extra = (32, 0) if variant == 'no-glue' else (1, 32)
        data = b''.join(prefix + b'\x02m' + bytes([120 - i]) + b'\xc0\x0c' for i in range(count))
        data += b''.join(b'\x02mx\xc0\x0c' + bytes.fromhex('000100010000003c0004c00002')
                         + bytes([53 + i]) for i in range(extra))
    return packet[:2] + flags + bytes([0, 1, 0, count, 0, 0, 0, extra]) + question + data


def h2_exchange(connection, stream, query, variant):
    from h2.events import DataReceived, StreamEnded, RequestReceived

    packet = bytearray()
    while data := stream.recv(16384):
        for event in connection.receive_data(data):
            if isinstance(event, RequestReceived):
                headers = dict(event.headers)
                if headers[b':method'] != b'POST' or headers[b':path'] != b'/dns-query':
                    raise ValueError('wrong DoH request')
            elif isinstance(event, DataReceived):
                packet.extend(event.data)
            elif isinstance(event, StreamEnded):
                response = answer(packet, query, variant)
                connection.send_headers(event.stream_id, [(b':status', b'200'),
                                        (b'content-type', b'application/dns-message'),
                                        (b'content-length', str(len(response)).encode())])
                connection.send_data(event.stream_id, response, end_stream=True)
                stream.sendall(connection.data_to_send())
                return
    raise ValueError('no HTTP/2 request')


def exchange(server, proto, variant):
    from h2.config import H2Configuration
    from h2.connection import H2Connection

    replies = []
    observed = []
    with ExitStack() as stack:
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.settimeout(3)
        client.connect(('127.0.0.1', 54053))
        for i, query in enumerate(questions(variant)):
            client.send(query)
            if i == 0 or variant == 'closed':
                tcp, addr = server.accept()
                tcp.settimeout(3)
                stream = stack.enter_context(tcp)
                alpn = None
                if proto != 'tcp':
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain('cert', 'key')
                    ctx.set_alpn_protocols(['dot' if proto == 'tls' else 'http/1.1' if variant == 'h1' else 'h2'])
                    stream = stack.enter_context(ctx.wrap_socket(tcp, server_side=True))
                    alpn = stream.selected_alpn_protocol()
                observed.append((addr[0], alpn))
                if alpn == 'h2':
                    h2 = H2Connection(config=H2Configuration(client_side=False))
                    h2.initiate_connection()
                    stream.sendall(h2.data_to_send())
                else:
                    reader = stack.enter_context(stream.makefile('rb'))
            if alpn == 'h2':
                h2_exchange(h2, stream, query, variant)
            elif proto == 'https':
                if not reader.readline().startswith(b'POST /dns-query '):
                    raise ValueError('invalid DoH request')
                headers = {}
                while line := reader.readline().strip():
                    key, value = line.split(b':', 1)
                    headers[key.lower()] = value.strip()
                packet = reader.read(int(headers[b'content-length']))
                response = answer(packet, query, variant)
                stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: '
                               + str(len(response)).encode() + b'\r\nConnection: close\r\n\r\n' + response)
            else:
                packet = reader.read(int.from_bytes(reader.read(2), 'big'))
                response = answer(packet, query, variant)
                stream.sendall(len(response).to_bytes(2, 'big') + response)
            replies.append(client.recv(4096).hex())
            if variant == 'closed':
                reader.close()
                stream.close()
                time.sleep(0.1)
    if len(set(observed)) != 1:
        raise ValueError('inconsistent upstream connection')
    return dict(replies=replies, source=observed[0][0], alpn=observed[0][1],
                connections=len(observed), requests=len(replies))


def capture(binary, work, case, raw):
    proto, variant = case.split('/')
    host, _ = addresses(variant)
    with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, 54054))
        server.listen()
        server.settimeout(3)
        process = subprocess.Popen([binary, *command(work, proto, variant, host)], cwd=work,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        try:
            for _ in range(2):
                if b'54053' in process.stdout.readline():
                    break
            else:
                raise ValueError(process.communicate(timeout=3))
            result = exchange(server, proto, variant)
            process.send_signal(signal.SIGTERM)
            _, err = process.communicate(timeout=6)
            if err or process.returncode:
                raise ValueError(f'{case} shutdown failure: {err}')
            return result
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=matrix.BINARY)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    base = json.loads(matrix.MAP.read_bytes())
    binary = args.binary.resolve()
    llvm = matrix.llvm_tools()
    if (matrix.sha(binary) != base['binary_sha256']
            or matrix.run('git', 'rev-parse', 'HEAD:crates').strip() != base['crate_tree']):
        raise ValueError('release identity changed')
    if args.replay:
        work = args.replay.resolve()
        record = json.loads(REPORT.read_text())
    else:
        import h2
        if socket.if_nameindex() != [(1, 'lo')] or h2.__version__ != '4.3.0':
            raise ValueError('capture requires unshare -Urn and h2 4.3.0')
        work = Path(tempfile.mkdtemp(prefix='s03-upstreams.', dir=ROOT / '.reference'))
        print(work, flush=True)
        setup(work)
        record = dict(inputs=upstream_inputs(ROOT), certificate_sha256=matrix.sha(work / 'cert'),
                      h2=h2.__version__, trials=[{}, {}])
    os.chdir(work)
    if record['inputs'] != upstream_inputs(ROOT) or record['certificate_sha256'] != matrix.sha(work / 'cert'):
        raise ValueError('upstream inputs changed')
    with lzma.open(work / 'profiles.xz', 'rb' if args.replay else 'xb') as archive:
        for n, trial in enumerate(record['trials']):
            for case in CASES:
                with tempfile.TemporaryDirectory() as tmp:
                    raw = Path(tmp) / 'daemon.profraw'
                    if args.replay:
                        raw.write_bytes(archive.read(int.from_bytes(archive.read(4), 'big')))
                        outcome = trial[case]['outcome']
                    else:
                        outcome = capture(binary, work, case, raw)
                        archive.write(raw.stat().st_size.to_bytes(4, 'big'))
                        archive.write(raw.read_bytes())
                    if outcome != upstream_expected(case):
                        raise ValueError(f'{case} outcome differs: {outcome}')
                    row = dict(profile_sha256=matrix.sha(raw), outcome=outcome,
                               counts=matrix.branches(raw, binary, llvm, base['sites']))
                    if args.replay and row != trial[case]:
                        raise ValueError(f'{case} replay differs')
                    trial[case] = row
                    print(n, case, flush=True)
        if args.replay and archive.read(1):
            raise ValueError('unexpected trailing profile')
    if not args.replay:
        (work / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    print(len(CASES) * 2, 'profiles')


if __name__ == '__main__':
    main()
