#!/usr/bin/env python3
"""Measure DoH response admission on isolated ordinary and instrumented daemons."""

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
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools
from s03_http_upstream_cases import CASES, LARGE, expected, inputs, question, response


def read_h2(stream, case):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import RequestReceived, DataReceived, StreamEnded

    connection = H2Connection(config=H2Configuration(client_side=False))
    connection.initiate_connection()
    stream.sendall(connection.data_to_send())
    packet, request = bytearray(), None
    while data := stream.recv(16384):
        for event in connection.receive_data(data):
            if isinstance(event, RequestReceived):
                if request is not None:
                    raise ValueError('duplicate upstream request')
                request = dict(event.headers)
            elif isinstance(event, DataReceived):
                packet.extend(event.data)
            elif isinstance(event, StreamEnded):
                fields, body = response(case, packet)
                connection.send_headers(event.stream_id, fields, end_stream=not body)
                if body:
                    connection.send_data(event.stream_id, body, end_stream=True)
                stream.sendall(connection.data_to_send())
                return request[b':method'].decode(), request[b':path'].decode(), packet, fields, body
        stream.sendall(connection.data_to_send())
    raise ValueError('missing HTTP/2 request')


def read_h1(stream, reader, case):
    method, path, protocol = reader.readline().rstrip().split(b' ')
    if protocol != b'HTTP/1.1':
        raise ValueError('unexpected HTTP version')
    headers = {}
    while line := reader.readline().strip():
        name, value = line.split(b':', 1)
        if name.lower() in headers:
            raise ValueError('duplicate upstream request field')
        headers[name.lower()] = value.strip()
    packet = reader.read(int(headers[b'content-length']))
    fields, body = response(case, packet)
    head = b'HTTP/1.1 ' + fields[0][1] + b' Response\r\n'
    head += b''.join(k + b': ' + v + b'\r\n' for k, v in fields[1:]) + b'Connection: close\r\n\r\n'
    wire_body = b'0\r\nx-probe: one\r\n\r\n' if case.endswith('/trailers') else body
    if case in LARGE:
        stream.sendall(head)
        for offset in range(0, len(wire_body), 4096):
            stream.sendall(wire_body[offset:offset+4096])
            time.sleep(.02)
    else:
        stream.sendall(head + wire_body)
    # EOF framing needs TLS close_notify. A bare close can make rustls reject
    # a complete HTTP/1.1 message before the body is handed to finish_wire.
    if case.endswith(('/no-length', '/empty', '/trailers', '/oversized-body')):
        try:
            stream.unwrap().close()
        except ssl.SSLEOFError:
            pass
        except BrokenPipeError:
            if not case.endswith('/oversized-body'):
                raise
    else:
        stream.close()
    return method.decode(), path.decode(), packet, fields, body


def exchange(server, case, folder):
    proto = case.split('/')[0]
    with ExitStack() as stack:
        client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        client.settimeout(6)
        client.connect(('127.0.0.1', 54053))
        client.send(question(case))
        tcp, source = server.accept()
        stack.enter_context(tcp)
        tcp.settimeout(4)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / 'cert', folder / 'key')
        context.set_alpn_protocols(['h2' if proto == 'h2' else 'http/1.1'])
        stream = stack.enter_context(context.wrap_socket(tcp, server_side=True))
        alpn = stream.selected_alpn_protocol()
        if alpn != ('h2' if proto == 'h2' else 'http/1.1'):
            raise ValueError('unexpected upstream ALPN')
        if proto == 'h2':
            method, path, packet, fields, body = read_h2(stream, case)
        else:
            reader = stack.enter_context(stream.makefile('rb'))
            method, path, packet, fields, body = read_h1(stream, reader, case)
        reply = client.recv(4096).hex()
        if select.select([server, client], [], [], .05)[0]:
            raise ValueError('duplicate upstream connection or client reply')
        return dict(alpn=alpn, peer_source=source[0], method=method, path=path,
                    peer_question=packet[12:len(question(case))].lower().hex(),
                    response_headers=[[k.decode(), v.decode()] for k, v in fields],
                    response_bytes=len(body), requests=1, client=reply)


def observe(binary, case, folder, raw):
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('192.0.2.1', 54054))
        server.listen()
        server.settimeout(4)
        args = upstream.command(folder, 'https', 'no-pool', '192.0.2.1')
        proc = subprocess.Popen([binary, *args, '--dns-request-timeout-ms', '6000'], cwd=folder,
                                env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            for marker in (b'admin listening on ', b':54053'):
                if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                    raise ValueError('missing daemon listener')
            outcome = exchange(server, case, folder)
            time.sleep(.05)
            proc.terminate()
            out, err = proc.communicate(timeout=6)
            if out or err or proc.returncode:
                raise ValueError('unexpected daemon exit')
            return outcome
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, ordinary, directory = args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    extension = json.loads((directory / 'transport-extensions.json').read_bytes())
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('DoH daemon identities differ')
    work = directory / 'http-upstream'
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'),
                    h2=version('h2'))
    if identity['h2'] != '4.3.0':
        raise ValueError('unexpected HTTP/2 peer version')
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        work.mkdir(mode=0o700)
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('DoH capture inputs changed')
    record = dict(**identity, trials=[{}, {}])
    llvm = llvm_tools()
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            upstream.setup(folder)
        for n, trial in enumerate(record['trials']):
            for case in CASES:
                raw = work / (case.replace('/', '-') + f'-{n}.profraw')
                log = raw.with_suffix('.json')
                if not args.replay:
                    control = observe(ordinary, case, folder, work / 'unexpected.profraw')
                    outcome = observe(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
                row = json.loads(log.read_bytes())
                if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case) or row['ordinary'] != expected(case):
                    raise ValueError((case, row, expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                row['extensions'] = matrix.branches(raw, binary, llvm, extension['sites'])
                trial[case] = row
                print(n, case, flush=True)
    target = directory / 'http-upstream.json'
    data = json.dumps(record, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('DoH response replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
