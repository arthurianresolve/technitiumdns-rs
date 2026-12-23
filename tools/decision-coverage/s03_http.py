#!/usr/bin/env python3
"""Measure HTTP ingress boundaries on isolated ordinary and instrumented daemons."""

import argparse
import asyncio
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
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_http_cases import CASES, expected, inputs, request


def result(headers, body):
    fields = {}
    for key, value in headers:
        key, value = key.decode(), value.decode()
        if key in fields:
            raise ValueError('duplicate HTTP response field')
        fields[key] = value
    status = int(fields.pop(':status'))
    return dict(status=status, headers=fields, body=body.hex())


def h2_exchange(case, folder):
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset, PingAckReceived
    from h2.settings import SettingCodes

    context = ssl.create_default_context(cafile=str(folder / 'cert'))
    context.set_alpn_protocols(['h2'])
    with socket.create_connection(('127.0.0.1', 54053), timeout=3) as tcp, \
            context.wrap_socket(tcp, server_hostname='s03.invalid') as sock:
        connection = H2Connection()
        connection.initiate_connection()
        reset = case.endswith('/reset-write')
        if reset:
            connection.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 0})
        headers, chunks = request(case)
        connection.send_headers(1, headers, end_stream=not chunks)
        for i, chunk in enumerate(chunks):
            connection.send_data(1, chunk, end_stream=i == len(chunks)-1)
        sock.sendall(connection.data_to_send())
        response, body = None, bytearray()
        while data := sock.recv(16384):
            for event in connection.receive_data(data):
                if isinstance(event, StreamReset):
                    raise ValueError(f'unexpected HTTP/2 reset {event.error_code}')
                if isinstance(event, ResponseReceived):
                    if event.stream_id != 1 or response is not None:
                        raise ValueError('unexpected HTTP/2 response')
                    response = event.headers
                    if reset:
                        connection.reset_stream(1, error_code=8)
                        connection.ping(b's03-done')
                elif isinstance(event, PingAckReceived) and reset:
                    if event.ping_data != b's03-done' or body:
                        raise ValueError('unexpected HTTP/2 cancellation control')
                    return dict(result(response, body), reset=8, ping=True)
                elif isinstance(event, DataReceived):
                    body.extend(event.data)
                    connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    return result(response, body)
            sock.sendall(connection.data_to_send())
    raise ValueError('incomplete HTTP/2 response')


def literal_headers(headers):
    # QPACK literal fields without a dynamic table or Huffman coding.
    # The peer encoder caps individual fields below the daemon's 4096-byte
    # DNS budget. These two large paths must still reach the HTTP adapter.
    def integer(value, prefix, bits):
        maximum = (1 << bits) - 1
        data = bytearray([prefix | min(value, maximum)])
        if value >= maximum:
            value -= maximum
            while value >= 128:
                data.append((value & 127) | 128)
                value >>= 7
            data.append(value)
        return data

    block = bytearray(b'\0\0')
    for name, value in headers:
        block.extend(integer(len(name), 0x20, 3))
        block.extend(name)
        block.extend(integer(len(value), 0, 7))
        block.extend(value)
    return bytes(block)


async def h3_exchange(case, folder):
    from aioquic.asyncio import QuicConnectionProtocol, connect
    from aioquic.buffer import encode_uint_var
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import HeadersReceived, DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamDataReceived, StreamReset

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.h3 = None
            self.done = asyncio.get_running_loop().create_future()
            self.headers = None
            self.body = bytearray()

        def quic_event_received(self, event):
            if self.done.done():
                return
            if isinstance(event, ProtocolNegotiated):
                self.h3 = H3Connection(self._quic)
            elif isinstance(event, (StreamReset, ConnectionTerminated)):
                self.done.set_exception(ValueError(f'unexpected HTTP/3 termination {event}'))
            elif self.h3:
                for item in self.h3.handle_event(event):
                    if isinstance(item, HeadersReceived):
                        if self.headers is not None or item.stream_id != 0:
                            raise ValueError('unexpected HTTP/3 response')
                        self.headers = item.headers
                    elif isinstance(item, DataReceived):
                        self.body.extend(item.data)
                if isinstance(event, StreamDataReceived) and event.stream_id == 0 and event.end_stream:
                    self.done.set_result(result(self.headers, self.body))

    config = QuicConfiguration(is_client=True, alpn_protocols=['h3'], server_name='s03.invalid',
                               cafile=str(folder / 'cert'))
    async with connect('127.0.0.1', 54053, configuration=config, create_protocol=Peer) as peer:
        headers, chunks = request(case)
        if case.endswith(('/encoded-limit', '/decoded-limit', '/get-maximum')):
            block = literal_headers(headers)
            peer._quic.send_stream_data(0, b'\x01' + encode_uint_var(len(block)) + block, end_stream=True)
        else:
            peer.h3.send_headers(0, headers, end_stream=not chunks)
        for i, chunk in enumerate(chunks):
            peer.h3.send_data(0, chunk, end_stream=i == len(chunks)-1)
        peer.transmit()
        return await asyncio.wait_for(peer.done, 4)


def observe(binary, case, folder, raw):
    proto = case.split('/')[0]
    args = streams.command('native', 'doh2' if proto == 'h2' else 'h3', 'good', folder)
    proc = subprocess.Popen([binary, *args], cwd=folder, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        for marker in (b'admin listening on ', b':54053'):
            if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                raise ValueError('HTTP listener unavailable')
        outcome = h2_exchange(case, folder) if proto == 'h2' else asyncio.run(h3_exchange(case, folder))
        time.sleep(.05)
        proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out or err or proc.returncode:
            raise ValueError('unexpected HTTP daemon exit')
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
        raise ValueError('HTTP daemon identities differ')
    work = directory / 'http'
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'),
                    h2=version('h2'), aioquic=version('aioquic'))
    if identity['h2'] != '4.3.0' or identity['aioquic'] != '1.3.0':
        raise ValueError('unexpected HTTP peer version')
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('HTTP capture inputs changed')
    record = dict(**identity, trials=[{}, {}])
    llvm = llvm_tools()
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                '-keyout', folder / 'key', '-out', folder / 'cert')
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
    target = directory / 'http.json'
    data = json.dumps(record, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('HTTP boundary replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
