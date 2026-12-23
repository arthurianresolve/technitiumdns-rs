#!/usr/bin/env python3
"""Measure the DoQ client at the release daemon's local TLS and DNS boundaries."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
import json
import os
from pathlib import Path
import signal
import socket
import tempfile

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_doq_stimuli import CASES, expected, queries


def response(packet, variant):
    payload = bytes.fromhex('000081800001000100000000') + packet[12:] + bytes.fromhex('c00c000100010000003c0004c0000235')
    if variant == 'prefix':
        return b'\x00'
    if variant == 'short':
        payload = payload[:11]
    if variant == 'id':
        payload = b'\x00\x01' + payload[2:]
    return (len(payload) + int(variant == 'length')).to_bytes(2, 'big') + payload


async def observe(binary, case, work, raw):
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

    mode, variant = case.split('/')
    accepted, requests, errors = [], [], []
    stimuli = queries(case)

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.frames = {}

        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                if event.alpn_protocol != 'doq':
                    errors.append('unexpected ALPN')
                accepted.append(self)
            if not isinstance(event, StreamDataReceived):
                return
            frame = self.frames.setdefault(event.stream_id, bytearray())
            frame.extend(event.data)
            if not event.end_stream:
                return
            packet = bytes(self.frames.pop(event.stream_id)[2:])
            if (self not in accepted or len(requests) >= len(stimuli) or packet[:2] != b'\0\0'
                    or len(packet) != int.from_bytes(frame[:2], 'big')
                    or packet[12:].lower() != stimuli[len(requests)][12:] or not packet[2] & 1):
                errors.append('unexpected DoQ question')
                return
            requests.append(accepted.index(self))
            if variant == 'reset':
                self._quic.reset_stream(event.stream_id, error_code=3)
            else:
                self._quic.send_stream_data(event.stream_id, response(packet, variant), end_stream=True)
            self.transmit()

    config = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
    config.load_cert_chain(work / 'cert', work / 'key')
    args = matrix.config('fwd-quic', work)
    path = work / 'forward.json'
    document = json.loads(path.read_bytes())
    document['forwarders'][0]['forwarderAddresses'] = ['s03.invalid:54054 (127.0.0.11:54054)']
    path.write_text(json.dumps(document))
    if mode == 'pool':
        args.append('--forwarder-doq-reuse')
    server = await serve('127.0.0.11', 54054, configuration=config, create_protocol=Peer)
    replies = []
    try:
        proc = await asyncio.create_subprocess_exec(binary, *args, cwd=work, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        try:
            async with asyncio.timeout(10):
                for _ in range(2):
                    if b'54053' in await proc.stdout.readline():
                        break
                else:
                    raise ValueError(await proc.stderr.read())
                loop = asyncio.get_running_loop()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.setblocking(False)
                    client.connect(('127.0.0.1', 54053))
                    for query in stimuli:
                        await loop.sock_sendall(client, query)
                        replies.append((await loop.sock_recv(client, 4096)).hex())
                        if variant == 'reopen' and len(replies) == 1:
                            accepted[0].close()
                            await accepted[0].wait_closed()
                        await asyncio.sleep(0.1)
        finally:
            if proc.returncode is None:
                proc.send_signal(signal.SIGTERM)
            try:
                _, stderr = await asyncio.wait_for(proc.communicate(), 6)
            except TimeoutError:
                proc.kill()
                await proc.wait()
                raise
            if proc.returncode or stderr or errors:
                raise ValueError((case, proc.returncode, stderr, errors))
    finally:
        server.close()
        await asyncio.sleep(0)
    return dict(replies=replies, query_connections=requests, handshakes=len(accepted),
                alpn='doq', zero_ids=True, reuse=mode == 'pool')


async def capture(binary, work):
    if socket.if_nameindex() != [(1, 'lo')] or version('aioquic') != '1.3.0':
        raise ValueError('use a fresh unshare -Urn namespace with aioquic 1.3.0')
    run('ip', 'link', 'set', 'lo', 'up')
    work.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        folder = Path(directory)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
            '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', folder / 'key', '-out', folder / 'cert')
        record = dict(certificate_sha256=sha(folder / 'cert'), aioquic=version('aioquic'), trials=[{}, {}],
                      collector_sha256=sha(Path(__file__)), binary_sha256=sha(binary),
                      stimuli_sha256=sha(ROOT / 'tools/reference/s03_doq_stimuli.py'))
        for n, trial in enumerate(record['trials']):
            for i, case in enumerate(CASES):
                raw = work / f'{n}-{i}.profraw'
                result = await observe(binary, case, folder, raw)
                if result != expected(case):
                    raise ValueError((case, result, expected(case)))
                trial[case] = dict(outcome=result, profile_sha256=sha(raw))
                print(n, case, flush=True)
        (work / 'observations.json').write_text(json.dumps(record) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, directory = args.binary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    if base['binary_sha256'] != sha(binary):
        raise ValueError('daemon differs')
    work = directory / 'doq'
    if not args.replay:
        asyncio.run(capture(binary, work))
    report = json.loads((work / 'observations.json').read_bytes())
    if report['binary_sha256'] != sha(binary) or report['collector_sha256'] != sha(Path(__file__)):
        raise ValueError('DoQ inputs differ')
    report['map_sha256'] = sha(directory / 'map.json')
    llvm = llvm_tools()

    def measure(task):
        n, i, case = task
        raw = work / f'{n}-{i}.profraw'
        row = report['trials'][n][case]
        if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case):
            raise ValueError(f'{case} observation or profile changed')
        row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(measure, [(n, i, case) for n in range(2) for i, case in enumerate(CASES)]))
    target = directory / 'doq.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('DoQ replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
