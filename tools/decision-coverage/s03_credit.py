#!/usr/bin/env python3
"""Measure HTTP/3 setup, GET framing and stalled QUIC writes on loopback."""

import argparse
import asyncio
import base64
from importlib.metadata import version
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_streams as streams
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_credit_cases import CASES, expected, inputs


async def exchange(proto, kind, folder):
    from s03_quic_peer import Peer, connect, QuicConfiguration

    class Client(Peer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if kind == 'blocked':
                self._quic._local_max_stream_data_bidi_local = 0
            if kind == 'no-uni':
                self._quic._local_max_streams_uni.value = 0

    config = QuicConfiguration(is_client=True, alpn_protocols=[proto], server_name='s03.invalid',
                               cafile=str(folder / 'cert'))
    async with connect('127.0.0.1', 54053, configuration=config, create_protocol=Client) as peer:
        query = matrix.question('plain')
        if kind == 'no-uni':
            return await asyncio.wait_for(peer.result, 8)
        if proto == 'doq':
            peer.send('doq', 'good', query)
        elif kind == 'incomplete':
            peer._quic.send_stream_data(0, b'\x01', end_stream=True)
        else:
            path = b'/dns-query?dns=' + base64.urlsafe_b64encode(query).rstrip(b'=')
            peer.h3.send_headers(0, [(b':method', b'GET'), (b':scheme', b'https'),
                                     (b':authority', b's03.invalid'), (b':path', path)],
                                 end_stream=kind in ('good', 'blocked'))
            if kind in ('empty', 'body'):
                peer.h3.send_data(0, b'x' if kind == 'body' else b'', end_stream=True)
        peer.transmit()
        return await asyncio.wait_for(peer.result, 3)


def observe(binary, case, folder, raw):
    mode, proto, kind = case.split('/')
    args = streams.command(mode, proto, 'good', folder)
    proc = subprocess.Popen([binary, *args, '--dns-request-timeout-ms', '350'], cwd=folder,
                            env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        for marker in (b'admin listening on ', b':54053'):
            if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                raise ValueError('listener not ready')
        outcome = asyncio.run(asyncio.wait_for(exchange(proto, kind, folder), 10))
        time.sleep(.15)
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
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, directory = args.binary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'credit'
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')] or version('aioquic') != '1.3.0':
            raise ValueError('use a fresh namespace and aioquic 1.3.0')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
    llvm = llvm_tools()
    report = dict(binary_sha256=sha(binary), map_sha256=sha(directory / 'map.json'),
                  inputs=inputs(ROOT), aioquic='1.3.0', trials=[{}, {}])
    if report['binary_sha256'] != base['binary_sha256']:
        raise ValueError('binary differs')
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                '-keyout', folder / 'key', '-out', folder / 'cert')
        for n, trial in enumerate(report['trials']):
            for case in CASES:
                raw = work / (case.replace('/', '-') + f'-{n}.profraw')
                log = raw.with_suffix('.json')
                if not args.replay:
                    outcome = observe(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
                row = json.loads(log.read_bytes())
                if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case):
                    raise ValueError((case, row['outcome'], expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                trial[case] = row
                print(n, case, flush=True)
    target = directory / 'credit.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('QUIC credit replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
