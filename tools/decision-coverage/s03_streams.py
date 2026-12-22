#!/usr/bin/env python3
"""Exercise native and configured stream handlers with a synthetic local peer."""

import argparse
import asyncio
import gzip
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time

import s03_matrix as matrix
from s03_stream_stimuli import CASES, stream_expected, stream_inputs

ROOT = matrix.ROOT
REPORT = ROOT / 'evidence/s03/daemon-streams.json'


def command(mode, transport, variant, work):
    listener = {'udp': 'dns', 'tcp': 'dns', 'h3': 'doh3'}.get(transport, transport)
    args = ['--admin-listen', '127.0.0.1:0', f'--{listener}-listen', '127.0.0.1:54053']
    if transport.startswith('proxy-'):
        args.extend(['--proxy-trust', '127.0.0.1'])
    if transport in ('dot', 'doq', 'h3', 'doh2'):
        args.extend(['--tls-cert', work / 'cert', '--tls-key', work / 'key'])
    if variant == 'hybrid':
        args.append('--tls-require-hybrid')
    if mode == 'native':
        # No resolver. The synthetic authority does not own example.test.
        matrix.config('native-off', work)
        args.extend(['--authority-config', work / 'authority.json'])
    return args


def exchange(transport, variant):
    if transport in ('doq', 'h3'):
        import s03_quic_peer
        return asyncio.run(s03_quic_peer.exchange(transport, variant, matrix.question('plain')))
    if transport == 'proxy-udp':
        return matrix.exchange('proxy' if variant == 'good' else 'proxy-drop')
    if transport == 'udp':
        return matrix.exchange('plain' if variant == 'good' else 'short')
    if transport == 'doh2' or variant == 'hybrid':
        return matrix.exchange(f'{transport}-{variant}')
    with socket.create_connection(('127.0.0.1', 54053), timeout=3) as tcp:
        if transport == 'dot':
            context = ssl.create_default_context(cafile='cert')
            context.set_alpn_protocols(['dot'])
            tcp = context.wrap_socket(tcp, server_hostname='s03.invalid')
        with tcp:
            if transport == 'proxy-tcp':
                tcp.sendall(b'PROXY TCP4 192.0.2.1 192.0.2.2 53001 53\r\n')
            if variant not in ('eof', 'length'):
                packet = matrix.question('tcp-ignore' if variant == 'ignore' else 'plain')
                tcp.sendall(len(packet).to_bytes(2, 'big') + packet)
            if variant == 'length':
                tcp.sendall(b'\x00\x0b')
            if variant in ('eof', 'ignore'):
                if transport == 'dot':
                    try:
                        tcp.unwrap().close()
                    except ssl.SSLEOFError:
                        return 'peer EOF'
                    return 'closed'
                tcp.shutdown(socket.SHUT_WR)
            with tcp.makefile('rb') as reader:
                prefix = reader.read(2)
                if not prefix:
                    return 'closed'
                if prefix != b'\x00\x1e':
                    raise ValueError('unexpected DNS frame prefix')
                return reader.read(30).hex()


def capture(case, work, binary, raw):
    mode, transport, variant = case.split('/')
    process = subprocess.Popen([binary, *command(mode, transport, variant, work)], cwd=work,
                               env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(2):
            line = process.stdout.readline()
            if b' listening on 127.0.0.1:54053' in line:
                break
        else:
            raise ValueError(f'{case} listener unavailable')
        outcome = exchange(transport, variant)
        time.sleep(0.15)
        process.send_signal(signal.SIGTERM)
        _, err = process.communicate(timeout=6)
        if err or process.returncode:
            raise ValueError(f'{case} daemon shutdown failed')
        return outcome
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
        import aioquic
        if socket.if_nameindex() != [(1, 'lo')] or aioquic.__version__ != '1.3.0':
            raise ValueError('capture requires unshare -Urn and aioquic 1.3.0')
        matrix.run('ip', 'link', 'set', 'lo', 'up')
        work = Path(tempfile.mkdtemp(prefix='s03-streams.', dir=ROOT / '.reference'))
        print(work, flush=True)
        matrix.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                   '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                   '-keyout', work / 'key', '-out', work / 'cert')
        record = dict(inputs=stream_inputs(ROOT), certificate_sha256=matrix.sha(work / 'cert'),
                      aioquic=aioquic.__version__, trials=[{}, {}])
    os.chdir(work)
    if record['inputs'] != stream_inputs(ROOT) or record['certificate_sha256'] != matrix.sha(work / 'cert'):
        raise ValueError('stream inputs changed')
    for n, trial in enumerate(record['trials']):
        for case in CASES:
            archive = work / f"{case.replace('/', '-')}-{n}.profraw.gz"
            with tempfile.TemporaryDirectory() as tmp:
                raw = Path(tmp) / 'daemon.profraw'
                if args.replay:
                    raw.write_bytes(gzip.decompress(archive.read_bytes()))
                    outcome = trial[case]['outcome']
                else:
                    outcome = capture(case, work, binary, raw)
                    archive.write_bytes(gzip.compress(raw.read_bytes(), compresslevel=1))
                if outcome != stream_expected(case):
                    raise ValueError(f'{case} outcome differs: {outcome}')
                row = dict(profile_sha256=matrix.sha(raw), outcome=outcome,
                           counts=matrix.branches(raw, binary, llvm, base['sites']))
                if args.replay and row != trial[case]:
                    raise ValueError(f'{case} replay differs')
                trial[case] = row
                print(n, case, flush=True)
    if not args.replay:
        (work / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    print(len(CASES) * 2, 'profiles')


if __name__ == '__main__':
    main()
