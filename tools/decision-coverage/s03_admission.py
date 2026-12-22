#!/usr/bin/env python3
"""Measure per-peer limits and setup guards on the pinned S03 daemon."""

import argparse
import asyncio
import json
import lzma
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_streams as streams
from s03_admission_stimuli import CASES, admission_expected, admission_inputs


ROOT = matrix.ROOT
REPORT = ROOT / 'evidence/s03/daemon-admission.json'
ADDRESS = ('127.0.0.1', 54053)


def command(mode, transport, variant, work):
    if mode == 'destination':
        return matrix.config('wild', work)
    if mode == 'start':
        repeat = 1 if variant == 'one' else 2
        if transport in ('tls', 'https', 'quic'):
            args = matrix.config('fwd-' + transport, work)
            path = work / 'forward.json'
            config = json.loads(path.read_bytes())
            if repeat == 2:
                endpoints = config['forwarders'][0]['forwarderAddresses']
                endpoints.append(endpoints[0].replace('127.0.0.1', '127.0.0.2'))
                path.write_text(json.dumps(config))
            return args
        args = matrix.config('dot-good' if transport == 'hybrid' else 'peer-v4', work)
        flag = {'hybrid': ['--tls-require-hybrid'], 'v4': ['--outbound-v4', '127.0.0.1'],
                'v6': ['--outbound-v6', '::1']}[transport]
        return args + flag * repeat
    args = streams.command(mode, transport, variant, work)
    if transport != 'h3':
        args.extend(['--dns-slots-per-peer', '1' if variant == 'one' else '2'])
    if transport == 'udp':
        if mode == 'native':
            args.extend(['--resolver-config', work / 'resolver.json'])
        else:
            args.extend(['--upstream-udp', '127.0.0.1:54054'])
    return args


async def quic(transport, variant):
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    from s03_quic_peer import Peer

    def connection():
        config = QuicConfiguration(is_client=True, alpn_protocols=[transport],
                                   server_name='s03.invalid', cafile='cert')
        return connect(*ADDRESS, configuration=config, create_protocol=Peer)

    async with connection() as first:
        if transport == 'doq':
            try:
                async with connection():
                    return 'connected'
            except ConnectionError:
                return 'refused'
        if variant == 'empty':
            first.h3.send_headers(0, [(b':method', b'POST'), (b':scheme', b'https'),
                                      (b':authority', b's03.invalid'), (b':path', b'/dns-query'),
                                      (b'content-type', b'application/dns-message')], end_stream=True)
            first.transmit()
        else:
            first.send('h3', 'small', matrix.question('plain'))
        return await asyncio.wait_for(first.result, 4)


def receive(client):
    client.settimeout(0.3)
    try:
        return client.recv(4096).hex()
    except socket.timeout:
        return 'silent'


def exchange(mode, transport, variant):
    if mode == 'start':
        return [0, 'ready']
    if transport in ('doq', 'h3'):
        return asyncio.run(asyncio.wait_for(quic(transport, variant), 5))
    if mode == 'destination':
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
            target = ('224.0.0.1', 54053) if variant == 'multicast' else ADDRESS
            client.sendto(matrix.question('plain'), target)
            return receive(client)
    if transport == 'udp':
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            peer.bind(('127.0.0.1', 54054))
            peer.settimeout(2)
            client.connect(ADDRESS)
            client.send(matrix.question('plain'))
            if peer.recv(4096)[12:30].lower() != matrix.question('plain')[12:]:
                raise ValueError('first request did not reach resolver')
            client.send(matrix.question('native-rd0'))
            return ['held', receive(client)]
    with socket.create_connection(ADDRESS, timeout=2) as first, \
            socket.create_connection(ADDRESS, timeout=2) as second:
        # Keep both clients idle, before even the first protocol byte.
        outcome = receive(second)
        if receive(first) != 'silent' or outcome not in ('', 'silent'):
            raise ValueError('unexpected idle client activity')
        return 'closed' if outcome == '' else 'open'


def capture(binary, work, case, raw):
    parts = case.split('/')
    args = command(*parts, work)
    process = subprocess.Popen([binary, *args], cwd=work, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
    try:
        for _ in range(2):
            line = process.stdout.readline()
            if b' listening on ' in line and b'54053' in line:
                result = exchange(*parts)
                time.sleep(0.1)
                process.send_signal(signal.SIGTERM)
                _, err = process.communicate(timeout=6)
                if err or process.returncode:
                    raise ValueError(f'{case} shutdown failure: {err}')
                return result
        _, err = process.communicate(timeout=6)
        if err.startswith(b'tdnsd: Usage: tdnsd [--admin-listen ') and process.returncode == 2:
            return [2, 'usage']
        raise ValueError(f'{case} startup failure: {err}')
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
        matrix.run('ip', 'link', 'set', 'lo', 'multicast', 'on')
        work = Path(tempfile.mkdtemp(prefix='s03-admission.', dir=ROOT / '.reference'))
        print(work, flush=True)
        matrix.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                   '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                   '-keyout', work / 'key', '-out', work / 'cert')
        record = dict(inputs=admission_inputs(ROOT), certificate_sha256=matrix.sha(work / 'cert'),
                      aioquic=aioquic.__version__, trials=[{}, {}])
    os.chdir(work)
    if record['inputs'] != admission_inputs(ROOT) or record['certificate_sha256'] != matrix.sha(work / 'cert'):
        raise ValueError('admission inputs changed')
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
                    if outcome != admission_expected(case):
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
