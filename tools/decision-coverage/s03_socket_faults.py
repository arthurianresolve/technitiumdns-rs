#!/usr/bin/env python3
"""Exercise listener errors on a disposable, loopback-only Linux daemon."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_streams as streams
from s03_daemon_loopback_policy import llvm_tools, run, sha
from s03_socket_cases import CASES, expected, fault, inputs


def tcp(case):
    _, transport, variant = case.split('/')
    if variant in ('write', 'zero'):
        return streams.exchange(transport, 'good')
    if variant in ('hold', 'release'):
        with socket.create_connection(('127.0.0.1', 54053), timeout=3) as first:
            time.sleep(.1)
            with socket.create_connection(('127.0.0.1', 54053), timeout=3) as second:
                time.sleep(.07)
                if variant == 'release':
                    first.close()
                second.settimeout(.55)
                try:
                    if second.recv(1):
                        raise ValueError('unexpected pre-frame data')
                    return 'closed'
                except socket.timeout:
                    return 'pending'
    with socket.create_connection(('127.0.0.1', 54053), timeout=3) as client:
        if variant == 'fatal':
            try:
                if client.recv(1):
                    raise ValueError('fatal accept returned data')
            except ConnectionResetError:
                pass
            return 'closed'
        client.settimeout(.3)
        try:
            if client.recv(1):
                raise ValueError('unexpected pre-frame data')
            return 'closed'
        except socket.timeout:
            return 'pending'


def udp(case):
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(.35)
        client.sendto(matrix.question('trunc' if case.endswith('truncated') else 'plain'), ('127.0.0.1', 54053))
        try:
            reply, peer = client.recvfrom(4096)
        except socket.timeout:
            return 'silent'
        if peer != ('127.0.0.1', 54053) or select.select([client], [], [], .05)[0]:
            raise ValueError('unexpected source or duplicate UDP response')
        return reply.hex()


def capacity(variant):
    # All held queries share one upstream request. A separate IP with no
    # active work issues an RD=0 question, so the per-peer guard stays true.
    with socket.socket(type=socket.SOCK_DGRAM) as peer, socket.socket(type=socket.SOCK_DGRAM) as held, \
            socket.socket(type=socket.SOCK_DGRAM) as probe:
        peer.bind(('127.0.0.1', 54054))
        peer.settimeout(2)
        held.connect(('127.0.0.1', 54053))
        probe.bind(('127.0.0.2', 0))
        probe.connect(('127.0.0.1', 54053))
        query = matrix.question('plain')
        for i in range(128 if variant == 'full' else 127):
            held.send(i.to_bytes(2, 'big') + query[2:])
            if not i and peer.recv(4096)[12:30].lower() != query[12:]:
                raise ValueError('first question differs')
            time.sleep(.001)
        probe.send(matrix.question('native-rd0'))
        ready = select.select([probe, peer, held], [], [], .25)[0]
        if peer in ready or held in ready:
            raise ValueError('extra peer request or early completion')
        return ['held', probe.recv(4096).hex() if probe in ready else 'silent']


def observe(binary, case, work, raw):
    mode, transport, variant = case.split('/')
    args = streams.command(mode, transport, variant, work)
    if variant in ('hold', 'release'):
        args.extend(['--dns-slots-per-peer', '1'])
    if variant in ('available', 'full'):
        args.extend(['--dns-slots-per-peer', '128', '--upstream-udp', '127.0.0.1:54054'])
    elif transport == 'udp':
        args[args.index('--dns-listen') + 1] = '0.0.0.0:54053'
    trace = raw.with_suffix('.trace')
    command = ['strace', '-D', '-o', trace, '-e', 'trace=network,writev']
    scenario = fault(case)
    if scenario:
        command.extend(['-e', 'inject=' + scenario])
    proc = subprocess.Popen([*command, binary, *args], cwd=work, bufsize=0,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw)))
    try:
        for marker in (b'admin listening on ', b':54053'):
            if not select.select([proc.stdout], [], [], 6)[0] or marker not in proc.stdout.readline():
                raise ValueError(f'{case} missing readiness')
        if variant in ('available', 'full'):
            result = capacity(variant)
        else:
            result = udp(case) if transport == 'udp' else tcp(case)
        if variant not in ('fatal', 'receive-error'):
            time.sleep(.08)
            proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out:
            raise ValueError('unexpected output')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    lines = trace.read_text().splitlines()
    injected = [line for line in lines if '(INJECTED)' in line]
    delayed = variant in ('hold', 'release')
    if delayed:
        accepts = [x for x in lines if x.startswith('accept4(')]
        if (len(accepts) < 3 or 'EAGAIN' not in accepts[1]
                or not re.search(r'= [0-9]+$', accepts[0])
                or not re.search(r'= [0-9]+ \(DELAYED\)$', accepts[2])):
            raise ValueError('unexpected accept order')
    if len(injected) != int(bool(scenario) and not delayed):
        raise ValueError(f'{case} injection count differs')
    if scenario and not delayed:
        line, = injected
        call, change, _ = scenario.split(':')
        value = change.split('=')[1]
        if not line.startswith(call + '(') or not re.search(r'= (?:-1 )?' + value + r'\b', line):
            raise ValueError(f'{case} injected result differs')
        if variant == 'nodelay' and 'SOL_TCP, TCP_NODELAY' not in line:
            raise ValueError('incorrect socket option')
        if variant in ('local', 'nodelay'):
            accepted, = [int(m[1]) for x in lines if (m := re.match(r'accept4\(.* = (\d+)$', x))]
            if not line.startswith(f'{call}({accepted},'):
                raise ValueError('wrong accepted descriptor')
    return dict(injection=scenario, client=result, exit=proc.returncode, stderr=err.decode().strip(),
                sends=sum(x.startswith('sendmsg(') for x in lines))


def collect(binary, ordinary, work):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise ValueError('requires fresh unshare -Urn')
    run('ip', 'link', 'set', 'lo', 'up')
    work.mkdir(mode=0o700)
    record = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(matrix.ROOT),
                  strace=run('strace', '-V').splitlines()[0], trials=[{}, {}])
    with tempfile.TemporaryDirectory(dir=work) as directory:
        folder = Path(directory)
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
            '-keyout', folder / 'key', '-out', folder / 'cert')
        for n, trial in enumerate(record['trials']):
            for case in CASES:
                name = case.replace('/', '-') + f'-{n}'
                raw = work / (name + '.profraw')
                control = observe(ordinary, case, folder, work / (name + '-ordinary.profraw'))
                observation = observe(binary, case, folder, raw)
                if observation != control or observation != expected(case):
                    raise ValueError((case, observation, control, expected(case)))
                trial[case] = dict(outcome=observation, ordinary=control, profile_sha256=sha(raw))
                print(n, case, flush=True)
    (work / 'capture.json').write_text(json.dumps(record) + '\n')


def measure(binary, ordinary, directory):
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'faults'
    report = json.loads((work / 'capture.json').read_bytes())
    if (sha(binary) != report['binary_sha256'] or sha(binary) != base['binary_sha256']
            or sha(ordinary) != report['ordinary_sha256'] or inputs(matrix.ROOT) != report['inputs']):
        raise ValueError('socket capture inputs changed')
    report['map_sha256'] = sha(directory / 'map.json')
    llvm = llvm_tools()

    def process(item):
        n, case = item
        raw = work / (case.replace('/', '-') + f'-{n}.profraw')
        row = report['trials'][n][case]
        if sha(raw) != row['profile_sha256']:
            raise ValueError('socket profile changed')
        row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(process, [(n, case) for n in range(2) for case in CASES]))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, ordinary, directory = args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve()
    target = directory / 'faults.json'
    if not args.replay:
        collect(binary, ordinary, directory / 'faults')
    report = measure(binary, ordinary, directory)
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('socket fault replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')
