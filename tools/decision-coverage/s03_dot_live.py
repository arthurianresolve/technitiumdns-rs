#!/usr/bin/env python3
"""Bound DoT process lifetime and measure idle reaper age admission."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_leases as leases
import s03_upstreams as upstream
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools
from s03_dot_live_cases import CASES, expected, inputs


def exchange(server, case):
    schedule = {'idle': [0], 'renew': [0, 5], 'age': [*range(0, 57, 8), 59]}[case]
    with ExitStack() as stack:
        start = time.monotonic()
        replies = []
        stream, reader = None, None
        for i, offset in enumerate(schedule):
            time.sleep(max(0, start + offset - time.monotonic()))
            client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            client.settimeout(4)
            client.connect(('127.0.0.1', 54053))
            query = bytearray(next(upstream.questions('default')))
            query[13] += i
            client.send(query)
            if i == 0:
                stream, reader = leases.connect(stack, server, 'tls')
            packet = reader.read(int.from_bytes(reader.read(2), 'big'))
            body = upstream.answer(packet, query, 'default')
            stream.sendall(len(body).to_bytes(2, 'big') + body)
            replies.append(client.recv(4096).hex())
        time.sleep(max(0, start + (61 if case == 'age' else 11) - time.monotonic()))
        if select.select([server], [], [], .05)[0]:
            raise ValueError('unexpected replacement DoT connection')
        stream.settimeout(.05)
        try:
            data = stream.recv(1)
            if data:
                raise ValueError('unsolicited DoT bytes')
            closed = [0]
        except socket.timeout:
            closed = []
        return dict(connections=1, replies=replies, closed=closed)


def observe(binary, case, folder, raw):
    start = time.monotonic_ns()
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('192.0.2.1', 54054))
        server.listen()
        server.settimeout(4)
        args = upstream.command(folder, 'tls', 'default', '192.0.2.1')
        proc = subprocess.Popen([binary, *args, '--dns-request-timeout-ms', '6000'], cwd=folder,
                                env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)), bufsize=0,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for marker in (b'admin listening on ', b':54053'):
                if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                    raise ValueError('DoT listener not ready')
            result = exchange(server, case)
            proc.terminate()
            out, err = proc.communicate(timeout=6)
            if proc.returncode or out or err:
                raise ValueError('unexpected DoT daemon exit')
            return result, time.monotonic_ns() - start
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
        raise ValueError('DoT daemon identities differ')
    if os.environ.get('LD_PRELOAD') or time.get_clock_info('monotonic').implementation != 'clock_gettime(CLOCK_MONOTONIC)':
        raise ValueError('DoT timing requires the unmodified Linux monotonic clock')
    work = directory / 'dot-live'
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'),
                    clock=time.get_clock_info('monotonic').implementation)
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        work.mkdir(mode=0o700)
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('DoT liveness inputs changed')
    report = dict(**identity, trials=[{}, {}])
    llvm = llvm_tools()
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        if not args.replay:
            upstream.setup(folder)
            os.chdir(folder)
        for n, trial in enumerate(report['trials']):
            for case in CASES:
                raw = work / (case + f'-{n}.profraw')
                log = raw.with_suffix('.json')
                if not args.replay:
                    control, ordinary_ns = observe(ordinary, case, folder, work / (case + f'-ordinary-{n}.profraw'))
                    outcome, instrumented_ns = observe(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome,
                                                   elapsed_ns=dict(ordinary=ordinary_ns, instrumented=instrumented_ns))))
                row = json.loads(log.read_bytes())
                lower, upper = (60, 70) if case == 'age' else (10, 20)
                if (sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case) or row['ordinary'] != expected(case)
                        or not all(type(t) is int and lower * 10**9 < t < upper * 10**9 for t in row['elapsed_ns'].values())):
                    raise ValueError((case, row, expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                row['extensions'] = matrix.branches(raw, binary, llvm, extension['sites'])
                trial[case] = row
                print(n, case, row['elapsed_ns'], flush=True)
    target = directory / 'dot-live.json'
    data = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('DoT liveness replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
