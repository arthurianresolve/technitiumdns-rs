#!/usr/bin/env python3
"""Exercise controlled resolver, address and DoQ configuration cases on an isolated loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile

import s03_matrix as matrix
from s03_extra_stimuli import CASES, SOURCES, expected, query
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools


def arguments(work, case):
    args = ['--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:54053']
    if case.startswith('doq-'):
        if case in ('doq-on', 'doq-off'):
            config = work / 'forward.json'
            config.write_text('{"networkGroupMap":{},"forwarders":[],"groups":[]}')
            args.extend(['--forwarding-config', config])
        if case != 'doq-off':
            args.append('--forwarder-doq-reuse')
        if case == 'doq-twice':
            args.append('--forwarder-doq-reuse')
        return args
    if not case.endswith('-off'):
        args.extend(['--upstream-udp', '127.0.0.1:54054'])
    if case in SOURCES:
        args.extend(['--outbound-v' + case[3], SOURCES[case]])
    if case in ('allow', 'allow-off', 'deny'):
        policy = work / 'policy.json'
        policy.write_text(json.dumps({'clients': ['127.0.0.2/32' if case == 'deny' else '127.0.0.1/32'],
                                      'cache_directory': str(work / 'cache'),
                                      'advanced': {'groups': [{'name': 'empty'}]}}))
        args.extend(['--blocking-config', policy])
    return args


def exchange(case, upstream):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        if case == 'nonloopback':
            client.bind(('192.0.2.1', 0))
        client.connect(('127.0.0.1', 54053))
        client.send(query(case))
        available = select.select([client, upstream], [], [], 4)[0]
        count = 0
        if upstream in available:
            packet, address = upstream.recvfrom(65535)
            if packet != query(case):
                raise ValueError('unexpected upstream question')
            upstream.sendto(bytes.fromhex('530181800001000100000000') + packet[12:]
                            + bytes.fromhex('c00c000100010000003c0004c0000235'), address)
            count = 1
        return [client.recv(65535).hex(), count]


def observe(binary, case, work, raw):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 54054))
        process = subprocess.Popen([binary, *arguments(work, case)], cwd=work, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        try:
            if not select.select([process.stdout], [], [], 8)[0]:
                raise ValueError('startup timed out')
            first = process.stdout.readline()
            if first:
                if not first.startswith(b'admin listening on ') or process.stdout.readline().strip() != b'DNS listening on 127.0.0.1:54053':
                    raise ValueError('listener startup differs')
                verdict = 'ready' if case in SOURCES or case.startswith('doq-') else exchange(case, upstream)
                process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=8)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        if stdout or select.select([upstream], [], [], 0)[0]:
            raise ValueError('unexpected output or additional upstream traffic')
        if not first and process.returncode == 2:
            if stderr.startswith(b'tdnsd: Usage: tdnsd '):
                return 'usage'
            return {b'tdnsd: invalid configured DNS source address\n': 'invalid source',
                    b'tdnsd: --forwarder-doq-reuse requires --forwarding-config\n': 'missing forwarding'}[stderr]
        if not first or process.returncode or stderr:
            raise ValueError((case, process.returncode, stderr))
        return verdict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('work', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, work = args.binary.resolve(), args.work.resolve()
    base = json.loads((work / 'map.json').read_bytes())
    if base['binary_sha256'] != sha(binary):
        raise ValueError('daemon differs')
    llvm = llvm_tools()
    output = work / 'extra'
    record = dict(map_sha256=sha(work / 'map.json'), collector_sha256=sha(Path(__file__)),
                  stimuli_sha256=sha(ROOT / 'tools/reference/s03_extra_stimuli.py'), trials=[{}, {}])
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh unshare -Urn namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        run('ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
        output.mkdir()
    for n, trial in enumerate(record['trials']):
        for case in CASES:
            raw = output / f'{case}-{n}.profraw'
            log = raw.with_suffix('.json')
            if not args.replay:
                with tempfile.TemporaryDirectory(dir=output) as temp:
                    outcome = observe(binary, case, Path(temp), raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
            row = json.loads(log.read_bytes())
            if row['profile_sha256'] != sha(raw) or row['outcome'] != expected(case):
                raise ValueError((case, row, expected(case)))
            trial[case] = row
            print(n, case, flush=True)

    def measure(task):
        n, case = task
        raw = output / f'{case}-{n}.profraw'
        record['trials'][n][case]['counts'] = matrix.branches(raw, binary, llvm, base['sites'])

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(measure, [(n, case) for n in range(2) for case in CASES]))
    report = work / 'extra.json'
    if args.replay:
        if json.loads(report.read_bytes()) != record:
            raise ValueError('supplement replay differs')
    else:
        report.write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
