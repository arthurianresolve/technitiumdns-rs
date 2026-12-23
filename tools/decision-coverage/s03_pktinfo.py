#!/usr/bin/env python3
"""Compare concrete and simulated unspecified packet information for D07."""

import argparse
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import time

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_pktinfo_cases import CASES, expected, inputs


def observe(binary, case, shim, raw):
    env = dict(os.environ, LD_PRELOAD=str(shim), S03_PKTINFO=case, LLVM_PROFILE_FILE=str(raw))
    args = [binary, *matrix.config('wild', raw.parent), '--dns-request-timeout-ms', '500']
    proc = subprocess.Popen(args, cwd=raw.parent, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)
    try:
        for marker in (b'admin listening on ', b'DNS listening on 0.0.0.0:54053'):
            if not select.select([proc.stdout], [], [], 5)[0] or not proc.stdout.readline().startswith(marker):
                raise ValueError('missing wildcard listener')
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.sendto(matrix.question('wild'), ('127.0.0.1', 54053))
            replies = []
            until = time.monotonic() + 1
            while select.select([client], [], [], max(0, until - time.monotonic()))[0]:
                packet, source = client.recvfrom(4096)
                if source != ('127.0.0.1', 54053) or replies:
                    raise ValueError('unexpected source or duplicate reply')
                replies.append(packet.hex())
        proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out or proc.returncode:
            raise ValueError('unexpected daemon exit')
        return dict(packet_info=err.decode().splitlines(), replies=replies)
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
    work = directory / 'pktinfo'
    shim = work / 'pktinfo.so'
    identity = work / 'identity.json'
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('daemon identity differs')
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
        run('cc', '-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', '-O2', '-o', shim, Path(__file__).with_suffix('.c'))
    report = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), map_sha256=sha(directory / 'map.json'),
                  shim_sha256=sha(shim), inputs=inputs(ROOT))
    if not args.replay:
        identity.write_text(json.dumps(report))
    if report != json.loads(identity.read_bytes()):
        raise ValueError('packet information inputs changed')
    llvm = llvm_tools()
    report['trials'] = [{}, {}]
    for n, trial in enumerate(report['trials']):
        for case in CASES:
            raw = work / f'{case}-{n}.profraw'
            log = raw.with_suffix('.json')
            if not args.replay:
                control = observe(ordinary, case, shim, work / 'unexpected.profraw')
                outcome = observe(binary, case, shim, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
            row = json.loads(log.read_bytes())
            if (sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case)
                    or row['ordinary'] != expected(case)):
                raise ValueError((case, row, expected(case)))
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            trial[case] = row
    target = directory / 'pktinfo.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('packet information replay differs')
    else:
        target.write_text(encoded)


if __name__ == '__main__':
    main()
