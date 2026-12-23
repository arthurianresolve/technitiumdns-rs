#!/usr/bin/env python3
"""Measure ordinary and instrumented daemon handling of opaque private records."""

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
from s03_public_cases import CASES, expected, inputs, question, response


def exchange(client, peer, case):
    client.connect(('127.0.0.1', 54053))
    client.send(question('plain'))
    packet, source = peer.recvfrom(4096)
    if packet != question('plain') or source[0] != '127.0.0.1':
        raise ValueError('unexpected upstream question')
    reply = response(case)
    peer.sendto(reply, source)
    replies = []
    # Observe the full client budget plus a margin, including silent cases.
    until = time.monotonic() + 1
    while ready := select.select([client, peer], [], [], max(0, until - time.monotonic()))[0]:
        if peer in ready or replies:
            raise ValueError('duplicate upstream or client packet')
        replies.append(client.recv(4096).hex())
    return dict(peer_questions=[packet.hex()], peer_reply=reply.hex(), client_replies=replies)


def observe(binary, case, raw):
    with socket.socket(type=socket.SOCK_DGRAM) as client, socket.socket(type=socket.SOCK_DGRAM) as peer:
        peer.bind(('127.0.0.1', 54054))
        peer.settimeout(3)
        args = [*matrix.config('peer-v4', raw.parent), '--dns-request-timeout-ms', '500']
        proc = subprocess.Popen([binary, *args], cwd=raw.parent, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            for marker in (b'admin listening on ', b'DNS listening on 127.0.0.1:54053'):
                if not select.select([proc.stdout], [], [], 5)[0] or not proc.stdout.readline().startswith(marker):
                    raise ValueError('missing daemon listener')
            outcome = exchange(client, peer, case)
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
    work = directory / 'public'
    identity = work / 'identity.json'
    report = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), map_sha256=sha(directory / 'map.json'),
                  inputs=inputs(ROOT))
    if report['binary_sha256'] != base['binary_sha256']:
        raise ValueError('binary differs')
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
        identity.write_text(json.dumps(report))
    if report != json.loads(identity.read_bytes()):
        raise ValueError('public boundary inputs changed')
    llvm = llvm_tools()
    report['trials'] = [{}, {}]
    for n, trial in enumerate(report['trials']):
        for case in CASES:
            raw = work / f'{case}-{n}.profraw'
            log = raw.with_suffix('.json')
            if not args.replay:
                control = observe(ordinary, case, work / 'unexpected.profraw')
                outcome = observe(binary, case, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
            row = json.loads(log.read_bytes())
            if (sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case)
                    or row['ordinary'] != expected(case)):
                raise ValueError((case, row, expected(case)))
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            trial[case] = row
            print(n, case, flush=True)
    target = directory / 'public.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('public boundary replay differs')
    else:
        target.write_text(encoded)


if __name__ == '__main__':
    main()
