#!/usr/bin/env python3
"""Exercise UDP reply limits with a single local upstream and one request per process."""

import argparse
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess

import s03_matrix as matrix
from s03_daemon_loopback_policy import llvm_tools, run, sha


CASES = ('small', 'authority', 'answers', 'diagnostic', 'diagnostic-only')


def exchange(case, upstream):
    opt = bytes.fromhex('000029020000000000')
    question = matrix.question('plain')
    edns = case in ('answers', 'diagnostic', 'diagnostic-only')
    request = question if not edns else question[:11] + b'\x01' + question[12:] + opt + bytes(2)
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(4)
        client.connect(('127.0.0.1', 54053))
        client.send(request)
        packet, peer = upstream.recvfrom(4096)
        if len(packet) < len(question) or peer[0] != '127.0.0.1' or packet[12:len(question)].lower() != question[12:] or not packet[2] & 1:
            raise ValueError('unexpected upstream question')
        count = 32 if case in ('answers', 'diagnostic') else 1
        ns = 32 if case == 'authority' else 0
        data = b''.join(bytes.fromhex('c00c000100010000003c0004c00002') + bytes([53 + i]) for i in range(count))
        for i in range(ns):
            data += bytes.fromhex('c00c000200010000003c0006') + b'\x03' + f'n{i:02}'.encode() + b'\xc0\x0c'
        if edns:
            options = b''
            if case.startswith('diagnostic'):
                text = b'x' * 480 if case == 'diagnostic-only' else b''
                options = struct.pack('!HHH', 15, len(text) + 2, 3) + text
            data += opt + len(options).to_bytes(2, 'big') + options
        reply = packet[:2] + struct.pack('!5H', 0x8180, 1, count, ns, int(edns)) + packet[12:len(question)] + data
        upstream.sendto(reply, peer)
        wire = client.recv(4096)
        if select.select([client, upstream], [], [], .1)[0]:
            raise ValueError('duplicate client or upstream traffic')
        return dict(reply=wire.hex(), peer_requests=1, answers=count, authorities=ns, ede=case.startswith('diagnostic'))


def capture(binary, case, raw):
    with socket.socket(type=socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 54054))
        upstream.settimeout(4)
        proc = subprocess.Popen([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:54053',
                                 '--upstream-udp', '127.0.0.1:54054'], cwd=raw.parent,
                                env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            if not select.select([proc.stdout], [], [], 6)[0] or not proc.stdout.readline().startswith(b'admin listening on '):
                raise ValueError('missing admin listener')
            if (not select.select([proc.stdout], [], [], 6)[0]
                    or proc.stdout.readline().strip() != b'DNS listening on 127.0.0.1:54053'):
                raise ValueError('missing DNS listener')
            observation = exchange(case, upstream)
            proc.terminate()
            out, err = proc.communicate(timeout=6)
            if proc.returncode or out or err:
                raise ValueError('unclean daemon exit')
            return observation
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
    if base['binary_sha256'] != sha(binary):
        raise ValueError('release binary differs')
    work = directory / 'sections'
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh unshare -Urn namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
    report = dict(binary_sha256=sha(binary), map_sha256=sha(directory / 'map.json'),
                  collector_sha256=sha(Path(__file__)), trials=[{}, {}])
    llvm = llvm_tools()
    for n, trial in enumerate(report['trials']):
        for case in CASES:
            raw = work / f'{case}-{n}.profraw'
            log = raw.with_suffix('.json')
            if not args.replay:
                outcome = capture(binary, case, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
            row = json.loads(log.read_bytes())
            if row['profile_sha256'] != sha(raw):
                raise ValueError('UDP profile changed')
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            trial[case] = row
            print(n, case, row['outcome'], flush=True)
    if report['binary_sha256'] != sha(binary):
        raise ValueError('release binary changed')
    target = directory / 'sections.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('UDP replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
