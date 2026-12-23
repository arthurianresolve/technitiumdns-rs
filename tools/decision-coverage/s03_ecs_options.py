#!/usr/bin/env python3
"""Capture ECS option paths on the archived instrumented and packaged daemons."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

import s03_ecs_options as cases
from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_matrix import branches


def observe(binary, case, raw):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        peer.bind(('127.0.0.1', 0))
        client.bind(('127.0.0.1', 0))
        process = subprocess.Popen([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                                    '--upstream-udp', f'127.0.0.1:{peer.getsockname()[1]}'],
                                   cwd=raw.parent, bufsize=0, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=dict(os.environ, LLVM_PROFILE_FILE=str(raw), LC_ALL='C'))
        try:
            for label in ('admin', 'DNS'):
                if not select.select([process.stdout], [], [], 8)[0]:
                    raise ValueError('ECS daemon readiness timed out')
                line = process.stdout.readline()
                matched = re.fullmatch((label + r' listening on 127\.0\.0\.1:([1-9][0-9]*)\n').encode(), line)
                if matched is None or not 0 < int(matched[1]) <= 65535:
                    raise ValueError('ECS daemon readiness differs')
                if label == 'DNS':
                    destination = ('127.0.0.1', int(matched[1]))
            query = cases.query(case)
            client.sendto(query, destination)
            response, requests, replies = None, [], []
            # First obtain the reply (and, for accepted controls, complete the
            # independently prescribed peer exchange). Then monitor both
            # sockets for a full quiet window, including rejected requests.
            deadline, quiet = time.monotonic() + 5, None
            while True:
                remaining = (quiet if quiet is not None else deadline) - time.monotonic()
                if remaining <= 0:
                    if response is None:
                        raise ValueError('ECS client response timed out')
                    break
                ready, _, _ = select.select([peer, client], [], [], remaining)
                for sock in ready:
                    packet, source = sock.recvfrom(65535)
                    if sock is peer:
                        if case not in ('empty', 'single') or requests or packet != query:
                            raise ValueError('ECS peer received unexpected DNS work')
                        answer = cases.peer_reply(case)
                        requests.append(packet.hex())
                        replies.append(answer.hex())
                        peer.sendto(answer, source)
                    else:
                        if response is not None or source != destination:
                            raise ValueError('ECS client got an extra reply or wrong source')
                        response = packet.hex()
                        quiet = time.monotonic() + cases.WINDOW_MS / 1000
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=8)
            if stdout:
                raise ValueError('ECS daemon produced unexpected output')
            return dict(response_hex=response, query_hex=query.hex(), peer_queries=requests, peer_replies=replies,
                        observation_window_ms=cases.WINDOW_MS, reply_source_matches=True,
                        exit=process.returncode, stderr=stderr.decode())
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


def collect(binary, ordinary, directory, replay):
    read = lambda name: json.loads((directory / (name + '.json')).read_bytes())
    base, extensions, shared, linked = (read(name) for name in ('map', 'transport-extensions', 'shared-inventory', 'linked'))
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('ECS daemon executable identity differs')
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=cases.inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'),
                    shared_sha256=sha(directory / 'shared-inventory.json'))
    folder = directory / 'ecs-options'
    if not replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('ECS capture requires a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        folder.mkdir(mode=0o700)
        (folder / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((folder / 'identity.json').read_bytes()):
        raise ValueError('ECS capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-ecs-option-trials.v1', **identity,
                  review_status='pending independent review', scope_status=cases.SCOPE, trials=[{}, {}])
    llvm = llvm_tools()
    mappings = (base, extensions, shared)
    combined = [site for mapping in mappings for site in mapping['sites']]
    boundaries = (len(base['sites']), len(base['sites']) + len(extensions['sites']))
    for trial, rows in enumerate(report['trials']):
        for case in cases.CASES:
            raw, log = (folder / f'{case}-{trial}{suffix}' for suffix in ('.profraw', '.json'))
            if not replay:
                ordinary_raw = folder / f'{case}-{trial}-ordinary.profraw'
                control = observe(ordinary, case, ordinary_raw)
                if ordinary_raw.exists():
                    raise ValueError('ordinary ECS daemon produced an instrumented profile')
                outcome = observe(binary, case, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
            row = json.loads(log.read_bytes())
            if sha(raw) != row['profile_sha256'] or row['outcome'] != cases.expected(case) or row['ordinary'] != cases.expected(case):
                raise ValueError((case, row, cases.expected(case)))
            row.update(counts={}, extensions={}, shared={})
            for key, counts in branches(raw, binary, llvm, combined).items():
                index, occurrence = map(int, key.split('.'))
                if index < boundaries[0]:
                    field, offset = 'counts', 0
                elif index < boundaries[1]:
                    field, offset = 'extensions', boundaries[0]
                else:
                    field, offset = 'shared', boundaries[1]
                row[field][f'{index-offset}.{occurrence}'] = counts
            rows[case] = row
            print(trial, case, flush=True)
    cases.validate(ROOT, base, extensions, linked, shared, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve(), args.replay)
    target = args.directory / 'ecs-options.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('S03 ECS raw replay differs')
    else:
        target.write_text(encoded)
