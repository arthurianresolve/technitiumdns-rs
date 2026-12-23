#!/usr/bin/env python3
"""Measure PROXY trust and header boundaries in a fresh loopback namespace."""

import argparse
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile

import s03_matrix as matrix
import s03_streams as streams
from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools
from s03_proxy_cases import CASES, expected, header, inputs, rules, question


def exchange(case):
    packet = header(case)
    query = question('plain')
    if case.startswith('udp/'):
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.sendto(packet + query, ('127.0.0.1', 54053))
            if not select.select([client], [], [], .3)[0]:
                return 'silent'
            reply, source = client.recvfrom(4096)
            if source != ('127.0.0.1', 54053) or select.select([client], [], [], .02)[0]:
                raise ValueError('unexpected UDP source or duplicate reply')
            return reply.hex()
    with socket.create_connection(('127.0.0.1', 54053), timeout=3) as client:
        try:
            client.sendall(packet + len(query).to_bytes(2, 'big') + query)
            with client.makefile('rb') as reader:
                prefix = reader.read(2)
                if not prefix:
                    return 'closed'
                if len(prefix) != 2:
                    raise ValueError('partial TCP length')
                size = int.from_bytes(prefix, 'big')
                reply = reader.read(size)
                if len(reply) != size:
                    raise ValueError('partial DNS reply')
                return reply.hex()
        except (ConnectionResetError, BrokenPipeError):
            return 'closed'


def observe(binary, case, folder, raw):
    transport = 'proxy-udp' if case.startswith('udp/') else 'proxy-tcp'
    args = streams.command('native', transport, 'good', folder)
    offset = args.index('--proxy-trust')
    del args[offset:offset+2]
    for rule in rules(case):
        args.extend(['--proxy-trust', rule])
    proc = subprocess.Popen([binary, *args], cwd=folder, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        if not expected(case)['started']:
            out, err = proc.communicate(timeout=6)
            return dict(started=bool(out), client=None, exit=proc.returncode, stderr=err.decode().strip())
        for marker in (b'admin listening on ', b':54053'):
            if not select.select([proc.stdout], [], [], 5)[0] or marker not in proc.stdout.readline():
                raise ValueError('missing PROXY listener')
        client = exchange(case)
        proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out:
            raise ValueError('unexpected PROXY daemon output')
        return dict(started=True, client=client, exit=proc.returncode, stderr=err.decode().strip())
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
        raise ValueError('PROXY daemon identities differ')
    work = directory / 'proxy'
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'))
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('PROXY capture inputs changed')
    record = dict(**identity, trials=[{}, {}])
    llvm = llvm_tools()
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        folder = Path(temporary)
        for n, trial in enumerate(record['trials']):
            for case in CASES:
                raw = work / (case.replace('/', '-') + f'-{n}.profraw')
                log = raw.with_suffix('.json')
                if not args.replay:
                    control = observe(ordinary, case, folder, work / 'unexpected.profraw')
                    outcome = observe(binary, case, folder, raw)
                    log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
                row = json.loads(log.read_bytes())
                if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case) or row['ordinary'] != expected(case):
                    raise ValueError((case, row, expected(case)))
                row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
                row['extensions'] = matrix.branches(raw, binary, llvm, extension['sites'])
                trial[case] = row
                print(n, case, flush=True)
    target = directory / 'proxy.json'
    data = json.dumps(record, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('PROXY boundary replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
