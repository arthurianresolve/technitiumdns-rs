#!/usr/bin/env python3
"""Measure ephemeral listener retries with isolated Linux bind failures."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import time

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools, run
from s03_bind_cases import CASES, expected, fault, inputs


def bindings(text):
    sockets, records = {}, []
    for line in text.splitlines():
        if line.startswith('socket('):
            match = re.fullmatch(r'socket\(AF_INET, SOCK_(STREAM|DGRAM)(?:\|[A-Z_]+)*, IPPROTO_IP\) = (\d+)', line)
            if not match:
                raise ValueError('unexpected socket creation')
            sockets[int(match[2])] = match[1]
        elif line.startswith(('bind(', 'getsockname(')):
            match = re.fullmatch(r'(bind|getsockname)\((\d+), \{sa_family=AF_INET, sin_port=htons\((\d+)\), '
                                 r'sin_addr=inet_addr\("127\.0\.0\.1"\)\}, (?:16|\[128 => 16\])\) = (.*)', line)
            if not match:
                raise ValueError('unexpected socket address')
            call, fd, port, result = match.groups()
            fd, port = int(fd), int(port)
            if call == 'bind' and fd not in sockets:
                raise ValueError('bind has no observed socket creation')
            records.append((call, fd, port, result, sockets.get(fd)))
    if not records or records[0][0::2] != ('bind', 0, 'STREAM') or records[0][3] != '0':
        raise ValueError('unexpected admin bind')
    admin = records.pop(0)[1]
    attempts = []
    while records and records[0][0] == 'bind':
        tcp, name, udp = records[:3]
        del records[:3]
        if (tcp[0] != 'bind' or tcp[3:] != ('0', 'STREAM') or name[:2] != ('getsockname', tcp[1])
                or not name[2] or name[3:] != ('0', 'STREAM') or udp[0] != 'bind' or udp[4] != 'DGRAM'
                or udp[1] in (admin, tcp[1]) or udp[2] != name[2]):
            raise ValueError('bind did not target the selected TCP port over UDP')
        error = None
        if udp[3] != '0':
            match = re.fullmatch(r'-1 (EADDRINUSE|EACCES) \([^\n]+\) \(INJECTED\)', udp[3])
            if not match:
                raise ValueError('unexpected UDP bind result')
            error = match[1]
        attempts.append(dict(tcp_port=tcp[2], udp_matches_tcp=True, error=error))
        if error is None:
            break
    if not attempts or any(record[0] != 'getsockname' or record[3] != '0' for record in records):
        raise ValueError('unexpected remaining bind records')
    return attempts


def observe(binary, case, work, raw):
    port = 54053 if case.startswith('fixed/') else 0
    trace = raw.with_suffix('.trace')
    proc = subprocess.Popen(['strace', '-D', '-o', trace, '-e', 'trace=socket,bind,getsockname',
                             '-e', 'inject=' + fault(case), binary, '--admin-listen', '127.0.0.1:0',
                             '--dns-listen', f'127.0.0.1:{port}'], cwd=work, bufsize=0,
                            env=dict(os.environ, LLVM_PROFILE_FILE=str(raw), LC_ALL='C'),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ready, client = [], None
    try:
        for marker in (b'admin listening on ', b'DNS listening on '):
            if not select.select([proc.stdout], [], [], 6)[0]:
                raise ValueError('bind process did not finish or become ready')
            line = proc.stdout.readline()
            if not line:
                break
            if not line.startswith(marker + b'127.0.0.1:'):
                raise ValueError('unexpected bind readiness output')
            ready.append(line)
        if len(ready) == 2:
            endpoint = ('127.0.0.1', int(ready[-1].rsplit(b':', 1)[1]))
            client = {}
            with socket.socket(type=socket.SOCK_DGRAM) as udp:
                udp.settimeout(2)
                udp.sendto(matrix.question('plain'), endpoint)
                reply, source = udp.recvfrom(4096)
                if source != endpoint or select.select([udp], [], [], .05)[0]:
                    raise ValueError('unexpected UDP reply source or duplicate reply')
                client['udp'] = reply.hex()
            with socket.create_connection(endpoint, timeout=2) as tcp:
                packet = matrix.question('plain')
                tcp.sendall(len(packet).to_bytes(2, 'big') + packet)
                with tcp.makefile('rb') as reader:
                    prefix = reader.read(2)
                    if len(prefix) != 2:
                        raise ValueError('missing TCP frame')
                    client['tcp'] = reader.read(int.from_bytes(prefix, 'big')).hex()
            time.sleep(.05)
            proc.terminate()
        out, err = proc.communicate(timeout=6)
        if out:
            raise ValueError('unexpected later bind output')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    attempts = bindings(trace.read_text())
    return dict(injection=fault(case), requested_port=port, attempts=attempts,
                admin_ready=bool(ready), dns_ready=len(ready) == 2,
                exit=proc.returncode, stderr=err.decode().strip(), client=client)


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
        raise ValueError('bind daemon identities differ')
    work = directory / 'bind'
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'),
                    strace=run('strace', '-V').splitlines()[0])
    if not args.replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        work.mkdir(mode=0o700)
        (work / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('bind capture inputs changed')
    report = dict(**identity, trials=[{}, {}])
    llvm = llvm_tools()
    for n, trial in enumerate(report['trials']):
        for case in CASES:
            raw = work / (case.replace('/', '-') + f'-{n}.profraw')
            log = raw.with_suffix('.json')
            if not args.replay:
                control = observe(ordinary, case, work, work / (case.replace('/', '-') + f'-ordinary-{n}.profraw'))
                outcome = observe(binary, case, work, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
            row = json.loads(log.read_bytes())
            if sha(raw) != row['profile_sha256'] or row['outcome'] != expected(case) or row['ordinary'] != expected(case):
                raise ValueError((case, row, expected(case)))
            # Recheck the retained syscall trace as well as the derived outcome.
            if bindings(raw.with_suffix('.trace').read_text()) != row['outcome']['attempts']:
                raise ValueError('bind trace differs from observation')
            row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
            row['extensions'] = matrix.branches(raw, binary, llvm, extension['sites'])
            trial[case] = row
            print(n, case, flush=True)
    target = directory / 'bind.json'
    data = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('bind retry replay differs')
    else:
        target.write_text(data)


if __name__ == '__main__':
    main()
