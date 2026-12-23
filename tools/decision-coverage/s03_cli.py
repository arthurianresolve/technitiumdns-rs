#!/usr/bin/env python3
"""Capture isolated CLI configuration cases on both pinned daemon builds."""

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
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

import s03_cli_cases as cases
from s03_cli_review import validate
from s03_daemon_loopback_policy import ROOT, llvm_tools, run, sha
from s03_matrix import branches


def arguments(name, folder):
    definition = cases.CASES[name]
    values = {key: str(folder / (key + '.json')) for key in ('forwarding', 'resolver', 'authority')}
    values.update(state=str(folder / 'state'), ca=str(folder / 'unused-ca.pem'))
    args = ['--admin-listen', '127.0.0.1:0']
    if definition['listener'] == 'dns':
        args.extend(('--dns-listen', '127.0.0.1:0'))
    return args + [values[token[1:]] if token.startswith('@') else token for token in definition['options']]


def observe(binary, name, directory, raw):
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        folder = Path(temp)
        for key in ('forwarding', 'resolver', 'authority'):
            (folder / (key + '.json')).write_text(json.dumps(getattr(cases, key.upper())))
        if cases.CASES[name]['seed_state']:
            state = folder / 'state'
            state.mkdir(mode=0o700)
            (state / 'authority.json').write_text(json.dumps(cases.AUTHORITY))
        # The CA case checks option presence with UDP routes. CA parsing and
        # TLS negotiation have their separate encrypted-route fixtures.
        (folder / 'unused-ca.pem').write_bytes(b'')
        process = subprocess.Popen([binary, *arguments(name, folder)], cwd=folder, bufsize=0,
                                   env=dict(os.environ, LLVM_PROFILE_FILE=str(raw), LC_ALL='C'),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        readiness = []
        try:
            if cases.CASES[name]['error'] is None:
                for label in cases.expected(name)['readiness']:
                    if not select.select([process.stdout], [], [], 8)[0]:
                        raise ValueError('CLI readiness timed out')
                    line = process.stdout.readline()
                    if not line:
                        break
                    prefix = (label + ' listening on 127.0.0.1:').encode()
                    if not line.startswith(prefix) or not re.fullmatch(rb'[1-9][0-9]*\n', line[len(prefix):]):
                        raise ValueError('CLI readiness endpoint differs')
                    if not 0 < int(line[len(prefix):]) <= 65535:
                        raise ValueError('CLI readiness port differs')
                    readiness.append(label)
                if readiness == cases.expected(name)['readiness']:
                    process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=8)
            if stdout:
                raise ValueError('unexpected CLI process output')
            return dict(exit=process.returncode, stderr=stderr.decode(), readiness=readiness)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def collect(binary, ordinary, directory, replay):
    base = json.loads((directory / 'map.json').read_bytes())
    extensions = json.loads((directory / 'transport-extensions.json').read_bytes())
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('CLI executable identities differ')
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=cases.inputs(ROOT),
                    map_sha256=sha(directory / 'map.json'), extensions_sha256=sha(directory / 'transport-extensions.json'))
    folder = directory / 'cli'
    if not replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('use a fresh network namespace')
        run('ip', 'link', 'set', 'lo', 'up')
        folder.mkdir(mode=0o700)
        (folder / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((folder / 'identity.json').read_bytes()):
        raise ValueError('CLI capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-cli-trials.v1', **identity,
                  review_status='pending independent review',
                  scope_status='configuration guards and startup only; no DNS exchange or protocol claim', trials=[{}, {}])
    llvm = llvm_tools()
    combined = [*base['sites'], *extensions['sites']]
    boundary = len(base['sites'])
    for trial, rows in enumerate(report['trials']):
        for name in cases.CASES:
            stem = name.replace('/', '-') + f'-{trial}'
            raw, log = folder / (stem + '.profraw'), folder / (stem + '.json')
            if not replay:
                ordinary_raw = folder / (stem + '-ordinary.profraw')
                control = observe(ordinary, name, folder, ordinary_raw)
                if ordinary_raw.exists():
                    raise ValueError('ordinary CLI daemon produced an instrumented profile')
                outcome = observe(binary, name, folder, raw)
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), ordinary=control, outcome=outcome)))
            row = json.loads(log.read_bytes())
            if sha(raw) != row['profile_sha256'] or row['outcome'] != cases.expected(name) or row['ordinary'] != cases.expected(name):
                raise ValueError((name, row, cases.expected(name)))
            measured = branches(raw, binary, llvm, combined)
            row['counts'], row['extensions'] = {}, {}
            for key, counts in measured.items():
                index, occurrence = map(int, key.split('.'))
                field, adjusted = ('counts', index) if index < boundary else ('extensions', index-boundary)
                row[field][f'{adjusted}.{occurrence}'] = counts
            rows[name] = row
            print(trial, name, flush=True)
    linked = json.loads((directory / 'linked.json').read_bytes())
    validate(ROOT, base, extensions, linked, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve(), args.replay)
    target = args.directory / 'cli.json'
    data = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('S03 CLI raw replay differs')
    else:
        target.write_text(data)
