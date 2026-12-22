#!/usr/bin/env python3
"""Validate two isolated Rust handler-counter observations for Q045."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / 'tools/transport/destination-counter'
EXPECTED = {
    'wildcard4': {'127.0.0.2': 1, '127.0.0.3': 1},
    'concrete4': {'127.0.0.2': 2},
    'wildcard6': {'[::1]': 1, '[fe80::53%1]': 1},
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    actual = {mode: {} for mode in EXPECTED}
    ports = {}
    for line in path.read_text().splitlines():
        mode, destination, count = line.split('\t')
        address, port = destination.rsplit(':', 1)
        if mode not in actual or address in actual[mode] or not 0 < int(port) < 65536:
            raise ValueError('invalid or duplicate destination counter')
        if mode in ports and ports[mode] != port:
            raise ValueError('destinations in one listener used different ports')
        ports[mode] = port
        actual[mode][address] = int(count)
    if actual != EXPECTED:
        raise ValueError(f'wrong internal destination counts: {actual}')
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    observations = [read(args.run / f'{run}.tsv') for run in ('a', 'b')]
    if observations[0] != observations[1]:
        raise ValueError('independent destination counter runs differ')
    inputs = ('crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
              str(HARNESS.relative_to(ROOT)), str(Path(__file__).resolve().relative_to(ROOT)))
    dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', *inputs],
        cwd=ROOT, text=True,
    )
    if dirty:
        raise ValueError('destination counter source is dirty or untracked')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    crate_tree = subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip()
    record = {
        'case': 'S03-UDP-DEST-001',
        'observer': 'tdns-transport::serve_udp handler',
        'commit': commit,
        'crate_tree': crate_tree,
        'binary_sha256': digest(args.binary),
        'compiler': subprocess.check_output(['rustc', '+1.99.1', '-vV'], text=True).splitlines(),
        'inputs_sha256': {str(path.relative_to(ROOT)): digest(path) for path in (
            HARNESS / 'Cargo.toml', HARNESS / 'Cargo.lock', HARNESS / 'src/main.rs', Path(__file__).resolve()
        )},
        'runs': observations,
    }
    (args.run / 'summary.json').write_text(json.dumps(record, indent=2) + '\n')
    print('Q045 Rust handler counters: two isolated runs, all five destination counts matched')


if __name__ == '__main__':
    main()
