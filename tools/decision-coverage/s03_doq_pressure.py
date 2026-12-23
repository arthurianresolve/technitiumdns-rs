#!/usr/bin/env python3
"""Attribute DoQ slot eviction and pre-write retry on the current ledger binary."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools

CASES = ('doq-single', 'doq-capacity', 'doq-expiry', 'stream-prewrite', 'stream-postwrite')


def capture(binary, peer, work):
    from doq_cache_trials import certificates, require_isolated_namespace, run
    require_isolated_namespace()
    work.mkdir(mode=0o700)
    identities = [sha(binary), sha(peer)]
    record = dict(binary_sha256=identities[0], peer_sha256=identities[1],
                  collector_sha256=sha(Path(__file__)), trials=[{}, {}])
    for n, trial in enumerate(record['trials']):
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            folder = Path(temporary)
            certificates(folder)
            for case in CASES:
                outcome = run(binary, peer, folder, case)
                raw = work / f'{case}-{n}.profraw'
                (folder / f'{case}.profraw').rename(raw)
                trial[case] = dict(outcome=outcome, profile_sha256=sha(raw))
                print(n, case, flush=True)
    if identities != [sha(binary), sha(peer)]:
        raise ValueError('release or peer changed')
    (work / 'capture.json').write_text(json.dumps(record) + '\n')


def measure(binary, directory):
    base = json.loads((directory / 'map.json').read_bytes())
    work = directory / 'pressure'
    report = json.loads((work / 'capture.json').read_bytes())
    if base['binary_sha256'] != sha(binary) or report['binary_sha256'] != sha(binary):
        raise ValueError('release binary differs')
    report['map_sha256'] = sha(directory / 'map.json')
    llvm = llvm_tools()

    def process(item):
        n, case = item
        raw = work / f'{case}-{n}.profraw'
        row = report['trials'][n][case]
        if sha(raw) != row['profile_sha256']:
            raise ValueError('DoQ profile differs')
        row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(process, [(n, case) for n in range(2) for case in CASES]))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, peer, directory = args.binary.resolve(), args.peer.resolve(), args.directory.resolve()
    target = directory / 'pressure.json'
    if not args.replay:
        capture(binary, peer, directory / 'pressure')
    report = measure(binary, directory)
    if args.replay:
        if report['peer_sha256'] != sha(peer) or json.loads(target.read_bytes()) != report:
            raise ValueError('pressure replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')
