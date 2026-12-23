"""Reconcile repeated release-profile observations with the DoQ and pressure decision sites."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from doq_cache_trials import CASES
from runtime_source import capture_runtime_source
from s03_daemon_udp_destination import llvm_tools

ROOT = Path(__file__).resolve().parents[2]
# Inventory the source first. A generated match arm, closure or short-circuit
# can have no LLVM branch mapping even though the fixture exercises the path.
LINES = {
    'crates/tdnsd/src/main.rs': (190, 292),
    'crates/tdns-resolver/src/lib.rs': (761, 1933, 1939, 1967),
    'crates/tdns-transport/src/doq_client.rs': (123, 126, 163, 164, 167, 198, 200,
                                                 216, 217, 243, 246, 247, 248),
    'crates/tdns-resolver/src/pool.rs': (281, 283, 286, 293, 296, 382, 391),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def export(binary, raw, llvm, scratch):
    merged = scratch / 'merged.profdata'
    subprocess.run([llvm / 'llvm-profdata', 'merge', raw, '-o', merged], check=True)
    data = subprocess.check_output([llvm / 'llvm-cov', 'export', binary,
                                   f'-instr-profile={merged}', '-skip-expansions',
                                   *[ROOT / path for path in LINES]])
    locations = {}
    files = {str((ROOT / path).resolve()): path for path in LINES}
    for unit in json.loads(data)['data']:
        for function in unit['functions']:
            for branch in function['branches']:
                path = files.get(function['filenames'][branch[6]])
                if path and branch[0] in LINES[path]:
                    key = (path, *branch[:4], function['name'])
                    if key in locations:
                        raise ValueError(f'duplicate compiled occurrence: {key}')
                    locations[key] = branch[4:6]
    return locations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-commit', required=True)
    parser.add_argument('--features', choices=['default', 'dnscrypt'], required=True)
    parser.add_argument('binary', type=Path)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    args = parser.parse_args()
    llvm = llvm_tools()
    runs = [json.loads((folder / 'trials.json').read_bytes()) for folder in (args.first, args.second)]
    if (runs[0] != runs[1] or set(runs[0]['cases']) != set(CASES)
            or runs[0]['binary_sha256'] != sha(args.binary) or args.first.samefile(args.second)):
        raise ValueError('repeated stimuli or executable differ')
    symbols, sites, profile_hashes = set(), {}, {}
    with tempfile.TemporaryDirectory() as work:
        for case in CASES:
            raws = [folder / f'{case}.profraw' for folder in (args.first, args.second)]
            first, second = [export(args.binary, path, llvm, Path(work)) for path in raws]
            if first != second or not first:
                raise ValueError(f'{case}: ambiguous or inconsistent counts across runs')
            profile_hashes[case] = [sha(path) for path in raws]
            for (file, line, col, end, stop, symbol), values in first.items():
                key = (file, line, col, end, stop, symbol)
                symbols.add(symbol)
                site = sites.setdefault(key, {})
                if any(values):
                    site[case] = values
    symbols = sorted(symbols)
    records = [dict(file=f, span=[l, c, e, s], symbol=symbols.index(fn), counts=counts)
               for (f, l, c, e, s, fn), counts in sorted(sites.items())]
    absent = {file: [line for line in lines if not any(
        site['file'] == file and site['span'][0] == line for site in records)] for file, lines in LINES.items()}
    commit = subprocess.check_output(['git', 'rev-parse', args.build_commit + '^{commit}'], cwd=ROOT, text=True).strip()
    drivers = ('tools/decision-coverage/doq_cache_trials.py', 'tools/decision-coverage/doq_stream_cases.py',
               'tools/decision-coverage/doq_cache_report.py', 'tools/perf/profile_doq_cache.py',
               'tools/perf/socket_trial.py', 'tools/perf/check_route_limits.py')
    print(json.dumps(dict(schema=1, source_commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                          features=args.features, source_sha256={f: sha(ROOT / f) for f in LINES},
                          driver_sha256={f: sha(ROOT / f) for f in drivers},
                          compiler=subprocess.check_output(['rustc', '+nightly-2026-11-09', '-vV'],
                                                           text=True).splitlines(),
                          flags='-C instrument-coverage -Z coverage-options=condition',
                          observations=runs[0], raw_sha256=profile_hashes, symbols=symbols,
                          occurrences=records, no_branch_mapping=absent), indent=2))


if __name__ == '__main__':
    main()
