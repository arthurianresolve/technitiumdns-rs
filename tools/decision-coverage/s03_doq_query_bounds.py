"""Measure the public DoQ query guards on the libraries from a locked daemon build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source

RUST = Path(__file__).with_suffix('.rs')
SOURCE = ROOT / 'crates/tdns-transport/src/doq_client.rs'
SITES = [(123, 8), (123, 28), (123, 61), (126, 8)]
# T/F are single evaluations, '-' is a skipped source occurrence.
CASES = {
    'empty': ('InvalidData silent', 'T---'), 'short': ('InvalidData silent', 'T---'),
    'minimum': ('contacted', 'FFFF'), 'maximum': ('contacted', 'FFFF'),
    'oversized': ('InvalidData silent', 'FT--'),
    'id-low': ('InvalidData silent', 'FFT-'), 'id-high': ('InvalidData silent', 'FFT-'),
    'expired-id': ('InvalidData silent', 'FFT-'), 'expired': ('TimedOut silent', 'FFFT'),
}


def sha(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def output(*args, **kwargs):
    return subprocess.check_output(args, cwd=ROOT, text=True, **kwargs).strip()


def build(toolchain, feature, instrument, work):
    flags = ['-C', 'instrument-coverage', '-Z', 'coverage-options=condition'] if instrument else []
    env = dict(os.environ, RUSTFLAGS=' '.join(flags), LLVM_PROFILE_FILE=str(work / 'build-%p-%m.profraw'))
    features = ['--features', 'dnscrypt'] if feature == 'dnscrypt' else []
    artifacts = output('cargo', '+' + toolchain, 'build', '--locked', '--offline', '--release',
                       '-p', 'tdnsd', *features, '--message-format=json', env=env)
    directories, externs, digests = set(), [], {}
    for record in map(json.loads, artifacts.splitlines()):
        directories.update(record.get('linked_paths', []))
        if record['reason'] != 'compiler-artifact':
            continue
        name = record['target']['name']
        if name == 'tdnsd' and record['executable']:
            digests['daemon'] = sha(Path(record['executable']))
        for file in map(Path, record['filenames']):
            if file.suffix in ('.rlib', '.rmeta', '.so'):
                directories.add('dependency=' + str(file.parent))
            if name in ('tdns_transport', 'tokio') and file.suffix == '.rlib':
                digests[name] = sha(file)
                externs += ['--extern', f'{name}={file}']
                # This nightly Cargo stores full crate metadata outside the rlib.
                if instrument:
                    externs += ['--extern', f'{name}={file.with_suffix(".rmeta")}']
    if set(digests) != {'daemon', 'tdns_transport', 'tokio'}:
        raise ValueError('incomplete daemon build artifacts')
    search = [arg for path in sorted(directories) for arg in ('-L', path)]
    probe = work / 'probe'
    output('rustc', '+' + toolchain, '--edition=2024', '-O', '-Dwarnings', *flags, *search,
           *externs, RUST, '-o', probe, env=env)
    return probe, {**digests, 'probe': sha(probe)}


def branch_vector(llvm, probe, raw):
    merged = raw.with_suffix('.profdata')
    output(llvm / 'llvm-profdata', 'merge', raw, '-o', merged)
    data = json.loads(output(llvm / 'llvm-cov', 'export', probe, f'-instr-profile={merged}', SOURCE))
    functions = [f for group in data['data'] for f in group['functions'] if f['count']
                 and f['name'].endswith('11check_query') and str(SOURCE) in f['filenames']]
    function, = functions
    if function['count'] != 1:
        raise ValueError('expected one call to the compiled query guard')
    rows = [r for r in function['branches'] if function['filenames'][r[6]] == str(SOURCE)]
    if [tuple(r[:2]) for r in rows] != SITES:
        raise ValueError('guard source coordinates changed')
    symbols = {(0, 0): '-', (1, 0): 'T', (0, 1): 'F'}
    return function['name'], ''.join(symbols[tuple(r[4:6])] for r in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path, help='new directory for the executable and private profiles')
    parser.add_argument('--features', choices=('default', 'dnscrypt'), required=True)
    parser.add_argument('--instrument', action='store_true')
    args = parser.parse_args()
    require_isolated_namespace()
    work = args.work.resolve()
    work.mkdir()
    toolchain = 'nightly-2026-11-09' if args.instrument else '1.99.1'
    probe, digests = build(toolchain, args.features, args.instrument, work)
    llvm = Path(output('rustc', '+' + toolchain, '--print', 'sysroot')) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    cert = work / 'cert.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-keyout', str(work / 'key.pem'),
                    '-out', str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    commit = output('git', 'rev-parse', 'HEAD')
    report = dict(case='S05-FORWARD-005', source_commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                  toolchain=toolchain, compiler=output('rustc', '+' + toolchain, '-vV'), features=args.features,
                  artifacts=digests, source_sha256={str(p.relative_to(ROOT)): sha(p) for p in (SOURCE, RUST, Path(__file__).resolve())},
                  repetitions=2, trials={})
    for mode in ('one-shot', 'pooled'):
        trials = report['trials'][mode] = {}
        for case, (expected, vector) in CASES.items():
            observation = trials[case] = {}
            for repeat in range(2):
                raw = work / f'{mode}-{case}-{repeat}.profraw'
                seen = output(probe, mode, case, cert, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)), timeout=15)
                if seen != f'{mode} {case} {expected}':
                    raise ValueError(f'{mode} {case}: unexpected transport result {seen}')
                observation['result'] = seen.removeprefix(f'{mode} {case} ')
                if args.instrument:
                    symbol, counts = branch_vector(llvm, probe, raw)
                    if counts != vector or symbol != report.setdefault('symbol', symbol):
                        raise ValueError(f'{mode} {case}: unexpected guard observation {symbol} {counts}')
                    observation['vector'] = counts
                    observation.setdefault('profiles', []).append(sha(raw))
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
