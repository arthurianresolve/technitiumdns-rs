"""Reconstruct MI-022 decisions from isolated resolver tests and signed daemon requests."""

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from s03_recursion import BRANCH_VALUES, FLAGS, ROOT, TOOLCHAIN, environment, run, sha


sys.path.insert(0, str(ROOT / 'tools/reference'))
from compare_policy_lists import require
from compare_resolver_validation import same_record
from native_stock_build import audit, validate as validate_build
from runtime_source import capture_runtime_source, validate_runtime_source
from verify_minimized_cache import ABSENT, CASE, DIGEST, PRESENT, check_trial, original


BACKEND = Path('crates/tdns-resolver/src/backend.rs')
OVERLAY = Path(__file__).with_suffix('.rs')
TEST = 'native::backend::minimized_probe::one_translation'
OPTIONS = FLAGS + ' -C opt-level=0'
RULE = 'unique-cause-compatible/minimized-v1'
# Expected ordered paths. A dash in the output requires a mapped zero-count counter.
CASES = {'exact': 'T----', 'nodata': 'FF---', 'nx': 'FTTTT', 'type': 'FTF--',
         'owner': 'FTTF-', 'class': 'FTTTF', 'timeout': '-----'}
REQUESTS = {'nx': (ABSENT, 1), 'exact': (PRESENT, 2)}
SITES = {
    'matches_iterative_negative': [[980, 5, 980, 24], [981, 13, 981, 21], [982, 16, 982, 55],
                                   [983, 16, 983, 49], [984, 16, 984, 63]],
    'translate_iterative': [[991, 12, 991, 57], [992, 12, 996, 10]],
    'Backend7request': [[881, 28, 881, 54], [882, 32, 886, 30], [890, 32, 890, 51]],
}
REGIONS = {'matches_iterative_negative': [], 'translate_iterative': [998], 'Backend7request': [888, 891, 893]}
NAMES = tuple(SITES)


def inputs(commit):
    return {str(p): run('git', 'rev-parse', f'{commit}:{p}').strip()
            for p in (BACKEND, 'Cargo.lock', 'tools/reference', 'tools/decision-coverage')}


def clean(commit):
    require(run('git', 'rev-parse', 'HEAD').strip() == commit and not
            run('git', 'status', '--porcelain', '--untracked-files=all', '--',
                'tools/reference', 'tools/decision-coverage'), 'collector inputs uncommitted')
    return capture_runtime_source(ROOT, commit)


def build(work, commit):
    """Compile the daemon unchanged. Append one test to a private archive for private adapters."""
    work.mkdir(parents=True)
    source = work / 'source'
    archive = subprocess.check_output(['git', 'archive', commit, 'crates', 'vendor', 'Cargo.toml',
                                       'Cargo.lock', 'rust-toolchain.toml'], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(source, filter='data')
    with (source / BACKEND).open('ab') as stream:
        stream.write(b'\n' + OVERLAY.read_bytes())
    common = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0')
    binaries = {}
    for name in ('ordinary', 'adapter', 'daemon'):
        measured = name != 'ordinary'
        daemon = name == 'daemon'
        target = work / ('nightly' if measured else 'msrv')
        env = dict(common, CARGO_TARGET_DIR=str(target), RUSTFLAGS=OPTIONS if measured else '',
                   LLVM_PROFILE_FILE=str(work / 'build-%m-%p.profraw'))
        args = (['build', '-p', 'tdnsd', '--features', 'tdns-resolver/fixture-roots'] if daemon else
                ['test', '-p', 'tdns-resolver', '--lib', '--no-run'])
        with (work / f'{name}.log').open('w') as log:
            messages = subprocess.check_output(['cargo', '+' + (TOOLCHAIN if measured else '1.99.1'),
                *args, '--locked', '--offline', '--message-format=json'], cwd=ROOT if daemon else source,
                env=env, text=True, stderr=log)
        (work / f'{name}.jsonl').write_text(messages)
        binary, = [Path(r['executable']) for r in map(json.loads, messages.splitlines())
                   if r.get('executable') and r['target']['name'] == ('tdnsd' if daemon else 'tdns_resolver')]
        binaries[name] = dict(path=str(binary.relative_to(work)), sha256=sha(binary))
    return binaries


def unit_verdict(case, log):
    if case == 'timeout':
        stimulus = 'timeout'
    else:
        query = 'NS' if case == 'exact' else 'A'
        kind = 'AAAA' if case == 'type' else 'NS'
        owner = PRESENT if case == 'owner' else ABSENT
        cls = 'CH' if case == 'class' else 'IN'
        code = 0 if case in ('exact', 'nodata') else 3
        stimulus = f'{ABSENT} {query} IN {owner} {kind} {cls} {code}'
    expected = {'nx': 'Some(NXDomain)', 'exact': 'Some(NoError)'}.get(case, 'None')
    require(log.splitlines().count('input ' + stimulus) == 1 and
            log.splitlines().count(f'minimized case={case} expected={expected}') == 1 and
            f'test {TEST} ... ok' in log.splitlines() and '1 passed; 0 failed' in log,
            'missing isolated input or passing translation assertion')
    return [stimulus, expected]


def measure(llvm, binary, src, raw):
    merged = raw.with_suffix('.profdata')
    run(llvm / 'llvm-profdata', 'merge', raw, '-o', merged)
    report = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={merged}', src))
    result = {}
    for dataset in report['data']:
        for fn in dataset['functions']:
            for name, spans in SITES.items():
                if name not in fn['name']:
                    continue
                files = fn['filenames']
                branches = [b for b in fn['branches'] if Path(files[b[6]]) == src and
                            (name != 'Backend7request' or 880 <= b[0] <= 897)]
                if not branches:
                    continue
                require(name not in result and [b[:4] for b in branches] == spans, 'ambiguous decision map')
                regions = [r[4] for r in fn['regions'] if Path(files[r[5]]) == src and r[0] in REGIONS[name]]
                counts = [b[4:6] for b in branches]
                require(all(tuple(p) in BRANCH_VALUES for p in counts), 'multiple condition evaluations')
                result[name] = dict(symbol=fn['name'], calls=fn['count'], counts=counts, bodies=regions,
                                    native_mcdc=len(fn['mcdc_records']))
    return result


def check_profile(profile, case, role, validating):
    """Cross-check the matching return against its caller and the actual assignment or selected arm."""
    daemon = role == 'daemon'
    direct = daemon and not (case == 'nx' and validating)
    translated = not direct and case != 'timeout'
    match = CASES[case]
    path = 'TT' if case in REQUESTS else 'TF'
    expected = [
        (int(case != 'timeout'), match, []),
        (int(not direct), '--' if direct else path if translated else 'F-',
         [int(translated and case in REQUESTS)]),
        (int(daemon), ('TTT' if case == 'nx' else 'TTF') if direct else '---',
         [int(direct), int(direct and case == 'nx'), int(direct and case == 'exact')]),
    ]
    require(set(profile) == set(NAMES), 'incomplete site map')
    for name, (calls, vector, bodies) in zip(NAMES, expected, strict=True):
        site = profile[name]
        counts = [list(pair) for v in vector for pair, value in BRANCH_VALUES.items() if value == v]
        require(name in site['symbol'] and same_record(
            [site['calls'], site['counts'], site['bodies'], site['native_mcdc']], [calls, counts, bodies, 0]),
            'invocation, branch counts or selected body differs')


def cases():
    for repeat in (1, 2):
        for case in CASES:
            yield f'adapter-{case}-{repeat}', 'adapter', case, False
        for validating in (False, True):
            for case in REQUESTS:
                yield f'daemon-{int(validating)}-{case}-{repeat}', 'daemon', case, validating


def check_application(row, role, case, validating):
    results = []
    for key in ('control', 'measured'):
        if role == 'adapter':
            results.append(unit_verdict(case, row[key]))
        else:
            results.append(check_trial(row[key], validating, [REQUESTS[case]]))
    require(results[0] == results[1], 'ordinary and instrumented results differ')


def validate(record, *, current=True):
    commit = record['commit']
    require(same_record(record['schema'], 1) and record['case'] == CASE and record['rule'] == RULE
            and record['flags'] == OPTIONS and record['original'] == original()
            and record['inputs'] == inputs(commit) and same_record(record['sites'], SITES),
            'decision inputs or map differ')
    validate_runtime_source(record['runtime'], ROOT, commit, require_current=current)
    validate_build(record['stock'], require_current=current)
    require(record['runtime'] == record['stock']['runtime_source'], 'ordinary runtime differs')
    if current:
        require(record['inputs'] == inputs('HEAD'), 'decision tools changed')
    symbols, processes = {}, set()
    require(sorted(record['rows']) == sorted(label for label, *_ in cases()), 'missing or extra case')
    for label, role, case, validating in cases():
        row = record['rows'][label]
        require(row['binary'] == record['binaries'][role]['sha256'] and DIGEST.fullmatch(row['binary'])
                and DIGEST.fullmatch(row['raw_sha256']), 'profile belongs to another binary')
        check_application(row, role, case, validating)
        if role == 'daemon':
            for key in ('control', 'measured'):
                pid = row[key]['process']
                require(DIGEST.fullmatch(pid) and pid not in processes, 'daemon process reused')
                processes.add(pid)
        check_profile(row['profile'], case, role, validating)
        actual = [row['profile'][name]['symbol'] for name in NAMES]
        require(symbols.setdefault(role, actual) == actual, 'compiled occurrence changed between cases')
    return dict(profiles=len(record['rows']), controls=len(record['rows']), daemon_processes=len(processes))


def collect(work, stock):
    from capture_minimized_cache import require_isolated_namespace, trial

    require_isolated_namespace()
    commit = run('git', 'rev-parse', 'HEAD').strip()
    runtime = clean(commit)
    identity, llvm, _ = environment()
    frozen = audit(stock)
    binaries = build(work, commit)
    record = dict(schema=1, case=CASE, rule=RULE, commit=commit, runtime=runtime, inputs=inputs(commit),
                  flags=OPTIONS, compiler=identity, msrv=run('rustc', '+1.99.1', '-vV').splitlines(),
                  original=original(), stock=frozen, sites=SITES, binaries=binaries, rows={})
    for label, role, case, validating in cases():
        binary = work / binaries[role]['path']
        raw = work / f'{label}.profraw'
        env = dict(os.environ, LLVM_PROFILE_FILE=str(raw), TDNS_MINIMIZED_CASE=case)
        if role == 'adapter':
            src = work / 'source' / BACKEND
            args = ['--exact', TEST, '--nocapture']
            control = run(work / binaries['ordinary']['path'], *args, env=dict(os.environ, TDNS_MINIMIZED_CASE=case))
            measured = run(binary, *args, env=env)
        else:
            src = ROOT / BACKEND
            schedule = [REQUESTS[case]]
            control = trial(stock / 'tdnsd', validating, schedule)
            measured = trial(binary, validating, schedule, environment=env)
        row = dict(control=control, measured=measured, binary=binaries[role]['sha256'],
                   raw_sha256=sha(raw), profile=measure(llvm, binary, src, raw))
        check_application(row, role, case, validating)
        check_profile(row['profile'], case, role, validating)
        record['rows'][label] = row
        print(label, flush=True)
    require(clean(commit) == runtime and audit(stock) == frozen, 'decision capture inputs changed')
    print(validate(record))
    with (work / 'decisions.json').open('x') as out:
        json.dump(record, out, sort_keys=True, separators=(',', ':'))
        out.write('\n')


def replay(work):
    record = json.loads((work / 'decisions.json').read_text())
    identity, llvm, _ = environment()
    require(record['compiler'] == identity and record['runtime'] == clean(record['commit']),
            'compiler or source changed')
    overlay = (ROOT / BACKEND).read_bytes() + b'\n' + OVERLAY.read_bytes()
    require((work / 'source' / BACKEND).read_bytes() == overlay, 'test overlay changed')
    for binary in record['binaries'].values():
        require(sha(work / binary['path']) == binary['sha256'], 'binary changed')
    for label, role, _, _ in cases():
        row = record['rows'][label]
        raw = work / f'{label}.profraw'
        require(sha(raw) == row['raw_sha256'], 'raw profile changed')
        src = (work / 'source' if role == 'adapter' else ROOT) / BACKEND
        actual = measure(llvm, work / record['binaries'][role]['path'], src, raw)
        require(same_record(actual, row['profile']), 'reconstructed profile differs')
    print(validate(record))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--stock', type=Path, help='capture into a new directory, otherwise replay retained files')
    args = parser.parse_args()
    if args.stock:
        collect(args.work.resolve(), args.stock.resolve())
    else:
        replay(args.work.resolve())
