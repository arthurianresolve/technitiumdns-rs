"""Observe the explicit multi-target cache using the independently frozen EDE replay."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from capture_s05_cache_evidence import run, same_outcomes
from compare_policy_lists import require
from replay_native_multi_ede_bound import SOURCES as REPLAY_SOURCES, validate_report
from runtime_qualification import qualify_runtime_source
from runtime_source import capture_runtime_source, objects, runtime_objects, same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path('crates/tdns-resolver/src/lib.rs')
PROBE = Path('tools/reference/multi_ede_cache_observer.rs')
COLLECTOR = Path(__file__).relative_to(ROOT)
FOLDER = ROOT / 'evidence/s05/cache-state'
SOURCES = tuple(dict.fromkeys((*REPLAY_SOURCES, str(COLLECTOR), str(PROBE),
                              'tools/reference/capture_s05_cache_evidence.py',
                              'tools/reference/observe_s05_cache.py',
                              'tools/reference/runtime_source.py')))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + str(path)], cwd=ROOT)


def overlay(source, probe):
    def replace(before, after):
        nonlocal source
        require(source.count(before) == 1, 'multi-EDE cache observer anchor changed')
        source = source.replace(before, after)

    replace('        Ok(client_response)\n    }\n\n    pub async fn cache_entries',
            '''        observe_multi_ede_cache(self, request, "peer-complete",
            Some(u16::from(client_response.response_code()))).await;
        Ok(client_response)
    }

    pub async fn cache_entries''')
    start = source.index('async fn resolve_multi_shared(')
    end = source.index('async fn resolve_multi_direct(')
    prefix, source, suffix = source[:start], source[start:end], source[end:]
    # Reconstruct the exact old overlay when checking a pre-sharing capture.
    shared = 'let original = &this_flight.original_request;' in source
    request = 'original' if shared else '&original'
    answer = 'answer.map(Arc::new)' if shared else 'answer'
    key = 'key' if shared else 'worker_key'
    notify = f'                this_flight.result.send_replace(Some({answer}));'
    remove = f'                    active.remove(&{key});'
    replace(notify,
            f'''                observe_multi_ede_cache(&worker, {request}, "before-notify",
                    answer.as_ref().ok().map(|response| u16::from(response.response_code()))).await;
{notify}''')
    replace(remove + '\n                }\n            });',
            f'''{remove}
                }}
                drop(active);
                observe_multi_ede_cache(&worker, {request}, "after-release", None).await;
            }});''')
    return prefix + source + suffix + '\n' + probe


def snapshots(rows, pid):
    require(len(rows) == 4, 'multi-EDE cache snapshots missing')
    for row, phase in zip(rows, ('peer-complete', 'peer-complete', 'before-notify', 'after-release'), strict=True):
        expected = dict(pid=pid, phase=phase, name='oversized-ede.lab.example.',
                        rcode=None if phase == 'after-release' else 2,
                        entries=0, bytes=0, invalid_entries=0, invalid_bytes=0,
                        single_flights=0, multi_flights=0 if phase == 'after-release' else 1)
        require(row.keys() == expected.keys() and
                all(type(row[key]) is type(value) and row[key] == value for key, value in expected.items()),
                'multi-EDE retained cache, accounting, flight or attribution differs')


def validate(record, *, require_current=True):
    commit = record['source_commit']
    require(type(record['schema']) is int and record['schema'] == 1 and record['case'] == 'S05-MULTI-EDE-BOUND',
            'multi-EDE cache case differs')
    qualify_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(set(record['source_sha256']) == set(SOURCES) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['source_sha256'].items()),
            'multi-EDE observer source differs')
    if require_current:
        # The collector also contains the report pins. Check its generated
        # overlay below and compare the external capture inputs directly.
        require(all(sha(ROOT / path) == record['source_sha256'][path]
                    for path in SOURCES if path not in REPLAY_SOURCES and path != str(COLLECTOR)),
                'multi-EDE observation inputs changed')
    expected = overlay(historical(commit, RUNTIME).decode(), historical(commit, PROBE).decode()).encode()
    require(record['overlay_sha256'] == hashlib.sha256(expected).hexdigest(),
            'multi-EDE observer overlay differs')
    build = record['build']
    require(build['runtime_objects'] in (objects(ROOT, build['source_commit']),
                                         runtime_objects(ROOT, build['source_commit'])) and
            same_runtime_source(ROOT, build['source_commit'], commit) and
            build['rustc'].startswith('rustc 1.99.1 ') and build['cargo'].startswith('cargo 1.99.1 ') and
            build['profile'] == 'dev' and build['features'] == [] and
            build['environment'] == dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0') and
            build['cargo_args'] == ['build', '--locked', '--offline', '-p', 'tdnsd'] and
            build['isolated_targets'] is True and
            build['cargo_lock_sha256'] == hashlib.sha256(historical(commit, 'Cargo.lock')).hexdigest() and
            all(re.fullmatch('[a-f0-9]{64}', value) for value in build['log_sha256'].values()) and
            set(build['log_sha256']) == {'stock', 'observer'}, 'multi-EDE build binding differs')
    pids, binaries = set(), {}
    require(len(record['runs']) == 4, 'multi-EDE stock/observer repeat missing')
    for row, variant, repeat in zip(record['runs'], ('stock', 'stock', 'observer', 'observer'),
                                    ('a', 'b', 'a', 'b'), strict=True):
        report = row['report']
        require((row['variant'], row['repeat']) == (variant, repeat) and
                report['provenance']['source_commit'] == commit and
                row['binary_sha256'] == report['provenance']['daemon_executable_sha256'] and
                row['report_sha256'] == hashlib.sha256((json.dumps(report, indent=2) + '\n').encode()).hexdigest(),
                'multi-EDE replay role or identity differs')
        validate_report(report, require_current=require_current)
        same_outcomes(record['runs'][0]['report'], report)
        require(report['intended_bound_observed'] is True and
                report['result']['client']['wire_bytes'] == 41136 and
                [item['code'] for item in report['result']['client']['ede']] == [23, 22, 13],
                'multi-EDE bounded client reply differs')
        pid = report['process_id']
        require(pid not in pids and binaries.setdefault(variant, row['binary_sha256']) == row['binary_sha256'],
                'multi-EDE process reused or binary changed')
        pids.add(pid)
        if variant == 'stock':
            require(row['snapshots'] == [], 'stock emitted multi-EDE observations')
        else:
            snapshots(row['snapshots'], pid)
    require(binaries['stock'] != binaries['observer'], 'multi-EDE observer substituted for stock')
    return len(pids)


def capture(args):
    commit = git('rev-parse', 'HEAD')
    require(not git('status', '--porcelain', '--', *SOURCES), 'commit multi-EDE observer sources before capture')
    runtime = capture_runtime_source(ROOT, commit)
    expected = overlay((ROOT / RUNTIME).read_text(), (ROOT / PROBE).read_text()).encode()
    require((args.observer_source / RUNTIME).read_bytes() == expected,
            'multi-EDE observer source is not the declared overlay')
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--',
                                    'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo'],
                                   cwd=args.observer_source, text=True)
    require(dirty == ' M ' + str(RUNTIME) + '\n' and
            same_runtime_source(args.observer_source, 'HEAD', commit) and
            same_runtime_source(ROOT, args.build_source, commit),
            'multi-EDE observer has other runtime changes')
    args.output.mkdir(parents=True, exist_ok=False)
    temporary = args.output / 'tmp'
    temporary.mkdir()
    runs = []
    binaries = {variant: sha(getattr(args, variant)) for variant in ('stock', 'observer')}
    require(binaries['stock'] != binaries['observer'], 'stock and observer binaries are identical')
    os.environ['TDNS_MULTI_EDE_PARENT_NETNS'] = os.readlink('/proc/self/ns/net')
    os.environ['TDNS_MULTI_EDE_SOURCE_COMMIT'] = commit
    for variant in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            prefix = args.output / (variant + '-' + repeat)
            os.environ['TDNS_SYNTHETIC_MULTI_EDE_CACHE'] = str(prefix.with_suffix('.jsonl'))
            row = run('multi_ede_bound', getattr(args, variant), prefix.with_suffix('.log'),
                      prefix.with_suffix('.jsonl'), temporary)
            row.pop('command')
            row.update(variant=variant, repeat=repeat, binary_sha256=binaries[variant])
            if variant == 'observer':
                snapshots(row['snapshots'], row['report']['process_id'])
            else:
                require(row['snapshots'] == [], 'stock emitted observer records')
            runs.append(row)
            require(sha(getattr(args, variant)) == binaries[variant], 'multi-EDE binary changed during capture')
    record = dict(schema=1, case='S05-MULTI-EDE-BOUND', source_commit=commit, runtime_source=runtime,
                  source_sha256={path: sha(ROOT / path) for path in SOURCES},
                  overlay_sha256=hashlib.sha256(expected).hexdigest(), runs=runs,
                  build=dict(source_commit=args.build_source, runtime_objects=runtime_objects(ROOT, args.build_source),
                             rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                             cargo=subprocess.check_output(['cargo', '+1.99.1', '--version'], text=True).strip(),
                             cargo_lock_sha256=sha(ROOT / 'Cargo.lock'), profile='dev', features=[],
                             environment=dict(CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0'),
                             cargo_args=['build', '--locked', '--offline', '-p', 'tdnsd'], isolated_targets=True,
                             log_sha256={variant: sha(getattr(args, variant + '_build_log'))
                                         for variant in ('stock', 'observer')}))
    require(capture_runtime_source(ROOT, commit) == runtime and
            all(sha(ROOT / path) == digest for path, digest in record['source_sha256'].items()),
            'multi-EDE runtime or collector changed during capture')
    validate(record)
    (args.output / 'multi-ede-cache.json').write_text(json.dumps(record, indent=2) + '\n')


def verify(*, require_current=True):
    path = FOLDER / 'multi-ede-cache.json'
    require(sha(path) == '8e583384d03bf81d828f75d5ade1e3e7f8106648754258165fe46e0d85222b88',
            'multi-EDE cache evidence changed; review before replacing its digest')
    require(type(require_current) is bool, 'multi-EDE qualification mode must be boolean')
    require(sha(FOLDER.parent / 'multi-ede-cache-608c18b5.json') ==
            '00310e741f376329a01efbab03c55973df53d14de9d79362d6d9e2078d3c9a0d',
            'pre-lifetime multi-EDE cache evidence changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-d91aae8d.json') ==
            '2198aef58e5155e113bd3dafb1f89540fc0b9e2ebfe3f0451d64705f422381c3',
            'pre-expiry multi-EDE cache evidence changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-a7330b6f.json') ==
            '6666a5919973bc9124f03b044ac5e4b448397a600965ab4a43f4020262d8f71c',
            'multi-EDE cache evidence at a7330b6f changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-0ffdc971.json') ==
            '8e0e0fe0c6f3c623eff1727004bbc6aba22a55c4d6a2745d2ed2c39797bf744d',
            'multi-EDE cache evidence at 0ffdc971 changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-c1ee97d7.json') ==
            '19973979da18cf301f29397212f96cbf98f6b2e11d59845807cf7fdc6172a1e3',
            'multi-EDE cache evidence at c1ee97d7 changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-bc8be5d9.json') ==
            '7c9171e45a11ca3653c81dc997aedfccc1c14668213b68d10515511fc6f2af91',
            'multi-EDE cache evidence at bc8be5d9 changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-6e772bdb.json') ==
            '36532f74725f95d1bd2f0dff933398136ec8e6244cd625ce7f6864aa4e3abf99',
            'multi-EDE cache evidence at 6e772bdb changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-97b09ef5.json') ==
            'cb564b95e30541b58f7e6f6d03d843d8b72e69bf8be4ed64e6a71f17e648b26f',
            'multi-EDE cache evidence at 97b09ef5 changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-83de0832.json') ==
            '0f1b73927ddee3665442297ec6e20fab621b928eebf58c85c8985e74aab011ae',
            'multi-EDE cache evidence at 83de0832 changed')
    require(sha(FOLDER.parent / 'multi-ede-cache-b142287c.json') ==
            '9867a8bb68a1a31b28fc400d4326c3c9a72352771e9eb9cf70ed7c1af6a6ba49',
            'multi-EDE cache evidence at b142287c changed')
    if require_current:
        path = FOLDER.parent / 'multi-ede-cache-ee75756b.json'
        require(sha(path) == 'f5422ba8556243693b20c4c90533550d149d72e451acd4afcfb1b77a8103adea',
                'current multi-EDE cache evidence changed')
    return validate(json.loads(path.read_bytes()), require_current=require_current)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instrument', action='store_true')
    parser.add_argument('--verify', type=Path)
    for argument in ('stock', 'observer', 'observer-source', 'stock-build-log', 'observer-build-log', 'output'):
        parser.add_argument('--' + argument, type=Path)
    parser.add_argument('--build-source')
    args = parser.parse_args()
    if args.instrument:
        require((ROOT / '.git').is_file() and not git('status', '--porcelain', '--untracked-files=all', '--', 'crates'),
                'instrument only clean runtime sources in a disposable worktree')
        (ROOT / RUNTIME).write_text(overlay((ROOT / RUNTIME).read_text(), (ROOT / PROBE).read_text()))
    elif args.verify:
        print(validate(json.loads(args.verify.read_bytes())), 'multi-EDE cache processes verified.')
    else:
        require(all(getattr(args, name) for name in ('stock', 'observer', 'observer_source', 'stock_build_log',
                                                    'observer_build_log', 'output', 'build_source')),
                'supply both binaries, observer source, build logs, build source and output')
        capture(args)


if __name__ == '__main__':
    main()
