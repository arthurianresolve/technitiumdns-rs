"""Compare S05-STALE-001 refresh with a covering and an unrelated SOA."""

import argparse
import gzip
import json
import os
from pathlib import Path
import resource
import subprocess

from capture_original_stale_ttl import ASSEMBLIES, MANIFEST, build, committed, inputs
from capture_stale_ttl import trial
from compare_policy_lists import read_capture, require
from compare_resolver_stale import compare, negative_controls, stale_state, validate_trials
from compare_resolver_validation import same_record
from native_stock_build import audit, validate as validate_build
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import same_runtime_source
from stale_ttl_cases import EVENTS, REFERENCE, ROOT, SOURCES, original, sha
from verify_stale_ttl import AUTHORITY_SHA, check_timing


OWNERS = ('unrelated.test', 'example')
EXTRA = ('capture_stale_soa', 'compare_resolver_validation', 'native_stock_build',
         'verify_stale_ttl', 'runtime_qualification', 'compare_resolver_sharing')


def schedules():
    """Only the zone supplying a denial changes between the two profiles."""
    base, _ = original()
    cases = {s['name']: s for s in base['scenarios']}
    early = dict(cases['early_nxdomain_replacement'], case='S05-STALE-001')
    late = dict(early, name='late_nxdomain_replacement', release='after_stale')
    for owner in OWNERS:
        yield dict(base, name='host.example', negative_zone=owner, old_address='192.0.2.29',
                   stale_window=120, expiry_reset_ttl=15, scenarios=[cases['late_positive'], early, late])


def profile(spec, scenario):
    limits = dict(stale_secs=spec['stale_window'], stale_retry_secs=spec['expiry_reset_ttl'],
                  stale_wait_ms=spec['refresh_wait_ms'])
    return dict(scenario=scenario, role='stock', resource_report=False, limits=limits)


def source_digests(commit, current):
    files = inputs(commit)
    extra = set(SOURCES).union(f'tools/reference/{name}.py' for name in EXTRA)
    for name in sorted(extra - files.keys()):
        files[name] = sha(committed(commit, name))
    if current:
        require(all(sha((ROOT / path).read_bytes()) == digest for path, digest in files.items()),
                'stale SOA capture inputs changed')
    return files


def observe_original(folder, spec, dotnet, runner, replay):
    """Validate SOA owners on the original wire before reducing the two trials."""
    path = folder / 'inputs.json'
    if not replay:
        folder.mkdir()
        path.write_text(json.dumps(spec, sort_keys=True) + '\n')
    require(same_record(json.loads(path.read_bytes()), spec), 'original SOA fixture differs')
    runs, digests = [], []
    for label in ('a', 'b'):
        raw = folder / (label + '.jsonl')
        error = folder / (label + '.stderr')
        if not replay:
            config = folder / label
            config.mkdir()
            result = subprocess.run(
                ['unshare', '-Urn', 'sh', '-ec', 'ip link set lo up; exec "$@"', 'sh',
                 dotnet, runner, os.readlink('/proc/self/ns/net'), ROOT / MANIFEST,
                 ROOT / ASSEMBLIES, path, config, '--stale'],
                cwd=folder, capture_output=True, timeout=30)
            raw.write_bytes(result.stdout)
            error.write_bytes(result.stderr)
            result.check_returncode()
        require(not error.read_bytes(), 'unexpected original diagnostics')
        header, trials = read_capture(raw)
        for row in trials:
            port = row.pop('peer_port')
            require(type(port) is int and 0 < port < 65536, 'missing original peer')
        runs.append((header, trials))
        digests.append(sha(raw.read_bytes()))
    result = compare(*runs, spec)
    negative_controls(*runs, spec)
    return dict(result, processes=[run[0]['process'] for run in runs], raw_sha256=digests)


def check_candidate(row, reference, spec):
    """Only an unrelated denial may change the result of a scheduled read."""
    expected_profile = profile(spec, reference['scenario'])
    require(same_record(row['profile'], expected_profile) and same_record(row['exit_code'], 0)
            and row['authority_sha256'] == AUTHORITY_SHA and row['snapshots'] == [],
            'candidate scenario, local authority or exit differs')
    early = not reference['reply_before_release']
    check_timing(row['events'], expected_profile['limits'], early, False, spec)
    rejected = spec['negative_zone'] == 'unrelated.test' and reference['next']['rcode'] == 3
    expected = {key: reference[key] for key in ('prime', 'first', 'next')}
    if rejected:
        stale = stale_state('positive', spec['expiry_reset_ttl'], spec)
        for key in (('first', 'next') if early else ('next',)):
            expected[key] = dict(stale, id=reference[key]['id'])
    require(same_record(row['replies'], expected), 'client answer, TTL or EDE differs')
    initial = dict.fromkeys(EVENTS, 0)
    final = dict(initial, requests=3, foreground_started=1, refresh_started=1,
                 upstream_exchange_attempts=2, cache_hits=int(not rejected),
                 cache_misses=2 + int(rejected), stale_responses=2 if rejected else int(not early),
                 refresh_failures=int(rejected), worker_failures=int(rejected))
    require(same_record(row['initial'], initial) and same_record(row['final'], final),
            'retry, cache or peer work differs')
    return sum(expected[key] != reference[key] for key in expected)


def validate(report, *, require_current=True):
    commit = report['source_commit']
    require(type(require_current) is bool and same_record(report['schema'], 1)
            and report['case'] == 'S05-STALE-001' and report['sources'] == source_digests(commit, require_current),
            'stale SOA source binding differs')
    validate_build(report['build'], require_current=require_current)
    require(same_runtime_source(ROOT, report['build']['source_commit'], commit),
            'daemon and collector runtime differ')
    provenance = json.loads((ROOT / REFERENCE).read_bytes())['provenance']
    processes = set()
    different = 0

    def add_process(pid):
        require(type(pid) is int and pid > 0 and pid not in processes, 'invalid or repeated process')
        processes.add(pid)

    for entry, spec in zip(report['profiles'], schedules(), strict=True):
        require(same_record(entry['inputs'], spec), 'stale SOA schedule differs')
        result = entry['original']
        require(same_record(result['provenance'], provenance) and len(result['processes']) == 2
                and len(set(result['raw_sha256'])) == 2, 'original SOA provenance differs')
        for pid in result['processes']:
            add_process(pid)
        validate_trials(result['trials'], spec)
        require(len(entry['rust']) == 2, 'candidate repeat missing')
        for repeat in entry['rust']:
            for row, reference in zip(repeat, result['trials'], strict=True):
                add_process(row['pid'])
                different += check_candidate(row, reference, spec)
    require(len(processes) == 16 and different == 6, 'SOA coverage or differences changed')
    return dict(original_processes=4, rust_processes=12, paired_replies=36, different=different)


def capture(stock, output, replay):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require_isolated_namespace()
    producer = output / 'source-commit'
    commit = (producer.read_text().strip() if replay else
              subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    files = source_digests(commit, True)
    record = audit(stock)
    if replay:
        dotnet, runner = None, output / 'bin/ResolverReply.dll'
    else:
        output.mkdir(parents=True)
        producer.write_text(commit + '\n')
        dotnet, runner = build(ROOT / '.reference', output, commit, files)
    report = dict(schema=1, case='S05-STALE-001', source_commit=commit, sources=files, build=record,
                  runner_sha256=sha(runner.read_bytes()), profiles=[])
    for spec in schedules():
        folder = output / spec['negative_zone']
        observed = observe_original(folder, spec, dotnet, runner, replay)
        runs = []
        for label in ('a', 'b'):
            repeat = []
            for ref in observed['trials']:
                base = folder / (label + '-' + ref['scenario'])
                path = base.with_suffix('.json')
                if not replay:
                    data = trial(stock / 'tdnsd', profile(spec, ref['scenario']), base, spec, ref)
                    path.write_text(json.dumps(data, sort_keys=True) + '\n')
                repeat.append(json.loads(path.read_bytes()))
            runs.append(repeat)
        report['profiles'].append(dict(inputs=spec, original=observed, rust=runs))
    require(sha(runner.read_bytes()) == report['runner_sha256'], 'runner changed during capture')
    audit(stock, record)
    print(validate(report))
    data = gzip.compress(json.dumps(report, sort_keys=True, separators=(',', ':')).encode(), mtime=0)
    path = output / 'report.json.gz'
    if replay:
        require(path.read_bytes() == data, 'reconstructed SOA report differs')
    else:
        path.write_bytes(data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    capture(args.stock.resolve(), args.output.resolve(), args.replay)
