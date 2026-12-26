"""Check the two same-binary FIFO/SIEVE and question-backoff replays."""

from copy import deepcopy
from hashlib import sha256
import json
import re
import subprocess
from pathlib import Path

from capture_forwarder_trials import validate_pair
from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source

ROOT = Path(__file__).resolve().parents[2]
S05 = ROOT / 'evidence/s05'
ARCHIVE = S05 / 'forwarder-trials-056dcffc'
BASELINE = S05 / 'integrated-forwarder-9a58c9bb'
BASELINE_SHA = 'bb3117bad09bf959dcc59074584a3b9951c93c052a7d1f1dc49d641209b8b355'
FOLDER = S05 / 'integrated-forwarder-8c282fed'
INTEGRATED_SHA = '5bf8f2355916862b18efd5f53c6cf56a0ecca1c61581023327dd5069e367505f'
GROUP_SHA = 'b421fc6125a93d9cf8b6c2114117c0fe4c43d09ba3e9776aac10e46e9bc675ef'
TEST_SOURCE = 'crates/tdnsd/tests/forwarding_config.rs'
ADAPTIVE_TEST = 's05_forward_002_adaptive_health_configuration_runs_and_rejects_bad_limits'


def outcomes(report):
    """Keep ordered functional observations, excluding build and host measurements."""
    result = deepcopy(report)
    for run in result['cache']:
        del run['binary_sha256'], run['peak_rss_kib']
        for phase in run['phases'].values():
            del phase['p99_us']
    for schedule in result['backoff']:
        for row in schedule['rows']:
            del row['elapsed_us']
    return result


def compare(report, expected, binary):
    require(all(run['binary_sha256'] == binary for run in report['cache']),
            'forwarder release binary differs')
    require(same_record(outcomes(report), expected), 'cache or retry observations differ')


def validate_build(build, previous):
    require(type(build['schema']) is int and build['schema'] == 2 and build['review_status'] == 'Independent review pending'
            and build['rustc'].startswith('rustc 1.99.1 '), 'forwarder build or approval differs')
    for key in ('source_commit', 'capture_commit', 'peer_commit'):
        commit = build[key]
        require(re.fullmatch('[a-f0-9]{40}', commit) and
                subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT).returncode == 0,
                'forwarder source is outside the candidate history')
        qualify_runtime_source(build['runtime_source'], ROOT, commit)
    baseline = json.loads((BASELINE / 'build.json').read_bytes())
    # The release test source gained an adaptive-health regression. Its digest
    # is checked against the producer and checkout alongside the frozen inputs.
    inputs = build['inputs_sha256']
    require(inputs.keys() == baseline['inputs_sha256'].keys() and
            all(inputs.get(path) == digest for path, digest in previous['inputs_sha256'].items()
                if path != TEST_SOURCE),
            'forwarder fixture set incomplete or changed')
    peer = 'tools/resolver-spike'
    for ref in (build['peer_commit'], 'HEAD'):
        tree = subprocess.check_output(['git', 'rev-parse', f'{ref}:{peer}'], cwd=ROOT, text=True).strip()
        require(tree == build['peer']['tree'], 'forwarder validation peer changed')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--', peer],
                                        cwd=ROOT), 'forwarder validation peer has local edits')
    for path, digest in build['inputs_sha256'].items():
        blob = subprocess.check_output(['git', 'show', build['peer_commit'] + ':' + path], cwd=ROOT)
        require(sha256(blob).hexdigest() == digest == sha256((ROOT / path).read_bytes()).hexdigest(),
                f'forwarder trial input changed: {path}')
    for role, profile, features in [('stock', 'release', []), ('signed', 'dev', ['tdns-resolver/fixture-roots']),
                                    ('observer', 'dev', []), ('peer', 'dev', ['validation'])]:
        item = build[role]
        require(item['profile'] == profile and item['features'] == features and
                all(re.fullmatch('[a-f0-9]{64}', item[k]) for k in ('binary_sha256', 'compiler_messages_sha256')),
                'forwarder binary or compiler identity differs')
        if role != 'peer':
            require(same_record(item['project_artifacts'], previous['stock']['project_artifacts']),
                    'forwarder project or vendor rebuild differs')
    expected = [r for r in previous['stock']['project_artifacts'] if r['target'] != 'tdnsd']
    expected.append(dict(manifest='tools/resolver-spike/Cargo.toml', target='tdns-resolver-spike', fresh=False))
    require(same_record(build['peer']['project_artifacts'], sorted(expected, key=lambda row: row['manifest'])),
            'forwarder peer project rebuild differs')
    require(build['signed']['binary_sha256'] == build['matrix']['stock']
            and len({build[k]['binary_sha256'] for k in ('stock', 'signed', 'observer', 'peer')} |
                    {build['matrix']['observer']}) == 5, 'forwarder role separation differs')
    tests = build['forwarding_tests']
    required = set(baseline['forwarding_tests']['passed']) | {ADAPTIVE_TEST}
    require(tests['compiled'] == tests['passed'] == sorted(required) and
            set(previous['sharing']['passed']) <= required and
            all(re.fullmatch('[a-f0-9]{64}', tests[k]) for k in ('daemon_sha256', 'test_binary_sha256', 'log_sha256')) and
            tests['daemon_sha256'] != build['stock']['binary_sha256'], 'forwarder release test coverage differs')


def verify():
    verify_group(ROOT, sorted(ARCHIVE.glob('*.json')), GROUP_SHA, 'archived forwarder trials')
    verify_group(ROOT, sorted(BASELINE.glob('*.json')), BASELINE_SHA, 'previous integrated forwarder trials')
    verify_group(ROOT, sorted(FOLDER.glob('*.json')), INTEGRATED_SHA, 'integrated forwarder trials')
    previous = json.loads((ARCHIVE / 'build.json').read_bytes())
    qualify_runtime_source(previous['runtime_source'], ROOT, previous['source_commit'], require_current=False)
    baseline = json.loads((BASELINE / 'build.json').read_bytes())
    for key in ('source_commit', 'capture_commit', 'peer_commit'):
        qualify_runtime_source(baseline['runtime_source'], ROOT, baseline[key], require_current=False)
    build = json.loads((FOLDER / 'build.json').read_bytes())
    validate_build(build, previous)
    validate_pair(*(json.loads((S05 / f'forwarder-trials-reference-{part}.json').read_bytes())
                    for part in ('a', 'b')))
    prior = outcomes(json.loads((S05 / 'forwarder-trials-f81a7e3-same-binary.json').read_bytes()))
    for folder, evidence in ((ARCHIVE, previous), (BASELINE, baseline), (FOLDER, build)):
        for part in ('a', 'b'):
            compare(json.loads((folder / f'run-{part}.json').read_bytes()), prior,
                    evidence['stock']['binary_sha256'])
    return build


if __name__ == '__main__':
    verify()
    print('Both forwarder replays match the prior Rust schedule. Independent review remains open.')
