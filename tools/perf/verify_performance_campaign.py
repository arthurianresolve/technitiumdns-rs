#!/usr/bin/env python3
"""Validate the Q042 campaign registry without granting target-host credit."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from check_warm_cache_transports import validate_report
from run_operational_trials import warm_cache_report
from q042.schedule import COLUMNS, NATIVE, PAIRS, ROUNDS, SCOPES, VARIANTS, expectations, schedule


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN = ROOT / 'evidence/performance/q042-qualification-plan.json'
SCHEMA = 'technitiumdns-rs.q042-performance-qualification.v1'
REFERENCE_SHA256 = 'c7da06cdb86984a21a39014c16a9a0824bf5660c621614a927f87bee8076c244'
PROTOCOL_SHA256 = '24aba7eef34a12e096981527bb8aaf1986a53f1ea9fc028396e749d6745c7d2c'
COMPARATIVE_SHA256 = 'ff67220e5c9296364f5ac9aa4777461daf7da3ecc3a3dbba6f8278d87970aa45'
REQUIRED_TARGET_FIELDS = (
    'target_hardware', 'service_limits', 'matched_builds', 'paired_run_plan',
    'independent_traffic_observer', 'results', 'independent_review',
)
EXPECTED_GATE = {
    'require_absolute_service_limits': True,
    'minimum_paired_throughput_improvement_percent': 5,
    'maximum_low_load_p99_regression_percent': 5,
    'maximum_low_load_cpu_regression_percent': 5,
    'additional_loss_allowed_per_pair': 0,
    'require_correctness_in_every_phase': True,
    'require_independent_traffic_accounting': True,
    'require_predeclared_sample_plan_and_uncertainty': True,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


WARM_CACHE = {
    'warm-cache-bb474db3': '90be3c1c18a69674a4a6a92237e4a3c5c723474ce9887e5c23e94870964f100d',
    'warm-cache-multitransport-915263b8': '29a1a1c06fad0cd160c5f7ca9432808387af785fb2fb41f58395d85286c24a35',
}


def verify_warm_cache(folder, expected):
    """Check both runs and the deliberate peer contact against the same build."""
    digest = hashlib.sha256()
    for name in ('build-environment.json', 'run-a.json', 'run-b.json', 'negative-control.txt'):
        digest.update(hashlib.sha256((folder / name).read_bytes()).digest())
    require(digest.hexdigest() == expected, 'warm-cache diagnostic evidence changed')
    build = json.loads((folder / 'build-environment.json').read_bytes())
    multi = 'checker_sha256' in build
    identity = dict(candidate_commit=build['candidate_commit'],
                    binary_sha256=build['daemon_sha256' if multi else 'binary_sha256'],
                    harness_sha256=build['checker_sha256' if multi else 'harness_sha256'])
    count = 0
    for repeat in 'ab':
        path = folder / f'run-{repeat}.json'
        if multi:
            report = json.loads(path.read_bytes())
            validate_report(report, **identity)
            require(report['certificate_sha256'] == build['certificate_sha256']['run_' + repeat],
                    'warm-cache transport certificate differs')
        else:
            report = warm_cache_report(path, **identity)
        count += sum(len(row['samples']) for row in report['rows'])
    control = (folder / 'negative-control.txt').read_text().splitlines()[-1]
    prefix = 'tcp/' if multi else ''
    require(control.startswith(f'ValueError: timed {prefix}view-a/positive.cache.example sample 50 reached peer:'),
            'warm-cache peer injection failed for an unexpected reason')
    return count


DAEMON_FOLDER = Path('evidence/s15/q042-fd337d68')
DAEMON_REPORTS = ('summary.json', 'reload.json', 'refactor.json', 'controls.json',
                  'refactor-controls.json', 'held-a.json', 'held-b.json')
DAEMON_DIGEST = 'ebf8dfa88a478c441beec87481db1ac140d8b4b37315a02f1b73754b152f3e5c'
REPEATED_WARM = {
    'udp': 'f63b1aed5c03636d722da7a3f61cab20b773fe30f26c64b37868ccd71f010c1c',
    'encrypted-and-tcp': '25c8a2691dc80aa4aa545368700839bcfca2b3c1ac3999ced675b2e5f2e73c39',
}


# The first archive predates the seven-second reference profile. Its held
# runs used a later managed host while retaining the same Rust executable.
HELD_REFERENCE = '03c7030e847ba51bc394bfe057d9e8993f0612403c467a44e87699b917177002'


def verify_series(summary):
    """Check each observation against the schedule, including intentional nonresponses."""
    manifest = summary['manifest']
    env = summary['environment'].copy()
    identity = env.pop('environment_id')
    canonical = json.dumps(env, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    require(identity == hashlib.sha256(canonical).hexdigest() == manifest['environment_id']
            and env['source']['dirty']['clean'] is True and env['source']['commit'] == manifest['commit']
            and env['scope'] == manifest['scope'] == 'shared-host-loopback-diagnostic'
            and env['build']['profile'] == 'release'
            and env['environment']['process_affinity'] == manifest['cpu_affinity']
            and type(manifest['target_credit']) is int and manifest['target_credit'] == 0,
            'diagnostic environment differs')
    binaries = manifest['binaries']
    require(set(binaries) == {'stock', 'technitium', 'experiment'}
            and binaries == {k: v['sha256'] for k, v in env['build']['artifacts'].items()}
            and binaries['experiment'] == manifest['overlay']['binary'] != binaries['stock']
            and manifest['overlay']['lock'] == env['build']['cargo_lock_sha256'],
            'diagnostic executable differs')
    trial = summary['diagnostic']
    require(manifest['pairs'] == PAIRS and manifest['rounds'] == ROUNDS
            and trial['columns'] == COLUMNS and tuple(trial['sockets']) == VARIANTS
            and len(summary['referral']) == 2, 'diagnostic schedule differs')
    replied = 0
    for run, (index, actor) in zip(trial['runs'], schedule(), strict=True):
        phases = NATIVE if actor in VARIANTS else tuple(SCOPES)
        require(type(run['index']) is int and run['index'] == index and run['actor'] == actor
                and tuple(run['samples']) == phases, 'diagnostic actor or workload differs')
        for name, row in run['samples'].items():
            counts = list(map(sum, zip(*expectations(name))))
            require(len(row) == len(COLUMNS) and all(type(n) is int and n >= 0 for n in row)
                    and row[:3] == counts, f'{actor}/{name} accounting differs')
            require(row[3] > 0 and row[4] <= row[5] <= row[6] <= row[3] // 1000 and row[8] > 0,
                    f'{actor}/{name} timing or memory differs')
            replied += row[1]
    require(replied == 65070, 'diagnostic reply total differs')
    return replied


def verify_controls(series, control, held=None, *, managed=None):
    """Bind the startup, shutdown and optional held-refresh controls to their build."""
    manifest = series['manifest']
    binaries = manifest['binaries']
    require(control['binary'] == binaries['experiment'] and control['startup_rejected'] is True
            and control['restart'] == 'control' and control['shutdown'] == list(VARIANTS),
            'wrong receiver control')
    if held is not None:
        first, second = held
        digests = first['digests']
        require(first['pid'] != second['pid'] and digests == second['digests']
                and digests['stock'] == binaries['stock'] and digests['original'] == binaries['technitium']
                and digests['managed'] == (managed or manifest['original_dll']),
                'downstream recovery controls differ')


def verify_repeats(root, evidence, folder, series, modes):
    manifest = series['manifest']
    count = 0
    for mode, expected in modes.items():
        path = folder / mode / 'build-environment.json'
        require(str(path) in evidence, 'warm repeat missing from plan')
        build = json.loads((root / path).read_bytes())
        key = 'binary_sha256' if mode == 'udp' else 'daemon_sha256'
        require(build['environment_id'] == manifest['environment_id']
                and build['candidate_commit'] == manifest['commit']
                and build[key] == manifest['binaries']['stock'], 'warm repeat from another build')
        count += verify_warm_cache(root / folder / mode, expected)
    require(count == 4000, 'repeated warm-cache coverage differs')
    return count


def read_reports(root, evidence, folder, names, expected):
    digest = hashlib.sha256()
    reports = {}
    for name in names:
        require(str(folder / name) in evidence, f'{name} missing from plan')
        raw = (root / folder / name).read_bytes()
        digest.update(hashlib.sha256(raw).digest())
        reports[name] = json.loads(raw)
    require(digest.hexdigest() == expected, 'daemon or scoped referral evidence changed')
    return reports


REPLAY_REPORTS = ('summary.json', 'controls.json', 'held-a.json', 'held-b.json')
REPLAYS = {
    '22f5589d94465b74810bbf92624c8d91414a4c9b': (
        'd0a2ef2f610eac175f983f6a1d0dcfba452f74ffe062a93a3fcaf998b612a4dd', {
            'udp': '61916fae6e9c58b9efac059018fc53a7852f175dd04d2c9d7e8881ef8e6c76f8',
            'encrypted-and-tcp': '2b4798cb5a8e01378a87b7396ca405dfb2b6581884000c5c1a7384adcb5302c0',
        }),
    '7212323b4e05c1e5013dd3c360d8ef0a9288646c': (
        '958d5e85105c11a37d1c5869c00a081ec8418363c53c949652a88e4e9540add6', {
            'udp': 'c4e4caf62682d7c55ca6c9b574f4c16c5e8f575e8dabcf5250283bada0386d66',
            'encrypted-and-tcp': 'e76385f461229bc798d46772ccf7703e8651ca06ffabbbda11ee34bc006d6bc4',
        }),
}


def verify_daemon_trials(root, evidence):
    """Keep the original three-series archive independently pinned."""
    archive = read_reports(root, evidence, DAEMON_FOLDER, DAEMON_REPORTS, DAEMON_DIGEST)
    total = sum(verify_series(archive[name]) for name in ('summary.json', 'reload.json', 'refactor.json'))
    verify_controls(archive['reload.json'], archive['controls.json'],
                    (archive['held-a.json'], archive['held-b.json']), managed=HELD_REFERENCE)
    verify_controls(archive['refactor.json'], archive['refactor-controls.json'])
    warm = verify_repeats(root, evidence, DAEMON_FOLDER, archive['refactor.json'], REPEATED_WARM)
    for commit, (digest, modes) in REPLAYS.items():
        folder = Path('evidence/s15') / f'q042-{commit[:8]}'
        reports = read_reports(root, evidence, folder, REPLAY_REPORTS, digest)
        series = reports['summary.json']
        require(series['manifest']['commit'] == series['manifest']['overlay']['commit'] == commit,
                'wrong replay revision')
        total += verify_series(series)
        verify_controls(series, reports['controls.json'], (reports['held-a.json'], reports['held-b.json']))
        warm += verify_repeats(root, evidence, folder, series, modes)
    return total, warm


def verify(plan, *, root=ROOT):
    require(type(plan) is dict and plan.get('schema') == SCHEMA,
            'unsupported Q042 performance plan')
    require(plan.get('case_ids') == [
        'Q042', 'S03-UDP-BATCH-001', 'S03-UDP-BATCH-002',
        'S03-UDP-BATCH-003', 'S03-UDP-BATCH-004', 'S03-UDP-BATCH-005',
        'S03-UDP-BATCH-006', 'S03-UDP-BATCH-007', 'S03-UDP-BATCH-008',
        'S15-IO-001', 'S15-IO-002',
    ], 'Q042 case ownership differs')
    historical = plan.get('historical_shared_host_campaign')
    require(type(historical) is dict and historical.get('status') == 'diagnostic-only' and
            isinstance(historical.get('environment_identity'), str) and
            'not reconstructed or inferred' in historical['environment_identity'],
            'historical environment gaps must remain explicit')
    evidence = historical.get('evidence')
    require(isinstance(evidence, list) and len(evidence) >= 2 and
            len(evidence) == len(set(evidence)), 'historical evidence list is incomplete')
    for path in evidence:
        require(isinstance(path, str) and not path.startswith('/') and
                all(part not in ('', '.', '..') for part in path.split('/')) and
                (root / path).is_file(), f'historical evidence is missing: {path}')

    for receiver in ('shards', 'compact', 'grouped64'):
        require(f'evidence/s03/udp-{receiver}-evaluation/README.md' in evidence,
                f'{receiver} multi-queue diagnostic missing from plan')
    replies = 0
    for name, digest in WARM_CACHE.items():
        folder = Path('evidence/s15') / name
        require(str(folder / 'README.md') in evidence, 'warm-cache diagnostic missing from plan')
        replies += verify_warm_cache(root / folder, digest)
    require(replies == 4000, 'warm-cache diagnostic coverage differs')

    verified, repeated = verify_daemon_trials(root, evidence)
    target = plan.get('target_host_campaign')
    require(type(target) is dict and target.get('status') == 'unqualified' and
            target.get('environment_scope') == 'target-host-qualification',
            'target-host campaign cannot be qualified by shared-host data')
    profile = json.dumps(plan.get('reference_profile'), sort_keys=True, separators=(',', ':')).encode()
    comparative = json.dumps(plan.get('comparative_profile'), sort_keys=True, separators=(',', ':')).encode()
    require(hashlib.sha256(comparative).hexdigest() == COMPARATIVE_SHA256, 'comparative protocol changed')
    require(plan.get('levels') == ['regression', 'comparative', 'reference', 'deployment']
            and hashlib.sha256(profile).hexdigest() == REFERENCE_SHA256, 'reference proposal changed')
    protocol = json.dumps(plan.get('target_run_protocol'), sort_keys=True, separators=(',', ':')).encode()
    require(hashlib.sha256(protocol).hexdigest() == PROTOCOL_SHA256, 'Q042 paired protocol changed')
    require(isinstance(target.get('missing_inputs'), list) and len(target['missing_inputs']) == 6 and
            all(isinstance(item, str) and item.strip() for item in target['missing_inputs']) and
            len(set(target['missing_inputs'])) == 6,
            'target-host qualification gaps are not explicit')
    require(all(field in target and target[field] is None for field in REQUIRED_TARGET_FIELDS),
            'target-host qualification claims inputs or results that are not recorded')
    require(json.dumps(plan.get('acceptance_gate'), sort_keys=True) == json.dumps(EXPECTED_GATE, sort_keys=True),
            'Q042 acceptance criteria differ from the architecture')
    require(isinstance(plan.get('scope_limit'), str) and
            'cannot satisfy target-host qualification' in plan['scope_limit'],
            'shared-host scope limit is missing')
    return {
        'historical_campaign': historical['status'],
        'comparative_profile': plan['comparative_profile']['status'],
        'reference_profile': plan['reference_profile']['status'],
        'warm_cache_replies': replies,
        'q042_loopback_replies': verified,
        'repeated_warm_cache_replies': repeated,
        'target_host_campaign': target['status'],
        'missing_target_inputs': len(target['missing_inputs']),
        'target_qualification_credit': 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, default=DEFAULT_PLAN)
    args = parser.parse_args()
    try:
        result = verify(json.loads(args.plan.read_text()), root=ROOT)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, f'Q042 campaign plan rejected: {error}\n')
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
