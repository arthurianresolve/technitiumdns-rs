#!/usr/bin/env python3
"""Validate the Q042 campaign registry without granting target-host credit."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from check_warm_cache_transports import validate_report
from run_operational_trials import warm_cache_report


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN = ROOT / 'evidence/performance/q042-qualification-plan.json'
SCHEMA = 'technitiumdns-rs.q042-performance-qualification.v1'
REFERENCE_SHA256 = 'c7da06cdb86984a21a39014c16a9a0824bf5660c621614a927f87bee8076c244'
PROTOCOL_SHA256 = 'e3b672630b9119181f12121eaf7b681db8d1a4f200ae75f7ae41827de152e62c'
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

    for receiver in ('shards', 'compact'):
        require(f'evidence/s03/udp-{receiver}-evaluation/README.md' in evidence,
                f'{receiver} multi-queue diagnostic missing from plan')
    replies = 0
    for name, digest in WARM_CACHE.items():
        folder = Path('evidence/s15') / name
        require(str(folder / 'README.md') in evidence, 'warm-cache diagnostic missing from plan')
        replies += verify_warm_cache(root / folder, digest)
    require(replies == 4000, 'warm-cache diagnostic coverage differs')

    diagnostic = 'evidence/s15/q042-fd337d68/summary.json'
    require(diagnostic in evidence and hashlib.sha256((root / diagnostic).read_bytes()).hexdigest() ==
            '4d128bbb4952b3c0298686ee3ba0b02bfbbc89e14883a43158bb0a2b817b1fd1',
            'Q042 diagnostic or scoped referral evidence changed')
    summary = json.loads((root / diagnostic).read_bytes())
    runs = summary['diagnostic']['runs']
    verified = sum(sample[1] for run in runs for sample in run['samples'].values())
    require(len(runs) == 60 and verified == 65070 and len(summary['referral']) == 2
            and summary['manifest']['target_credit'] == 0, 'Q042 diagnostic coverage differs')
    target = plan.get('target_host_campaign')
    require(type(target) is dict and target.get('status') == 'unqualified' and
            target.get('environment_scope') == 'target-host-qualification',
            'target-host campaign cannot be qualified by shared-host data')
    profile = json.dumps(plan.get('reference_profile'), sort_keys=True, separators=(',', ':')).encode()
    require(plan.get('levels') == ['regression', 'reference', 'deployment']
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
        'reference_profile': plan['reference_profile']['status'],
        'warm_cache_replies': replies,
        'q042_loopback_replies': verified,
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
