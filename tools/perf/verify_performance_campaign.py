#!/usr/bin/env python3
"""Validate the Q042 campaign registry without granting target-host credit."""

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN = ROOT / 'evidence/performance/q042-qualification-plan.json'
SCHEMA = 'technitiumdns-rs.q042-performance-qualification.v1'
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


def verify(plan, *, root=ROOT):
    require(type(plan) is dict and plan.get('schema') == SCHEMA,
            'unsupported Q042 performance plan')
    require(plan.get('case_ids') == [
        'Q042', 'S03-UDP-BATCH-001', 'S03-UDP-BATCH-002',
        'S03-UDP-BATCH-003', 'S03-UDP-BATCH-004', 'S03-UDP-BATCH-005',
        'S03-UDP-BATCH-006', 'S03-UDP-BATCH-007', 'S03-UDP-BATCH-008',
        'S15-IO-001',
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

    target = plan.get('target_host_campaign')
    require(type(target) is dict and target.get('status') == 'unqualified' and
            target.get('environment_scope') == 'target-host-qualification',
            'target-host campaign cannot be qualified by shared-host data')
    require(isinstance(target.get('missing_inputs'), list) and len(target['missing_inputs']) >= 5 and
            all(isinstance(item, str) and item for item in target['missing_inputs']),
            'target-host qualification gaps are not explicit')
    require(all(target.get(field) is None for field in REQUIRED_TARGET_FIELDS),
            'target-host qualification claims inputs or results that are not recorded')
    require(plan.get('acceptance_gate') == EXPECTED_GATE,
            'Q042 acceptance criteria differ from the architecture')
    require(isinstance(plan.get('scope_limit'), str) and
            'cannot satisfy target-host qualification' in plan['scope_limit'],
            'shared-host scope limit is missing')
    return {
        'historical_campaign': historical['status'],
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
