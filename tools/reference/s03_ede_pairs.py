"""Project reviewed-for-engineering EDE observations into one candidate slot."""

import json

from s03_ecs_construction import same
from s03_ede_observer import KEY, REVIEW, validate
from verify_s03_matrix import slots


OBSERVER = 'hardware-bounded EDE retain copies; independent review pending'


def pair(root, shared, source, crosswalk, measurements, reports):
    report = reports['ede-options']
    base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
    validate(root, base, shared, source, crosswalk, report)
    for cases in report['trials']:
        for row in cases.values():
            if not same(measurements['profiles'][row['profile_sha256']], row['shared']):
                raise ValueError('EDE pair shared measurements differ from its observed profile')
    return candidate(shared, report)


def candidate(shared, report):
    site, occurrence = slots(shared)[KEY]
    return {KEY: dict(rule='unique-cause-compatible', decision_id=site['source_review']['decision_id'],
                      compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                      ede_bound=report['source_bound'], source_observer=OBSERVER, review_status=REVIEW,
                      compiled_copies=report['length_pairs'],
                      non_target_proof='Both mapped retain copies have separately identified callback invocations. '
                      'All four non-target checks are evaluated true in both endpoints. Only payload length and '
                      'the resulting retain decision change. No aggregate-pattern or other-copy credit is granted.')}
