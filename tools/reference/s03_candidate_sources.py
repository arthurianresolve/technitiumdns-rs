"""Combine the retained source checks with the separately bounded EDE observer.

Keep the structural crosswalk and its historical inputs unchanged. This adapter
adds no macro expansion or inferred primitive condition to that source census.
"""

import copy
import json
from pathlib import Path

from s03_ecs_construction import same
from s03_ede_observer import KEY, validate
from s03_ede_pairs import OBSERVER, candidate
from s03_source_crosswalk import validate_shared_candidate_sources as validate_retained_sources


def validate_shared_candidate_sources(source, shared, crosswalk, pairs, root=None):
    root = root or Path(__file__).resolve().parents[2]
    report = json.loads((root / 'evidence/s03/current/ede-options.json').read_bytes())
    base = json.loads((root / 'evidence/s03/current/map.json').read_bytes())
    validate(root, base, shared, source, crosswalk, report)
    expected = candidate(shared, report)[KEY]
    if any(key != KEY and ('ede_bound' in row.get('pair', {})
                          or row.get('pair', {}).get('source_observer') == OBSERVER)
           for key, row in pairs['slots'].items()):
        raise ValueError('S03 EDE observer bound reassigned to another guard')
    if not same(pairs['slots'][KEY].get('pair'), expected):
        raise ValueError('S03 EDE candidate source/copy evidence differs')
    retained = copy.deepcopy(pairs)
    del retained['slots'][KEY]
    retained['totals']['candidate pair'] -= 1
    result = validate_retained_sources(source, shared, crosswalk, retained, root=root)
    result['hardware-bounded EDE length sources; independent review pending'] = 1
    if sum(result.values()) != pairs['totals']['candidate pair']:
        raise ValueError('S03 extended candidate source partition differs')
    return result
