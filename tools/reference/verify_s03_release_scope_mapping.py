"""Check the captured S03 release map against its selected cohort bindings."""

import gzip
import hashlib
import json
import sys
from pathlib import Path

from compare_policy_lists import require
from runtime_source import same_release_runtime_source
from s03_cohort import CURRENT
from verify_s03_refresh_inventory import validate as validate_inventory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/decision-coverage'))
import s03_current_release_scopes as release_scopes


def validate(report, summary, build, inventory, *, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    release_scopes.validate(report)
    validate_inventory(inventory, require_current=require_current)
    inventory_bytes = (CURRENT / 'inventory.json.gz').read_bytes()
    require(report['source_commit'] == build['source_commit'] == inventory['build']['source_commit']
            and report['binary_sha256'] == build['binary_sha256']
            and report['inventory_sha256'] == hashlib.sha256(inventory_bytes).hexdigest(),
            'S03 release scope source, binary or inventory binding differs')
    require(not require_current or same_release_runtime_source(ROOT, report['source_commit'], 'HEAD'),
            'S03 release scope source differs from current runtime')

    scopes = report['scopes']
    summary_scopes = summary.get('scopes')
    require(type(summary_scopes) is dict and set(summary_scopes) == set(release_scopes.SCOPES),
            'S03 release scope summary scope set differs')
    for scope in release_scopes.SCOPES:
        row, expected = scopes[scope], summary_scopes[scope]
        require(expected == {key: row[key] for key in (
            'compiled_source_spans', 'compiled_occurrences', 'source_decision_facts',
            'current_function_bodies', 'ambiguous_function_names')},
            f'S03 release scope summary differs for {scope}')
    require(summary.get('unique_candidate_source_spans') == report['unique_candidate_source_spans']
            and summary.get('candidate_site_memberships') == report['candidate_site_memberships']
            and summary.get('shared_source_sites_pending_owner_review')
                == len(report['shared_source_sites_pending_owner_review'])
            and summary.get('unresolved_selected_source_sites')
                == len(report['unresolved_selected_source_sites'])
            and summary.get('accepted_pair_credit') == 0
            and summary.get('release_critical_denominator') is None
            and summary.get('release_coverage_percent') is None
            and summary.get('rejection_controls') == 16
            and release_scopes.controls(report) == 16,
            'S03 release scope summary or review limits differ')
    return dict(scopes=len(scopes), unique_candidate_source_spans=report['unique_candidate_source_spans'],
                candidate_site_memberships=report['candidate_site_memberships'], accepted_pair_credit=0,
                release_critical_denominator=None, release_coverage_percent=None,
                review_status=report['review_status'])


def verify(*, require_current=True):
    report = json.loads((CURRENT / 'release-scope-mapping.json').read_bytes())
    summary = json.loads((CURRENT / 'release-scope-summary.json').read_bytes())
    build = json.loads((CURRENT / 'build.json').read_bytes())
    inventory = json.loads(gzip.decompress((CURRENT / 'inventory.json.gz').read_bytes()))
    return validate(report, summary, build, inventory, require_current=require_current)
