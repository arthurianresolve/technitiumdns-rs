"""Qualify submitted snapshots without changing the historical capture helper.

Current qualification is the default. Explicit archive validation still binds
the complete snapshot to its recorded commit and grants no current-source credit.
Unlike legacy captures, these submitted records must retain their snapshot.
"""

from compare_policy_lists import require
from runtime_source import validate_runtime_source


def qualify_runtime_source(snapshot, root, commit, *, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(type(snapshot) is dict and type(snapshot.get('schema')) is int,
            'submitted runtime source snapshot missing or unsupported')
    validate_runtime_source(snapshot, root, commit, require_current=require_current)
