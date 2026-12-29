"""Qualify submitted legacy and runtime-input snapshots.

Current qualification is the default. Archive validation binds the submitted
snapshot to its recorded commit and grants no current-source credit. Both
snapshot schemas are explicit and validated against their source revision.
"""

from compare_policy_lists import require
from runtime_source import validate_runtime_source


def qualify_runtime_source(snapshot, root, commit, *, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(type(snapshot) is dict and type(snapshot.get('schema')) is int
            and snapshot['schema'] in (1, 2),
            'submitted runtime source snapshot missing or unsupported')
    validate_runtime_source(snapshot, root, commit, require_current=require_current)
