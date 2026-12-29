"""Qualify submitted legacy and runtime-input snapshots.

Current qualification is the default. Archive validation binds the submitted
snapshot to its recorded commit and grants no current-source credit. Every
supported snapshot schema is explicit and validated against its source
revision.
"""

from compare_policy_lists import require
from runtime_source import SUPPORTED_SCHEMAS, validate_runtime_source


def qualify_runtime_source(snapshot, root, commit, *, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(type(snapshot) is dict and type(snapshot.get('schema')) is int
            and snapshot['schema'] in SUPPORTED_SCHEMAS,
            'submitted runtime source snapshot missing or unsupported')
    validate_runtime_source(snapshot, root, commit, require_current=require_current)
