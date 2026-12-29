"""Check S04 input freshness, preserved archives and current feed observations.

The four policy test suites share one producer after the saved policy change.
Feed observations belong to the separately pinned optimized daemon.
None of these candidate pairs grants accepted structural-coverage credit.
"""

from pathlib import Path

from reviewed_evidence import verify_s04_decisions, verify_s04_refresh
from verify_feed_periodic_edits import verify as verify_periodic_edits


ROOT = Path(__file__).resolve().parents[2]


def verify():
    """Apply both digest pins and semantic/source checks before reporting scope."""
    verify_s04_refresh(ROOT, verify_s04_decisions(ROOT))
    hourly = verify_periodic_edits(trigger='periodic')
    return dict(policy_cases=32, feed_cases=18, accepted_pairs=0,
                original_periodic_edit_runs=hourly['observations'],
                review='pending independent review')


if __name__ == '__main__':
    print(verify())
