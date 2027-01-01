"""Check S04 input freshness, preserved archives and current feed observations.

The four policy test suites share one producer after the saved policy change.
Feed observations belong to the separately pinned optimized daemon.
None of these candidate pairs grants accepted structural-coverage credit.
"""

from pathlib import Path
import json
import sys

from feed_replays import CURRENT as CURRENT_FEED
from reviewed_evidence import verify_s04_decisions, verify_s04_refresh
from verify_feed_decisions import current_source_matches
from verify_feed_periodic_edits import (
    PERIODIC,
    source_inputs_current,
    verify as verify_periodic_edits,
)


ROOT = Path(__file__).resolve().parents[2]


def verify():
    """Validate archived observations and report source drift separately."""
    verify_s04_refresh(ROOT, verify_s04_decisions(ROOT), require_current_feed=False)
    hourly = verify_periodic_edits(trigger='periodic', require_current=False)
    feed_path = ROOT / 'evidence/s04/feed-status' / f'decisions-{CURRENT_FEED[0]}.json'
    feed_current = current_source_matches(ROOT, json.loads(feed_path.read_bytes()))
    periodic_current = source_inputs_current(PERIODIC)
    return dict(
        policy_cases=32,
        feed_cases=18,
        accepted_pairs=0,
        original_periodic_edit_runs=hourly['observations'],
        feed_source_current=feed_current,
        periodic_source_current=periodic_current,
        requalification_required=not (feed_current and periodic_current),
        review='pending independent review',
    )


def main():
    """Use exit 3 only when valid archived evidence needs source requalification."""
    result = verify()
    print(json.dumps(result, sort_keys=True))
    return 3 if result['requalification_required'] else 0


if __name__ == '__main__':
    sys.exit(main())
