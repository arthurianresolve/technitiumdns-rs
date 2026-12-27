"""Check S04 input freshness, preserved archives and current feed observations.

Policy test reports retain their actual producers. Unchanged scoped inputs can
retain earlier observations; the changed CNAME dependency requires fresh test
profiles. Feed observations belong to the separately pinned optimized daemon.
None of these candidate pairs grants accepted structural-coverage credit.
"""

from pathlib import Path

from reviewed_evidence import verify_s04_decisions, verify_s04_refresh


ROOT = Path(__file__).resolve().parents[2]


def verify():
    """Apply both digest pins and semantic/source checks before reporting scope."""
    verify_s04_refresh(ROOT, verify_s04_decisions(ROOT))
    return dict(policy_cases=32, feed_cases=18, accepted_pairs=0,
                review='pending independent review')


if __name__ == '__main__':
    print(verify())
