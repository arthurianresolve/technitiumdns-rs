#!/usr/bin/env python3
"""Verify submitted synthetic observations offline; never writes expected evidence."""

from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[2]


def verify(*, diagnose_followups=False):
    """Run comparisons in dependency order, passing on only verified provenance."""
    from evidence_checks import (
        authority, cache_denials, current, dnssec, ecs_privacy, forwarding,
        foundation, policy, sharing, signed_stale, stale, validation,
        views_ecs, wire_fallbacks,
    )
    import verify_s05_followups
    import verify_feed_periodic_edits

    requalification_required = current.verify() == 3
    foundation.verify()
    core, blocking_assemblies, forwarding_report = policy.verify(require_current_feed=False)
    periodic_requalification_required = not verify_feed_periodic_edits.source_inputs_current(
        verify_feed_periodic_edits.PERIODIC)
    from feed_replays import CURRENT as CURRENT_FEED
    from verify_feed_decisions import current_source_matches
    feed_path = ROOT / 'evidence/s04/feed-status' / f'decisions-{CURRENT_FEED[0]}.json'
    feed_requalification_required = not current_source_matches(ROOT, json.loads(feed_path.read_bytes()))
    cache_denials.verify()
    ecs_requalification_required = not ecs_privacy.verify()
    wire_fallbacks.verify()
    reply_assemblies, reply_provenance = sharing.verify(core, blocking_assemblies, forwarding_report)
    stale_requalification_required = stale.verify(reply_assemblies, reply_provenance)
    validation_provenance = validation.verify(reply_assemblies)
    signed_stale.verify(validation_provenance)
    views_ecs.verify()
    forwarding_requalification_required = forwarding.verify()
    dnssec_requalification_required = dnssec.verify()
    authority.verify()
    # Run independent S06 and S07 comparisons even when S05 needs new captures.
    # Stale follow-ups still fail the combined evidence check.
    if diagnose_followups:
        followup_status = verify_s05_followups.diagnose()
        if followup_status not in (0, 3):
            return followup_status
    else:
        followup_status = verify_s05_followups.verify()
    return 3 if (requalification_required or periodic_requalification_required
                 or feed_requalification_required or ecs_requalification_required
                 or stale_requalification_required or forwarding_requalification_required
                 or dnssec_requalification_required
                 or followup_status == 3) else 0


def main(argv=None):
    """Run the full offline suite or just the comparison phase used by CI."""
    args = sys.argv[1:] if argv is None else argv
    if not args:
        from evidence_runner import verify_in_phases
        return verify_in_phases(Path(__file__))
    if args != ['--comparisons-only']:
        raise SystemExit('usage: verify_evidence.py [--comparisons-only]')
    return verify(diagnose_followups=True)


if __name__ == '__main__':
    sys.exit(main())
