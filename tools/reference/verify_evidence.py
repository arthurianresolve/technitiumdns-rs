#!/usr/bin/env python3
"""Verify submitted synthetic observations offline; never writes expected evidence."""

from pathlib import Path
import sys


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
    core, blocking_assemblies, forwarding_report = policy.verify()
    periodic_requalification_required = not verify_feed_periodic_edits.source_inputs_current(
        verify_feed_periodic_edits.PERIODIC)
    cache_denials.verify()
    ecs_privacy.verify()
    wire_fallbacks.verify()
    reply_assemblies, reply_provenance = sharing.verify(core, blocking_assemblies, forwarding_report)
    stale.verify(reply_assemblies, reply_provenance)
    validation_provenance = validation.verify(reply_assemblies)
    signed_stale.verify(validation_provenance)
    views_ecs.verify()
    forwarding.verify()
    dnssec.verify()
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
