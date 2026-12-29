"""Run the S05 comparisons that follow the DNSSEC policy replay."""

import argparse

from compare import ROOT
import observe_multi_ede_cache
import verify_absent_peer_ecs_views
import verify_authority_handoff
import verify_background
import verify_broad_expiry_routes
import verify_broad_first
import verify_checked_ecs_routes
import verify_denial_bounds
import verify_denial_corpus
import verify_denial_handoff
import verify_do_signature
import verify_encrypted_padding
import verify_encrypted_zero_denial
import verify_exact_overlap
import verify_expired_inside
import verify_expired_short_source
import verify_ipv6_encrypted_zero_denial
import verify_integrated_bounds
import verify_insecure_child
import verify_iterative_cache_boundary
import verify_original_waiter_lifecycle
import verify_original_zero_coexistence
import verify_overlap_views
import verify_pinned_pq_positive
import verify_plain_retry
import verify_private_ecs_routes
import verify_s05_gap_evidence
import verify_short_source_ecs
import verify_short_source_views
import verify_signed_original
import verify_signed_shapes
import verify_signed_stale_ttl
import verify_signed_zero_denial
import verify_stale_ttl
import verify_source_zero_routes
import verify_source_zero_views
import verify_special_source_cap
import verify_udp_checked_ecs_cache
import verify_validation_lifetimes
import verify_vm108_cache
import verify_zero_coexistence


DENIAL_CHECKS = (
    (verify_denial_corpus, 'ordinary denial observations verified. Independent review remains open.'),
    (verify_denial_handoff, 'complementary Q040 observations reconciled. Product and scope findings remain open.'),
    (verify_insecure_child, 'independent insecure-child completion and checked/CD isolation verified. Bare-referral review remains open.'),
    (verify_validation_lifetimes, 'paired authenticated lifetime controls verified. Independent review remains open.'),
    (verify_denial_bounds, 'signed denial bounds and mixed NSEC3 controls verified. Review remains open.'),
)
SIGNED_EXPIRY_CHECKS = (
    (verify_signed_stale_ttl, 'signed A, AAAA, NSEC and NSEC3 expiry and recovery verified.'),
    (verify_signed_original, 'pinned denial, lifetime, peer-work and signed outage observations verified.'),
    (verify_signed_shapes, 'paired signed alias and MX outages and replacement reads verified.'),
    (verify_integrated_bounds, 'reporting-off lifetime boundaries and local authority controls verified.'),
)

CHECKS = (
    (verify_authority_handoff, 'live authority, shared ownership and native stale referral route pairs verified.'),
    (verify_s05_gap_evidence, 'paired S05 cache schedules and both signed authority-integrated runs verified.'),
    (verify_private_ecs_routes, 'private ECS route/source cases matched twice per executable.'),
    (verify_private_ecs_routes, 'private ECS TCP route/source cases matched twice per executable.',
     ROOT / 'evidence/s05/private-tcp-routes'),
    (verify_private_ecs_routes, 'private ECS additional route/source cases matched twice per executable.',
     ROOT / 'evidence/s05/private-additional-routes'),
    (verify_iterative_cache_boundary, 'iterative daemons matched across stock and observer pairs.'),
    (verify_udp_checked_ecs_cache, 'signed UDP daemons matched the frozen six-query schedule.'),
    (verify_vm108_cache, 'VM108 mixed-TTL replies verified; service-limit decisions remain open.'),
    *DENIAL_CHECKS,
    (verify_encrypted_padding, 'pinned encrypted-padding replies and the Rust regression verified.'),
    (verify_do_signature, 'original and Rust DO/signature and signed-negative integration processes verified.'),
    (verify_plain_retry, 'original/stock/observer sequential plain-retry processes verified.'),
    (verify_zero_coexistence, 'native zero-cap coexistence, independent expiry and authority controls verified.'),
    (verify_original_zero_coexistence, 'pinned original zero-cap lifecycle and separate Rust differences verified.'),
    (observe_multi_ede_cache, 'explicit-peer bounded multi-EDE stock/observer processes and cache state verified.'),
    (verify_signed_zero_denial, 'signed scoped zero-denial original/stock/observer processes verified.'),
    (verify_encrypted_zero_denial, 'encrypted signed-denial routes, controls and cache observations verified.'),
    (verify_checked_ecs_routes, 'CD/checked route responses, parent controls and cache partitions verified.'),
    (verify_short_source_ecs, 'short-source socket eligibility, route controls and direct cache state verified.'),
    (verify_expired_short_source, 'expired outside-client exclusion and held-peer/capture-refactor controls verified.'),
    (verify_expired_inside, 'covered-client stale delivery, completed refresh and warm selection verified.'),
    (verify_short_source_views, 'shorter-source cross-view selection, public disclosure and refresh isolation verified.'),
    (verify_absent_peer_ecs_views, 'absent-peer-ECS provenance, private views and refresh selection verified.'),
    (verify_pinned_pq_positive, 'pinned-original positive DNSSEC algorithms, independent fixtures and native cache state verified.'),
    (verify_source_zero_routes, 'source-zero route chronology, peer disclosure and actual cache selection verified.'),
    (verify_broad_expiry_routes, 'live narrow selection, broad expiry and scope/byte reclamation verified.'),
    (verify_special_source_cap, 'combined source classes, capped echoes and actual cache/source selections verified.'),
    (verify_exact_overlap, 'exact-source eligibility, overlap selection and DO/AD request preferences verified.'),
    (verify_broad_first, 'held broad-first publications, event order and actual scope selection verified.'),
    (verify_overlap_views, 'two-group/view overlap, upstream socket families and independent original controls verified.'),
    (verify_ipv6_encrypted_zero_denial, 'native IPv6 encrypted denials, fresh original controls and cache state verified.'),
    (verify_source_zero_views, 'source-zero view coexistence, independent expiry, exact cleanup and original controls verified.'),
    (verify_original_waiter_lifecycle, 'original caller continuations, bounded admission and unchanged common-input controls verified.'),
    (verify_stale_ttl, 'native stale TTL, retry deadlines, cache state and resolver counters verified.'),
    *SIGNED_EXPIRY_CHECKS,
    (verify_background, 'foreground reservation, background caps, queue pressure and sharing verified.'),
)


def verify():
    """Preserve the order and first failure of the integrated verifier."""
    for checker, message, *args in CHECKS:
        print(checker.verify(*args), message)


def diagnose(*, signed_reference=False):
    """Report each comparison independently without relaxing source checks."""
    checks = CHECKS
    if signed_reference:
        checks = DENIAL_CHECKS + SIGNED_EXPIRY_CHECKS
        print(f'Signed reference subset ({len(checks)} of {len(CHECKS)} checks)')
    failures = 0
    for checker, _, *args in checks:
        name = checker.__name__
        if args:
            name += f' ({args[0].name})'
        try:
            checker.verify(*args)
        except (ValueError, AssertionError, OSError) as error:
            failures += 1
            print(f'FAIL {name} {type(error).__name__} {error}')
        else:
            print(f'PASS {name}')
    print(f'{len(checks) - failures} passed, {failures} failed')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--signed-reference', action='store_true',
                        help='diagnose only the signed Q027 and Q040 comparisons')
    args = parser.parse_args()
    raise SystemExit(1 if diagnose(signed_reference=args.signed_reference) else 0)
