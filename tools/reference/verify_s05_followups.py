"""Run the S05 comparisons that follow the DNSSEC policy replay."""

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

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
import verify_s05_signed_ecs_current
import verify_s05_integrated_authority_current
import verify_s05_current_scope_aggregate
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
    (verify_s05_signed_ecs_current, 'current-source signed DoT and DoH ECS schedules verified.'),
    (verify_s05_integrated_authority_current, 'current-source signed authority pair and 94 controls verified.'),
    (verify_s05_current_scope_aggregate, 'current cache, UDP reuse, authority, ECS and denial process identities are disjoint.'),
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


# runtime_source.py is itself a pinned capture input. Recognize only its
# exact drift error, never a missing, dirty or corrupted source snapshot.
RUNTIME_DRIFT = 'runtime source differs from current committed source'
STALE_EXIT = 3


CHECK_ERRORS = (ValueError, AssertionError, OSError, KeyError, subprocess.CalledProcessError)


def _name(check):
    checker, _, *args = check
    return checker.__name__ + (f' ({args[0].name})' if args else '')


def _verify(check, report):
    """Report drift before checking the archive, even if its controls fail."""
    checker, _, *args = check
    try:
        return False, checker.verify(*args)
    except ValueError as error:
        if error.args != (RUNTIME_DRIFT,) or checker is verify_original_waiter_lifecycle:
            raise
        report(f'STALE {_name(check)} {error}')

    # Archive mode can select older reports and a smaller scope. A valid
    # archive never supplies a candidate result or clears the stale gate.
    checker.verify(*args, require_current=False)
    return True, None


def verify():
    """Continue past stale reports, but stop immediately on any hard failure."""
    stale = 0
    for check in CHECKS:
        archived, result = _verify(check, print)
        if archived:
            stale += 1
            print(f'ARCHIVE PASS {_name(check)}', flush=True)
        else:
            print(result, check[1])
    if stale:
        raise ValueError(f'S05 checks requiring requalification: {stale} ({RUNTIME_DRIFT})')


def _diagnose_one(index):
    """Keep both attempts in one worker and return only the verdict and log lines."""
    check = CHECKS[index]
    name = _name(check)
    lines = []
    try:
        archived, _ = _verify(check, lines.append)
    except CHECK_ERRORS as error:
        prefix = 'ARCHIVE ' if lines else ''
        lines.append(f'{prefix}FAIL {name} {type(error).__name__} {error}')
        return 'failed', lines
    if archived:
        lines.append(f'ARCHIVE PASS {name}')
        return 'stale', lines
    return 'passed', [f'PASS {name}']


def _results(indices, jobs):
    """Fall back only if the pool cannot allocate IPC resources before any work starts."""
    if jobs > 1:
        try:
            pool = ProcessPoolExecutor(max_workers=jobs)
        except OSError as error:
            if error.errno != errno.ENOSPC:
                raise
            print(f'Cannot create replay workers ({error}). Running S05 checks serially.', file=sys.stderr)
        else:
            # Send indices, not modules or evidence. map preserves registry order.
            with pool as workers:
                yield from workers.map(_diagnose_one, indices)
            return
    yield from map(_diagnose_one, indices)


def verifier_sources():
    """Return a complete digest inventory for the committed Python verifier tree."""
    dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'],
        cwd=ROOT, text=True)
    if dirty:
        raise ValueError('cannot publish follow-up evidence with dirty verifier sources')
    paths = subprocess.check_output(
        ['git', 'ls-files', '-z', '--', 'tools/reference'], cwd=ROOT).split(b'\0')
    files = []
    for raw_path in paths:
        if not raw_path:
            continue
        path = raw_path.decode()
        if path.endswith('.py'):
            files.append(dict(path=path, sha256=hashlib.sha256((ROOT / path).read_bytes()).hexdigest()))
    files.sort(key=lambda row: row['path'])
    return files


def report_context(report_path):
    """Reject unsafe destinations and snapshot the verifier candidate before replay."""
    path = Path(report_path)
    if not path.is_absolute():
        path = ROOT / path
    path = path.resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError('follow-up report must be written inside the repository')
    if (path.parent != ROOT / 'evidence/s05' or not path.name.startswith('followup-')
            or path.suffix != '.json'):
        raise ValueError('follow-up report must be a new evidence/s05/followup-*.json file')
    if path.exists() or path.is_symlink():
        raise ValueError('follow-up report destination already exists')
    candidate = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    return path, candidate, verifier_sources()


def diagnose(*, signed_reference=False, jobs=1, report_path=None):
    """Return a distinct nonzero status when only runtime requalification is pending."""
    report_context_before = report_context(report_path) if report_path is not None else None
    indices = range(len(CHECKS))
    if signed_reference:
        indices = [CHECKS.index(check) for check in DENIAL_CHECKS + SIGNED_EXPIRY_CHECKS]
        print(f'Signed reference subset ({len(indices)} of {len(CHECKS)} checks)')
    counts = Counter()
    rows = []
    for index, (status, lines) in zip(indices, _results(indices, jobs), strict=True):
        counts[status] += 1
        print(*lines, sep='\n', flush=True)
        rows.append(dict(
            name=_name(CHECKS[index]),
            status={'passed': 'current_pass', 'stale': 'requalification_required',
                    'failed': 'failed'}[status],
            archive_status='passed' if status == 'stale' else None,
        ))
    summary = f"{counts['passed']} passed, {counts['failed']} failed"
    if counts['stale']:
        summary += f", {counts['stale']} stale (archive checks passed)"
    print(summary)
    exit_status = 1 if counts['failed'] else STALE_EXIT if counts['stale'] else 0
    if report_context_before is not None:
        report_path, candidate, source_files = report_context_before
        current_candidate = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        current_sources = verifier_sources()
        if current_candidate != candidate or current_sources != source_files:
            raise ValueError('candidate or verifier sources changed during S05 replay; report not written')
        report = dict(
            schema=1, candidate=candidate,
            command=['python3', '-B', 'tools/reference/verify_s05_followups.py',
                     *(('--signed-reference',) if signed_reference else ()),
                     '--jobs', str(jobs), '--report', report_path.relative_to(ROOT).as_posix()],
            python=sys.version.split()[0],
            verifier=dict(source_scope='tracked tools/reference/**/*.py',
                          source_files=len(source_files), files=source_files),
            exit_status=exit_status,
            counts=dict(registered_checks=len(rows), current_passed=counts['passed'],
                        requalification_required=counts['stale'], failed=counts['failed']),
            checks=rows,
            interpretation='Stale checks passed archive validation. Archived results do not qualify the current candidate.',
        )
        with report_path.open('x') as output:
            output.write(json.dumps(report, indent=2) + '\n')
    if counts['failed']:
        return 1
    return STALE_EXIT if counts['stale'] else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--signed-reference', action='store_true',
                        help='diagnose only the signed Q027 and Q040 comparisons')
    cpu_count = getattr(os, 'process_cpu_count', os.cpu_count)() or 1
    parser.add_argument('--jobs', type=int, choices=range(1, 4), default=min(3, cpu_count),
                        help='parallel replay workers (default: %(default)s, use 1 for serial replay)')
    parser.add_argument('--report', type=Path,
                        help='write the exact check results and committed verifier source digests as JSON')
    args = parser.parse_args(argv)
    return diagnose(signed_reference=args.signed_reference, jobs=args.jobs, report_path=args.report)


if __name__ == '__main__':
    raise SystemExit(main())
