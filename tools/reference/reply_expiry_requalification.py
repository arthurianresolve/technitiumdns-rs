"""Case-scoped requalification for the inclusive RRSIG-expiry reply change."""

import hashlib
import re
import subprocess

from compare_policy_lists import require
from runtime_source import SOURCE_PATHS, objects, validate_runtime_source


BASE_COMMIT = 'd91aae8d28e465e4d20e400a8df135fea4fc4939'
CORRECTION_COMMIT = '3d2df51cab88dbc151c162d17f7dfd9e7cc7d619'
REPLY_SOURCE = 'crates/tdns-resolver/src/reply.rs'
SIGNATURE_SOURCE = 'tools/reference/independent_dnssec.py'
PEER_DURATION_SOURCE = 'tools/resolver-spike/src/validation_trials.rs'
PEER_SIGNING_SOURCE = 'tools/resolver-spike/src/validation_trials/reference_peer.rs'
CAPTURE_PROCESS_SOURCE = 'tools/reference/capture_process.py'
SIGNATURE_LIFETIME_SECONDS = 3600
INCEPTION_BACKDATE_SECONDS = 60
MAX_CAPTURE_SECONDS = 180
SAFETY_MARGIN_SECONDS = 60
MINIMUM_EXPIRY_MARGIN_SECONDS = (SIGNATURE_LIFETIME_SECONDS - INCEPTION_BACKDATE_SECONDS
                                 - MAX_CAPTURE_SECONDS - SAFETY_MARGIN_SECONDS)

# Every entry identifies a capture path whose source hash is embedded in the
# corresponding report. The generated secure fixtures use one-hour RRSIGs.
SCHEDULES = {
    'encrypted-scoped-zero-refresh-v1': 'tools/reference/capture_encrypted_zero_denial.py',
    'checked-cd-route-cache-v1': 'tools/reference/capture_checked_ecs_routes.py',
    'expired-narrow-outside-socket-v1': 'tools/reference/capture_expired_short_source.py',
    'expired-narrow-covered-socket-v1': 'tools/reference/capture_expired_inside.py',
    'short-source-socket-eligibility-v1': 'tools/reference/capture_short_source_ecs.py',
    'short-source-view-transitions-v1': 'tools/reference/capture_short_source_views.py',
    'absent-peer-ecs-view-transitions-v1': 'tools/reference/capture_absent_peer_ecs_views.py',
    'pinned-positive-algorithm-interop-v1': 'tools/reference/capture_pinned_pq_positive.py',
    'source-zero-route-chronology-v1': 'tools/reference/capture_source_zero_routes.py',
    'live-narrow-after-broad-expiry-v1': 'tools/reference/capture_broad_expiry_routes.py',
    'special-source-and-cap-routes-v1': 'tools/reference/capture_special_source_cap.py',
    'exact-and-overlap-query-forms-v1': 'tools/reference/capture_exact_overlap.py',
    'held-broad-first-publication-v1': 'tools/reference/capture_broad_first.py',
    'public-overlap-in-private-views-v1': 'tools/reference/capture_overlap_views.py',
    'ipv6-encrypted-scoped-zero-refresh-v1': 'tools/reference/capture_ipv6_encrypted_zero_denial.py',
    'source-zero-private-view-lifecycle-v1': 'tools/reference/capture_source_zero_views.py',
}


def historical(root, commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root)


def _bound_source(record, root, path):
    source_hashes = record.get('source_sha256')
    require(type(source_hashes) is dict and path in source_hashes,
            f'reply-expiry requalification is missing captured source {path}')
    source = historical(root, record['source_commit'], path)
    require(hashlib.sha256(source).hexdigest() == source_hashes[path],
            f'reply-expiry requalification source binding differs for {path}')
    return source.decode()


def _capture_bound(record, root, capture_path):
    paths = [capture_path]
    if record['schedule'] == 'ipv6-encrypted-scoped-zero-refresh-v1':
        paths.append('tools/reference/capture_encrypted_zero_denial.py')
    process = record.get('source_sha256', {}).get(CAPTURE_PROCESS_SOURCE)
    sources = [_bound_source(record, root, path) for path in paths]
    if process is not None:
        sources.append(_bound_source(record, root, CAPTURE_PROCESS_SOURCE))
    timeouts = [int(value) for source in sources
                for value in re.findall(r'\btimeout\s*=\s*(\d+)\b', source)]
    require(timeouts and max(timeouts) <= MAX_CAPTURE_SECONDS,
            f'reply-expiry capture is not bounded within {MAX_CAPTURE_SECONDS} seconds')


def _fixture_bound(record, root):
    if record['schedule'] == 'pinned-positive-algorithm-interop-v1':
        tree = subprocess.check_output(
            ['git', 'rev-parse', f"{record['source_commit']}:tools/resolver-spike"],
            cwd=root, text=True).strip()
        peer = record.get('peer_build')
        require(type(peer) is dict and peer.get('probe_tree') == tree,
                'reply-expiry positive fixture peer source differs')
        source = historical(root, record['source_commit'], PEER_DURATION_SOURCE).decode()
        require('Duration::from_secs(3600)' in source,
                'reply-expiry positive fixture lifetime is not one hour')
        signing = historical(root, record['source_commit'], PEER_SIGNING_SOURCE).decode()
        require('let inception = OffsetDateTime::now_utc() - Duration::from_secs(60);' in signing,
                'reply-expiry positive fixture inception margin differs')
        require(record.get('results') and all(
            type(row.get('fixture_verified')) is dict and
            row['fixture_verified'].get('verified_signatures', 0) > 0
            for row in record['results']),
            'reply-expiry positive fixture signatures were not independently checked')
        return

    source = _bound_source(record, root, SIGNATURE_SOURCE)
    require('inception=now - 60, expiration=now + 3600' in source,
            'reply-expiry synthetic fixture lifetime is not one hour')
    require(record.get('results') and all(
        row.get('fixture_chain_verified') is True for row in record['results']),
        'reply-expiry synthetic fixture chain was not independently checked')


def qualify_report_runtime(record, root, *, require_current=True):
    """Keep normal source binding strict and admit only proven expiry-irrelevant cases."""
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    snapshot, commit = record.get('runtime_source'), record.get('source_commit')
    if not require_current:
        validate_runtime_source(snapshot, root, commit, require_current=False)
        return

    current = {'schema': 1, 'objects': objects(root, 'HEAD')}
    if snapshot == current:
        validate_runtime_source(snapshot, root, commit, require_current=True)
        return

    schedule = record.get('schedule')
    require(schedule in SCHEDULES,
            'stale runtime is not eligible for reply-expiry requalification')
    require(commit == BASE_COMMIT,
            'reply-expiry requalification requires the pinned d91aae8d capture')
    validate_runtime_source(snapshot, root, commit, require_current=False)
    validate_runtime_source(current, root, 'HEAD', require_current=True)

    changed = subprocess.check_output(
        ['git', 'diff', '--name-only', commit, 'HEAD', '--', *SOURCE_PATHS],
        cwd=root, text=True).splitlines()
    before_fix = subprocess.check_output(
        ['git', 'diff', '--name-only', commit, CORRECTION_COMMIT, '--', *SOURCE_PATHS],
        cwd=root, text=True).splitlines()
    after_fix = subprocess.check_output(
        ['git', 'diff', '--name-only', CORRECTION_COMMIT, 'HEAD', '--', *SOURCE_PATHS],
        cwd=root, text=True).splitlines()
    require(objects(root, CORRECTION_COMMIT) == current['objects'],
            'runtime source differs from current committed source')
    require(changed == before_fix == [REPLY_SOURCE] and not after_fix,
            'reply-expiry requalification runtime delta is broader than the pinned correction')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', CORRECTION_COMMIT, 'HEAD'],
                           cwd=root, check=False).returncode == 0,
            'reply-expiry correction is not an ancestor of the current runtime')

    capture_path = SCHEDULES[schedule]
    _bound_source(record, root, capture_path)
    _fixture_bound(record, root)
    _capture_bound(record, root, capture_path)
    require(MINIMUM_EXPIRY_MARGIN_SECONDS >= SAFETY_MARGIN_SECONDS and
            MINIMUM_EXPIRY_MARGIN_SECONDS == (SIGNATURE_LIFETIME_SECONDS - INCEPTION_BACKDATE_SECONDS
                                              - MAX_CAPTURE_SECONDS - SAFETY_MARGIN_SECONDS),
            'reply-expiry margin arithmetic differs')
