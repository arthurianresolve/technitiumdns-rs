"""Reconcile Q027 replies, peer timing, cache selection and bounded counters."""

import copy
import json
import subprocess

from capture_original_stale_ttl import inputs
from compare_policy_lists import require
from compare_resolver_stale import validate_trials
from compare_resolver_validation import same_record
from denial_replay import pinned
from observe_s05_cache import validate_snapshots
from original_stale_ttl import PROFILES, REJECTION, settings, zero_expected
import native_observer_build
import native_stock_build
import observe_s05_cache
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source
from stale_ttl_cases import EVENTS, REFERENCE, ROOT, ROLES, original, schedule, sha, sources


CAPTURE = 'c76eb2080affe8adfd66aff51d0dd3a2c2fd3687'
ARCHIVE = ROOT / 'evidence/s05/stale-ttl-d465cf5e/report.json.gz'
ARCHIVE_SHA = '8acd8eb8c2cf0dbeb19d588a1a5b660929aae4611134326182b4d06575c26344'
PRE_RELOAD = ROOT / 'evidence/s05/stale-ttl-502ece5a/report.json.gz'
PRE_RELOAD_SHA = '48d6944cb0d56122d9d3b74eeb634c4bf699aea83cbfc9fdb5b233457dc89a98'
PRE_ACCOUNTING = ROOT / 'evidence/s05/stale-ttl-c1ee97d7/report.json.gz'
PRE_ACCOUNTING_SHA = '3650205a11228510a8b937d44e66d4a5d1b2ca67b9fbcf783c33b0cc5953069c'
PRE_DOH_BODY = ROOT / 'evidence/s05/stale-ttl-bc8be5d9/report.json.gz'
PRE_DOH_BODY_SHA = 'b3a7686742090ab56d5a428d2de72297f2b5d9d55aa3c95ff16b9d35f7d4815b'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/stale-ttl-6e772bdb/report.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'b9e14830ed2a9e873ae55bfe7c6c5abbf9771f10e8b54510f92fd15f0f064b46'
PRE_PERSISTENCE = ROOT / 'evidence/s05/stale-ttl-97b09ef5/report.json.gz'
PRE_PERSISTENCE_SHA = '0cbef7f939df3344fd35830736ea483cd0fa8d8fdc5466a3f6b82f180db75656'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/stale-ttl-83de0832/report.json.gz'
PRE_NATIVE_QUIC_SHA = '5f97780f753547c684ea793c0f4a352d7967e8d5b7f6fee923452e582b90c585'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/stale-ttl-b142287c/report.json.gz'
PRE_INDEXED_CACHE_SHA = '82fe318cde6c547bcce9d2027ee1eee08644637811ad4375f6c50b0c3bd4ebac'
REPORT = ROOT / 'evidence/s05/stale-ttl-c76eb208/report.json.gz'
REPORT_SHA = '0c291eb6a834ab2a6888c5b6aeee9fe9631723aeef008098413111bd631469f5'
ARCHIVE_REPORT = REPORT
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/stale-ttl-dcc69050/report.json.gz'
CURRENT_REPORT_SHA = 'd13c37255ec811d13c80767d0ec85a6275c7e07354cf9377ab38085abe5e3992'
CURRENT_BUILDS = ROOT / 'evidence/s05/stale-ttl-dcc69050/builds.json'
CURRENT_BUILDS_SHA = 'a2707cfa88560ee2256910ac719110bfdb56b592a672318e99e6d16fa0deadcc'
CURRENT_CAPTURE = 'dcc69050646166780bc68228ea808974301a3309'
REPORT = CURRENT_REPORT
REPORT_SHA = CURRENT_REPORT_SHA
BUILDS = ROOT / 'evidence/s05/cache-default-c76eb208/schedules.json.gz'
BUILDS_SHA = '9bb5b7e26140db37254799afbdf294ffa26d9932b4ccf554151a06475e5a90c3'
AUTHORITY_SHA = '73a399bdd15b63951820b817d5ee80c2d4ebddd221a0b7d4082e6a70c9046224'
INVALID_SHA = 'bb969c0722b5769e3d2558d313b43c333e8756bf5b814fc52b8e2854d0ae4826'
SECOND = 10**9
# The indexed FIFO adds 48 bytes per resident answer, including a stale one.
POSITIVE_CHARGE = 1125 + 48
NEGATIVE_CHARGE = 1155 + 48


ORIGINAL_CAPTURE = '38b9818cdf03cb4b5fc7f94f3d41479c238b9ee9'
ORIGINAL_SHA = '78feed479a8f6c1d852207954ebed76e8d4ac8ab6107ef375ac1635e0585b209'
RUNNER_SHA = '6c7512bb8fd7d003d9c0f034b1acd88f25cc0c1d1d83a83b8d5b74f049305001'


def check_original(record, spec):
    require(same_record(record['schema'], 1) and record['source_commit'] == ORIGINAL_CAPTURE and
            record['runner_sha256'] == RUNNER_SHA and record['sources'] == inputs(ORIGINAL_CAPTURE),
            'original stale TTL source or runner differs')
    provenance = json.loads((ROOT / REFERENCE).read_bytes())['provenance']
    require(len(record['rows']) == len(PROFILES), 'original TTL range coverage differs')
    processes, trials = set(), {}
    for pair, row in zip(PROFILES, record['rows'], strict=True):
        ttl, retry = pair
        current = settings(spec, ttl, retry)
        require(same_record([row['ttl'], row['retry']], list(pair)) and
                row['input_sha256'] == sha(json.dumps(current, sort_keys=True).encode()),
                'original stale schedule differs')
        result = row['result']
        if ttl > 300:
            require(same_record(result, dict(rejections=[dict(exit_code=64, rejection=REJECTION)] * 2)),
                    'original TTL range rejection differs')
            continue
        require(same_record(result['provenance'], provenance) and len(result['processes']) == 2,
                'original stale TTL provenance differs')
        for pid in result['processes']:
            require(type(pid) is int and pid > 0 and pid not in processes, 'original process reused')
            processes.add(pid)
        if ttl == 0:
            require(same_record(result['trials'], zero_expected(current)), 'zero TTL original differs')
        else:
            validate_trials(result['trials'], current)
        trials[pair] = {r['scenario']: r for r in result['trials']}
    return trials


def compare_settings(report, trials):
    # The zero-TTL capture omits unrelated scenarios, so its client IDs differ.
    compared = different = 0
    for row in report['rows']:
        profile = row['profile']
        limits = profile['limits']
        pair = limits.get('stale_reply_ttl'), limits['stale_retry_secs']
        if pair not in trials or limits['stale_wait_ms'] != 600:
            continue
        original_row = trials[pair][profile['scenario']]
        failed = profile['scenario'] == 'early_servfail'
        for phase in ('prime', 'first', 'next'):
            actual = row['replies'][phase]
            expected = dict(original_row[phase], id=actual['id'])
            differs = not same_record(actual, expected)
            require(differs == (phase != 'prime' and (failed or (pair[0] == 0 and phase == 'first'))),
                    'configured original/Rust difference changed')
            compared += 1
            different += int(differs)
    return dict(compared=compared, different=different)


def check_builds(report, require_current):
    current = report['source_commit'] == CURRENT_CAPTURE
    capture = CURRENT_CAPTURE if current else CAPTURE
    require(report['source_commit'] == capture and same_record(report['schema'], 1),
            'stale TTL producer differs')
    runtime = report['runtime_source']
    qualify_runtime_source(runtime, ROOT, capture, require_current=require_current)
    require(report['sources'] == sources(capture, require_current), 'stale capture source binding differs')
    expected = {}
    if current:
        build_records = pinned(CURRENT_BUILDS, CURRENT_BUILDS_SHA)
        stock = build_records['stock']
        observer = build_records['observer']
        native_stock_build.validate(stock, require_current=require_current)
        require(same_record(report['runtime_source'], stock['runtime_source']),
                'stale TTL stock runtime source differs')
        build_commit = stock['source_commit']
        rendered = observe_s05_cache.overlay(
            subprocess.check_output(
                ['git', 'show', f'{build_commit}:{observe_s05_cache.POOL}'], cwd=ROOT, text=True),
            subprocess.check_output(
                ['git', 'show', f'{build_commit}:{observe_s05_cache.PROBE}'], cwd=ROOT, text=True),
        ).encode()
        native_observer_build.validate(ROOT, observer, stock, rendered, current=require_current)
        require(same_runtime_source(ROOT, stock['source_commit'], capture),
                'stale TTL runtime differs from current stock build')
        expected = dict(stock=stock['binary_sha256'], observer=observer['binary_sha256'])
    else:
        for build in pinned(BUILDS, BUILDS_SHA):
            qualify_runtime_source(build['runtime_source'], ROOT, build['source_commit'],
                                   require_current=require_current)
            require(same_runtime_source(ROOT, build['source_commit'], capture),
                    'stale TTL runtime differs from cache builds')
            for run in build['runs']:
                digest = run['binary_sha256']
                require(expected.setdefault(run['variant'], digest) == digest, 'inconsistent cache builds')
    require(set(expected) == set(ROLES) and len(set(expected.values())) == 2 and
            report['binaries'] == expected, 'stale TTL daemon role differs')
    invalid = dict(stale_reply_ttl=86401, exit_code=1, stderr_sha256=INVALID_SHA)
    require(same_record(report['invalid'], dict.fromkeys(ROLES, invalid)), 'invalid TTL rejection differs')


def check_timing(events, limits, failed, recovery, spec):
    sequence = ['prime-send', 'prime-peer', 'prime-reply', 'first-send', 'refresh-peer']
    sequence += ['release', 'first-reply'] if failed else ['first-reply', 'release']
    sequence += ['next-send', 'next-reply']
    if recovery:
        sequence += ['before_retry-send', 'before_retry-reply', 'recovery-send', 'recovery-peer',
                     'recovery-reply', 'warm-send', 'warm-reply']
    require([name for name, _ in events] == sequence, 'client and peer order differs')
    previous = -1
    for _, value in events:
        require(type(value) is int and value > previous, 'invalid monotonic event time')
        previous = value
    times = dict(events)
    age = times['first-send'] - times['prime-reply']
    wait = times['first-reply'] - times['first-send']
    require(spec['prime_ttl'] * SECOND <= age < (spec['prime_ttl'] + limits['stale_secs']) * SECOND,
            'refresh outside stale window')
    require(wait < spec['client_timeout_ms'] * 10**6 and
            (wait < limits['stale_wait_ms'] * 10**6) == failed, 'stale wait differs')
    require(times['next-send'] - max(times['release'], times['first-reply']) >=
            spec['quiet_window_ms'] * 10**6, 'missing publication interval')
    if recovery:
        deadline = times['release'] + limits['stale_retry_secs'] * SECOND
        require(deadline - SECOND < times['before_retry-send'] < times['before_retry-reply'] < deadline
                and deadline < times['recovery-send'] < deadline + SECOND,
                'retry deadline not bracketed')


def check_replies(row, reference, replacement, recovery, limits):
    # Only the advertised stale TTL may differ from the original three exchanges.
    expected = {phase: copy.deepcopy(reference[phase]) for phase in ('prime', 'first', 'next')}
    if 'stale_reply_ttl' in limits:
        for response in expected.values():
            if response['ede']:
                response['records'][0]['ttl'] = limits['stale_reply_ttl']
    if recovery:
        expected['before_retry'] = dict(expected['next'], id=65100)
        expected['recovery'] = dict(replacement, id=65101)
        expected['warm'] = dict(expected['recovery'], id=65102)
    require(same_record(row['replies'], expected), 'client TTL, answer, RCODE or EDE differs')
    return sum(expected[k] != reference[k] for k in ('prime', 'first', 'next'))


def check_counters(row, reporting, failed, recovery, *, require_current):
    initial = dict.fromkeys(EVENTS, 0)
    final = dict(initial, requests=6 if recovery else 3, foreground_started=1,
                 refresh_started=1 + int(recovery), upstream_exchange_attempts=2 + int(recovery),
                 worker_failures=int(failed), refresh_failures=int(failed),
                 stale_responses=1 + int(failed) + int(recovery),
                 cache_hits=int(not failed or recovery))
    final['cache_misses'] = final['requests'] - final['cache_hits']
    if reporting:
        recorded = row['initial']['budget']
        version = recorded.get('version', 6)
        require(version in (6, 7) and (not require_current or version == 7),
                'current stale-TTL report requires native resource budget version 7')
        initial['budget'] = dict(cache_entries=0, cache_reserved_bytes=0, failure_entries=0,
                                 validation_reuse_entries=0)
        final['budget'] = dict(initial['budget'], cache_entries=1, cache_reserved_bytes=POSITIVE_CHARGE)
        if 'version' in recorded:
            initial['budget']['version'] = version
            final['budget']['version'] = version
        if version == 7:
            for expected in (initial['budget'], final['budget']):
                expected.update(failure_expiry_records=0, failure_byte_limit=1024 * 1024,
                                failure_reserved_bytes=0,
                                failure_fifo_evictions=0)
    require(same_record(row['initial'], initial) and same_record(row['final'], final),
            'resolver counters or resource charges differ')


def check_cache(row, spec, failed, recovery):
    snapshots = row['snapshots']
    if row['profile']['role'] == 'stock':
        require(snapshots == [], 'stock daemon emitted observer events')
        return
    validate_snapshots(snapshots)
    events = ['publish', 'publish', 'fallback', 'retry'] if failed else ['publish', 'fallback', 'publish', 'warm']
    if recovery:
        events.extend(['retry', 'publish', 'warm'])
    require([s['event'] for s in snapshots] == events, 'cache event sequence differs')
    for index, snap in enumerate(snapshots):
        event = snap['event']
        pending = event == 'fallback' and not failed
        retry = failed and 1 <= index <= 4
        replacement = index >= (5 if failed else 2)
        negative = row['profile']['scenario'] in ('late_nxdomain', 'late_nodata') and not replacement
        ttl = spec['refresh_ttl'] if replacement else spec['prime_ttl']
        selected = None if event == 'publish' else True
        charge = NEGATIVE_CHARGE if negative else POSITIVE_CHARGE
        common = dict(name=spec['name'] + '.', route=0, generation=0, ecs=None, client_source=None, unchecked=False)
        entry = dict(common, need_signatures=True, network=None, scope_use=None, answer_scope='None',
                     ttl=ttl, positive=not negative, negative_with_soa=negative, fresh=index == 0 or replacement,
                     eligible=True, stale_allowed=True, validating=False, signatures_requested=True,
                     retry=retry, charge=charge, selected=selected)
        expected = dict(common, pid=row['pid'], event=event, need_signatures=False, entries=[entry],
                        entry_count=1, scope_count=0, failure_count=0, flight_count=int(pending),
                        request_in_flight=pending, bytes=charge, truncated=False, cached=selected)
        require(same_record(snap, expected), 'cache selection, refresh ownership or retained state differs')


def validate(report, *, require_current=True):
    check_builds(report, require_current)
    spec, reference = original()
    profiles = list(schedule(spec))
    require(len(profiles) == len(report['rows']) == 72, 'stale TTL trial coverage differs')
    pids = set()
    replies = changes = snapshots = peers = 0
    for profile, row in zip(profiles, report['rows'], strict=True):
        pid = row['pid']
        require(same_record(row['profile'], profile) and type(pid) is int and pid > 0 and pid not in pids and
                same_record(row['exit_code'], 0) and row['authority_sha256'] == AUTHORITY_SHA,
                'trial identity, process or local authority differs')
        pids.add(pid)
        limits = profile['limits']
        original_row = reference[profile['scenario']]
        failed = not original_row['reply_before_release']
        recovery = failed and limits.get('stale_reply_ttl') == 7
        check_timing(row['events'], limits, failed, recovery, spec)
        changes += check_replies(row, original_row, reference['late_positive']['next'], recovery, limits)
        check_counters(row, profile['resource_report'], failed, recovery, require_current=require_current)
        check_cache(row, spec, failed, recovery)
        replies += len(row['replies'])
        snapshots += len(row['snapshots'])
        peers += sum(name.endswith('-peer') for name, _ in row['events'])
    return dict(processes=len(pids), replies=replies, peers=peers, snapshots=snapshots, ttl_changes=changes)


def verify(*, require_current=True):
    pinned(ARCHIVE, ARCHIVE_SHA)
    pinned(PRE_RELOAD, PRE_RELOAD_SHA)
    pinned(PRE_ACCOUNTING, PRE_ACCOUNTING_SHA)
    pinned(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA)
    pinned(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA)
    pinned(PRE_PERSISTENCE, PRE_PERSISTENCE_SHA)
    pinned(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA)
    pinned(PRE_DOH_BODY, PRE_DOH_BODY_SHA)
    pinned(ROOT / 'evidence/s05/cache-default-c1ee97d7/schedules.json.gz',
           '6c30ef1a1c41052b33b07be4e23828b7177b0317d24d33f17d20400f5a34fa1a')
    pinned(ROOT / 'evidence/s05/cache-default-bc8be5d9/schedules.json.gz',
           '846d68bd91c94bb79a6a5ddd56cdd8d6b903e06428b0bf4c4ab53c9a517f4921')
    pinned(ROOT / 'evidence/s05/cache-default-6e772bdb/schedules.json.gz',
           'b7289512f47560f3afed92bcc58c8957b1fe00e2cdf06d1adf8535dfcd5cda43')
    pinned(ROOT / 'evidence/s05/cache-default-97b09ef5/schedules.json.gz',
           'd24ce05997da6dde39b1fa06275a0d73154eb7a78bbbc7d01231235e478df8b2')
    pinned(ROOT / 'evidence/s05/cache-default-83de0832/schedules.json.gz',
           '4056e116dc81816dedfe9f7d961d512b4a60e2b8db4e2557f5c31079a74d694d')
    pinned(ROOT / 'evidence/s05/cache-default-b142287c/schedules.json.gz',
           '3b632883a579009c516ed8bd47362aa04d4d90df79b9fb10f1e155f692ea0d97')
    validate(pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA), require_current=False)
    report = pinned(CURRENT_REPORT, CURRENT_REPORT_SHA)
    result = validate(report, require_current=require_current)
    spec, _ = original()
    trials = check_original(pinned(ARCHIVE.with_name('original.json.gz'), ORIGINAL_SHA), spec)
    return result | compare_settings(report, trials)


if __name__ == '__main__':
    print(verify())
