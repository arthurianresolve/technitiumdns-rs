"""Offline reconciliation of live authority and native resolver handoff observations."""

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import ROOT, sha
from denial_replay import pinned
from handoff_budget import check_dnscrypt_ownership
from handoff_cases import ROUTES, orders, sources
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source


ARCHIVE = ROOT / 'evidence/s06/authority-handoff/report.json.gz'
ARCHIVE_SHA = '503266afef6b2e1edb188b17891232519aa35db68c4c2b891ed22840bc357c49'
ARCHIVE_CAPTURE = '94f86e406951480cc83affb60ed83e6d65f77d8f'
PRE_RELOAD = ROOT / 'evidence/s06/authority-handoff/0ffdc971-report.json.gz'
PRE_RELOAD_SHA = 'd4d115f2ef1e052eba55b096f03200b7be9b00f65566f500aa1212adccc1572d'
PRE_RELOAD_CAPTURE = '0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee'
PRE_ADMISSION = ROOT / 'evidence/s06/authority-handoff/1029825c-report.json.gz'
PRE_ADMISSION_SHA = 'c5da4a0d117d63b6d217c28393b84a6c0468504a9dc07bc1be7cbab62175f070'
PRE_ADMISSION_CAPTURE = '1029825ca24d30e259478778b705466b249deb31'
PRE_DESCRIPTORS = ROOT / 'evidence/s06/authority-handoff/7212323b-report.json.gz'
PRE_DESCRIPTORS_SHA = '2a531802f7ed7d3d90d6e44511f8b541c96a08825f03c13dc25f7532140a13ad'
PRE_DESCRIPTORS_CAPTURE = '7212323b4e05c1e5013dd3c360d8ef0a9288646c'
PRE_POOL = ROOT / 'evidence/s06/authority-handoff/2cb17e64-report.json.gz'
PRE_POOL_SHA = 'a87fb2e2e28bdc6b74d2e6b52027510ea2ad2372969c64f37763b8af844e5748'
PRE_POOL_CAPTURE = '2cb17e64e096a7cadcf64464a522f754b55de076'
PRE_SOCKETS = ROOT / 'evidence/s06/authority-handoff/c1ee97d7-report.json.gz'
PRE_SOCKETS_SHA = 'e3f6208129f3fb41eb61a732dbcc1363df6277c81f35f9f9a861a6b508773e62'
PRE_SOCKETS_CAPTURE = 'c1ee97d7c64fa59f0283b5e81ceeb27aa713f012'
PRE_DOH_SESSIONS = ROOT / 'evidence/s06/authority-handoff/9ee95f12-report.json.gz'
PRE_DOH_SESSIONS_SHA = '59aa9933685d91d6e050e6a2c8a9715d3cac7b842446f5e3836549306498ece6'
PRE_DOH_SESSIONS_CAPTURE = '9ee95f1229f8f432aac60c831e853b13819ab065'
PRE_DOH_WRITE = ROOT / 'evidence/s06/authority-handoff/d6f56980-report.json.gz'
PRE_DOH_WRITE_SHA = '1257ba296b3139398625e1c2a733908aeb8c934e40df03fb1eabca9975cb232e'
PRE_DOH_WRITE_CAPTURE = 'd6f5698051106494fc0ed7c0199a3ffbd8b2685b'
PRE_SCHEMA_SIX = ROOT / 'evidence/s06/authority-handoff/bf58869f-report.json.gz'
PRE_SCHEMA_SIX_SHA = 'a1bccbca89b2d2543afbeef731793b5eb436958c18b0149fbf25ca888bcd1b0a'
PRE_SCHEMA_SIX_CAPTURE = 'bf58869fa2c46b5e9db5c4754aa408e362c40453'
PRE_DOH_BODY = ROOT / 'evidence/s06/authority-handoff/bc8be5d9-report.json.gz'
PRE_DOH_BODY_SHA = '196fffb067b0f6188b4f75e076a904c3bfe69cb58cebf270925dfbb9f1d3f611'
PRE_DOH_BODY_CAPTURE = 'bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s06/authority-handoff/6e772bdb-report.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = '26906a19a61b3327b921fbbd7707e36e6dcf6f1da698d5041492e8aced3f69b2'
PRE_DNSCRYPT_OWNERSHIP_CAPTURE = '6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64'
PRE_PERSISTENCE = ROOT / 'evidence/s06/authority-handoff/97b09ef5-report.json.gz'
PRE_PERSISTENCE_SHA = '8a288e2c749a5b2262b6557f1188ba66820f8d75370ca23c35756521ee4c1a7f'
PRE_PERSISTENCE_CAPTURE = '97b09ef5ea689d648a5a17714b6a0b88bf78fe5b'
PRE_MULTI_PEER = ROOT / 'evidence/s06/authority-handoff/6336c082-report.json.gz'
PRE_MULTI_PEER_SHA = '7a5d553c344d7e6c73f920dc74db0e4c7b5eabe664129ffe18249b435771d9a1'
PRE_MULTI_PEER_CAPTURE = '6336c082e7a51b6237dae3938778cc3ad837266e'
PRE_NATIVE_QUIC = ROOT / 'evidence/s06/authority-handoff/83de0832-report.json.gz'
PRE_NATIVE_QUIC_SHA = '5daefdbd7bb1cece1cdfa3667d0fdd52cf1ea8387f9f394c7b18fa1189efaca7'
PRE_NATIVE_QUIC_CAPTURE = '83de0832491a1887a10777fe2516382bd3a1c1bc'
PRE_AAAA = ROOT / 'evidence/s06/authority-handoff/f0aedd8d-report.json.gz'
PRE_AAAA_SHA = '6d1680968e9e54ec416570539c596f154feb278570d23e043671995555d2c2bc'
PRE_AAAA_CAPTURE = 'f0aedd8d24b2ad3f6f91c3e87023130d2d064539'
PRE_REPORT_TEST = ROOT / 'evidence/s06/authority-handoff/6dff0228-report.json.gz'
PRE_REPORT_TEST_SHA = 'cbb12ea114563b2196e0a33b82def96f1f7070e8231bf0e3e05cfdda16cb3b40'
PRE_REPORT_TEST_CAPTURE = '6dff02287a1cb17bca24b2d6ef64b098608d9f74'
PRE_INDEXED_CACHE = ROOT / 'evidence/s06/authority-handoff/b142287c-report.json.gz'
PRE_INDEXED_CACHE_SHA = '12c58588a2ba1304d2894634b090d583f00c51adf42333f740cf99a1e8b67168'
PRE_INDEXED_CACHE_CAPTURE = 'b142287c1796e412e798a9d43461815f23a2f7a1'
REPORT = ROOT / 'evidence/s06/authority-handoff/3972c64f-report.json.gz'
REPORT_SHA = '045494025f2b95051d5edf59cb3464abf39b01fde0ee1a82e416c6bfedd24b1b'
CAPTURE = '3972c64f72928eadea5cf95b1b0f321b466769f2'
SECOND = 10**9
ZERO = ('stale_responses', 'prefetch_started', 'refresh_started', 'worker_failures', 'refresh_failures',
        'worker_queue_full', 'waiter_limit', 'background_limit', 'prefetch_limit', 'refresh_limit')


def equal(actual, expected, message):
    require(same_record(actual, expected), message)


def budget(sample, version, worker=0, waiters=0, entries=1, charge=None, *, dnscrypt_reported):
    check_dnscrypt_ownership(sample, reported=dnscrypt_reported)
    expected = dict(version=version, workers_in_use=worker, flights=worker, waiters_in_use=waiters,
                    cache_entries=entries, cache_expiry_reclaims=0, cache_fifo_evictions=0,
                    failure_entries=0, worker_acquisition_waiters=0,
                    quiescent=str(not worker).lower())
    if version == 7:
        expected['failure_expiry_records'] = 0
    equal({k: v for k, v in sample.items() if k not in (
        'cache_reserved_bytes', 'dnscrypt_state_ownership', 'cache_byte_limit',
        'failure_byte_limit', 'failure_reserved_bytes', 'failure_fifo_evictions')}, expected,
          'resource ownership, retirement or failure accounting differs')
    if version == 7:
        require(sample['failure_byte_limit'] == min(sample['cache_byte_limit'], 1024 * 1024)
                and sample['failure_reserved_bytes'] == 0 and sample['failure_fifo_evictions'] == 0,
                'native failure-cache budget or eviction accounting differs')
    value = sample['cache_reserved_bytes']
    require(type(value) is int and (value > 0 if entries else value == 0),
            'positive cache charge missing or empty cache still charged')
    if charge is not None:
        equal(value, charge, 'cache charge changed across refill')


def budget_versions(value):
    versions = set()
    if isinstance(value, dict):
        sample = value.get('budget')
        if isinstance(sample, dict) and type(sample.get('version')) is int:
            versions.add(sample['version'])
        for nested in value.values():
            versions.update(budget_versions(nested))
    elif isinstance(value, list):
        for nested in value:
            versions.update(budget_versions(nested))
    return versions


def check_lifecycle(row, budget_version, dnscrypt_reported):
    enabled = row['report']
    require(type(enabled) is bool, 'resource report flag differs')
    expected = (
        ('idle', 0, 0, 0, 0, 0, 0, 0, 0, 0),
        ('shared', 2, 0, 0, 1, 1, 1, 1, 2, 0),
        ('cancel', 2, 0, 1, 1, 1, 1, 1, 1, 0),
        ('rejoin', 3, 0, 1, 2, 1, 1, 1, 2, 0),
        ('cached', 4, 1, 3, 2, 1, 1, 0, 0, 1),
        ('retired', 5, 1, 3, 2, 2, 2, 1, 1, 0),
        ('replaced', 6, 2, 4, 2, 2, 2, 0, 0, 1),
    )
    equal(sorted(row['samples']), sorted(r[0] for r in expected), 'lifecycle phase coverage differs')
    charge = None
    for phase, requests, hits, misses, joins, jobs, attempts, worker, waiters, entries in expected:
        sample = row['samples'][phase]
        counters = dict(requests=requests, cache_hits=hits, cache_misses=misses, shared_lookups=joins,
                        foreground_started=jobs, upstream_exchange_attempts=attempts, tcp_timeout=0,
                        **{k: 0 for k in ZERO})
        equal({k: v for k, v in sample.items() if k != 'budget'}, counters,
              f'{phase} caller/worker/counter reconciliation differs')
        equal('budget' in sample, enabled, 'resource report flag ignored')
        if enabled:
            budget(sample['budget'], budget_version, worker, waiters, entries, charge if entries else None,
                   dnscrypt_reported=dnscrypt_reported)
            if entries:
                charge = sample['budget']['cache_reserved_bytes']
    answers = row['answers']
    require(len(answers) == 7, 'missing lifecycle answers')
    equal(answers[:2], [['192.0.2.12', 60], [49001, 2, [0]]], 'publication or cancelled caller differs')
    for answer, address, maximum in zip(answers[2:], ['192.0.2.81'] * 3 + ['192.0.2.82'] * 2,
                                        [1] * 3 + [60] * 2, strict=True):
        require(answer[0] == address and type(answer[1]) is int and 0 <= answer[1] <= maximum,
                'shared, warm or replacement answer differs')
    if enabled:
        budget(row['shutdown'], budget_version, charge=charge, dnscrypt_reported=dnscrypt_reported)
    else:
        equal(row['shutdown'], None, 'disabled telemetry produced a shutdown sample')


def check_views(row, reverse):
    equal(row['reverse'], reverse, 'authority declaration order differs')
    for key, generation in (('before', 1), ('after', 2), ('recovered', 2)):
        suffixes = [('127.0.1.1', 1), ('127.0.0.1', 2), ('127.0.0.2', 3)]
        if generation == 2:
            suffixes.append(('127.0.0.4', 4))
        expected = {ip: [[f'192.0.2.{10*(generation-1)+suffix}', 60], [generation, 300]]
                    for ip, suffix in suffixes}
        equal(row[key], expected, 'authority prefix, empty view, serial or recovery differs')
    equal(row['ipv6'], ['192.0.2.13', 60], 'IPv6 longest-prefix selection differs')
    equal(row['published'], ['192.0.2.14', 60], 'new authority lost to the recursive cache')
    for answer in row['recursive']:
        require(answer[0] == '192.0.2.99' and 0 <= answer[1] <= 60, 'pinned recursive answer differs')
    require(len(row['recursive']) == 3, 'missing cold, warm or pinned recursive answer')
    counters = dict(requests=3, cache_hits=1, cache_misses=2, shared_lookups=0, foreground_started=2,
                    upstream_exchange_attempts=2, tcp_timeout=0, **{k: 0 for k in ZERO})
    equal(row['counters'], counters, 'authority queries leaked into recursive peer work')


def check_approvals(row):
    require(len(row['generations']) == len(set(row['generations'])) == 4, 'publication generations differ')
    require(row['winner'] == f"Published authority generation 3 ({row['generations'][2]})." and
            row['rejected'] == 'authority digest or base generation differs from the review',
            'lost acknowledgement or competing writer disposition differs')


def check_catalogue(row):
    states = [[['192.0.2.42', 60], [f'192.0.2.{address}', 60] if address else None]
              for address in (None, 51, 51, 51, 51, 52, None, None)]
    equal(row['states'], states, 'catalogue addition, rejection, refresh, removal or restart differs')
    require(len(row['generations']) == len(set(row['generations'])) == 4, 'catalogue generations differ')


def check_route(row, profile, budget_version, dnscrypt_reported):
    equal(row['profile'], list(profile), 'route schedule differs')
    mode, position, override, stale = profile
    equal(row['local'], ['192.0.2.41', 60], 'concurrent local authority differs')
    phases = ('prime', 'referral', 'backoff', 'recovery', 'warm')
    equal([r['phase'] for r in row['phases']], list(phases), 'referral phase coverage differs')
    charge = None
    for i, current in enumerate(row['phases']):
        reply = current['reply']
        is_stale = i in (1, 2)
        ttl = reply['ttl']
        if is_stale:
            upper = 10 if override is None else override
            lower = 9 if override is None else override
        else:
            lower, upper = (1, 1) if i == 0 else (59, 60)
        require(type(ttl) is int and lower <= ttl <= upper, 'configured stale wire TTL differs')
        expected = dict(id=19700+i, rcode=0, flags=0x8180, answer_count=1, authority_count=0,
                        address='192.0.2.1' if i < 3 else '192.0.2.9', ttl=ttl,
                        ede=[dict(code=3, text='referral.lab.example.com A IN')] if is_stale else [])
        equal(reply, expected, 'stale referral, retry, replacement or warm response differs')
        attempts = (1, 2, 2, 3, 3)[i]
        equal(current['attempts'], attempts, 'extra or missing physical peer attempt')
        sample = current['counters']
        foreground = 1 + (i >= 3 and stale == 3)
        refresh = (i >= 1) + (i >= 3 and stale == 20)
        expected_counters = dict(requests=i+1, cache_hits=int(i == 4), cache_misses=min(i+1, 4),
            stale_responses=min(i, 2), shared_lookups=0, foreground_started=foreground,
            prefetch_started=0, refresh_started=refresh, worker_failures=int(i >= 1),
            refresh_failures=int(i >= 1), worker_queue_full=0, waiter_limit=0, background_limit=0,
            prefetch_limit=0, refresh_limit=0, upstream_exchange_attempts=attempts, tcp_timeout=0)
        equal({k: v for k, v in sample.items() if k != 'budget'}, expected_counters,
              'referral counter delta differs from callers and peer traffic')
        budget(sample['budget'], budget_version, charge=charge, dnscrypt_reported=dnscrypt_reported)
        charge = sample['budget']['cache_reserved_bytes']
        require(type(current['start_ns']) is int and type(current['finish_ns']) is int and
                0 <= current['start_ns'] < current['finish_ns'], 'invalid phase timing')
    budget(row['shutdown'], budget_version, charge=charge, dnscrypt_reported=dnscrypt_reported)
    prime, referral, backoff, recovery, warm = row['phases']
    require(all(a['finish_ns'] < b['start_ns'] for a, b in zip(row['phases'], row['phases'][1:])),
            'nonsequential phase timing')
    require(prime['finish_ns'] + SECOND <= referral['start_ns'], 'prime was still fresh')
    require(backoff['finish_ns'] < min(prime['start_ns'] + (1 + stale)*SECOND,
                                       referral['start_ns'] + 10*SECOND), 'backoff missed a live deadline')
    if stale == 3:
        require(prime['finish_ns'] + 4*SECOND <= recovery['start_ns'] and
                recovery['finish_ns'] < referral['start_ns'] + 10*SECOND,
                'recovery did not isolate stale lifetime expiry')
    else:
        require(referral['finish_ns'] + 10*SECOND <= recovery['start_ns'] and
                recovery['finish_ns'] < prime['start_ns'] + 21*SECOND,
                'recovery did not isolate retry expiry')


def validate(record, *, require_current=True, archive_commit=None):
    """Bind authority replies and reload trials to the daemon that produced them.

    Archived runs preserve the earlier routing observations. Only the current
    cohort can qualify a candidate, and its runtime inputs must still match."""
    require(archive_commit is None or not require_current, 'archived authority handoff cannot qualify current source')
    equal(record['schema'], 1, 'handoff schema differs')
    equal(record['role'], 'authority', 'handoff role differs')
    require(record['source_commit'] == (archive_commit if archive_commit is not None else CAPTURE), 'handoff producing commit differs')
    qualify_runtime_source(record['build']['runtime_source'], ROOT, record['build']['source_commit'],
                           require_current=require_current)
    validate_build(record['build'], require_current=require_current)
    require(same_runtime_source(ROOT, record['build']['source_commit'], record['source_commit']),
            'capture and executable runtime differ')
    equal(record['sources'], sources('authority', record['source_commit'], current=require_current),
          'handoff harness or input digest differs')
    equal(record['versions'], dict(dnspython='2.9.2', h2='4.3.0'), 'capture dependencies differ')
    require(len(record['passes']) == 2, 'missing independent capture pass')
    dnscrypt_reported = archive_commit in (
        None, PRE_INDEXED_CACHE_CAPTURE, PRE_REPORT_TEST_CAPTURE, PRE_AAAA_CAPTURE,
        PRE_NATIVE_QUIC_CAPTURE, PRE_MULTI_PEER_CAPTURE, PRE_PERSISTENCE_CAPTURE,
        PRE_DNSCRYPT_OWNERSHIP_CAPTURE,
    )
    if archive_commit is None:
        versions = budget_versions(record)
        require(versions in ({6}, {7}), 'current handoff mixes or omits native budget versions')
        if require_current:
            require(versions == {7}, 'current authority handoff requires native budget version 7')
        budget_version = next(iter(versions))
    else:
        budget_version = 6 if dnscrypt_reported or archive_commit == PRE_DOH_BODY_CAPTURE else 4
    processes = []
    for current, (order, profiles) in zip(record['passes'], orders(ROUTES), strict=True):
        equal(current['order'], order, 'capture pass order differs')
        reverse = order == 'reverse'
        equal([r['report'] for r in current['lifecycle']], [reverse, not reverse], 'report modes differ')
        for row in current['lifecycle']:
            check_lifecycle(row, budget_version, dnscrypt_reported)
            processes.append(row['process'])
        for key, check, count in (('views', lambda r: check_views(r, reverse), 3),
                                  ('approvals', check_approvals, 3), ('catalogue', check_catalogue, 2)):
            row = current[key]
            check(row)
            require(len(row['processes']) == count, 'missing authority process')
            processes.extend(row['processes'])
        require(len(current['routes']) == len(profiles), 'missing route or TTL profile')
        for row, profile in zip(current['routes'], profiles, strict=True):
            check_route(row, profile, budget_version, dnscrypt_reported)
            processes.append(row['process'])
    require(len(processes) == len(set(processes)) == 212 and
            all(type(p) is str and len(p) == 64 and all(c in '0123456789abcdef' for c in p) for p in processes),
            'fresh process evidence missing or reused')
    return dict(processes=len(processes), routes=192, referral_replies=960, lifecycle_trials=4)


def verify(*, require_current=True):
    validate(pinned(ARCHIVE, ARCHIVE_SHA), require_current=False, archive_commit=ARCHIVE_CAPTURE)
    validate(pinned(PRE_RELOAD, PRE_RELOAD_SHA), require_current=False, archive_commit=PRE_RELOAD_CAPTURE)
    validate(pinned(PRE_ADMISSION, PRE_ADMISSION_SHA), require_current=False, archive_commit=PRE_ADMISSION_CAPTURE)
    validate(pinned(PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA), require_current=False, archive_commit=PRE_DESCRIPTORS_CAPTURE)
    validate(pinned(PRE_POOL, PRE_POOL_SHA), require_current=False, archive_commit=PRE_POOL_CAPTURE)
    validate(pinned(PRE_SOCKETS, PRE_SOCKETS_SHA), require_current=False, archive_commit=PRE_SOCKETS_CAPTURE)
    validate(pinned(PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA), require_current=False, archive_commit=PRE_DOH_SESSIONS_CAPTURE)
    validate(pinned(PRE_DOH_WRITE, PRE_DOH_WRITE_SHA), require_current=False, archive_commit=PRE_DOH_WRITE_CAPTURE)
    validate(pinned(PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA), require_current=False, archive_commit=PRE_SCHEMA_SIX_CAPTURE)
    validate(pinned(PRE_DOH_BODY, PRE_DOH_BODY_SHA), require_current=False, archive_commit=PRE_DOH_BODY_CAPTURE)
    validate(pinned(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA), require_current=False,
             archive_commit=PRE_DNSCRYPT_OWNERSHIP_CAPTURE)
    validate(pinned(PRE_PERSISTENCE, PRE_PERSISTENCE_SHA), require_current=False,
             archive_commit=PRE_PERSISTENCE_CAPTURE)
    validate(pinned(PRE_MULTI_PEER, PRE_MULTI_PEER_SHA), require_current=False,
             archive_commit=PRE_MULTI_PEER_CAPTURE)
    validate(pinned(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA), require_current=False,
             archive_commit=PRE_NATIVE_QUIC_CAPTURE)
    validate(pinned(PRE_AAAA, PRE_AAAA_SHA), require_current=False,
             archive_commit=PRE_AAAA_CAPTURE)
    validate(pinned(PRE_REPORT_TEST, PRE_REPORT_TEST_SHA), require_current=False,
             archive_commit=PRE_REPORT_TEST_CAPTURE)
    validate(pinned(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA), require_current=False,
             archive_commit=PRE_INDEXED_CACHE_CAPTURE)
    return validate(pinned(REPORT, REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(verify())
