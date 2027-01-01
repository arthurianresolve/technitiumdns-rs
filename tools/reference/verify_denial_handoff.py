"""Reconcile complementary Q040 observations and keep differences and scope gaps explicit."""

from dataclasses import dataclass
import base64
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import ROOT, sha
from denial_handoff_fixture import EXPIRES, schedule
from denial_replay import pinned
from handoff_budget import check_dnscrypt_ownership
from handoff_cases import orders, sources
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source


REPORT = ROOT / 'evidence/s05/denial-handoff/00567608-report.json.gz'
REPORT_SHA = '0732ad889de19be35058cf87ee6ed77d6b935a4c2433daf96a2add8ea3ec8e37'
CAPTURE = '005676088431d1a6f5a022b5c4a8ae04e1c8dbeb'
BEFORE = ROOT / 'evidence/s05/dname-resolution/before-handoff.json.gz'
BEFORE_SHA = 'a9d5e777dff654cd629b719ed2c2bcab214536fb2a265b0854ef0ff86740aed0'
BEFORE_CAPTURE = '94f86e406951480cc83affb60ed83e6d65f77d8f'
PRE_TTL = ROOT / 'evidence/s05/dname-resolution/after-handoff-6f3bb89a.json.gz'
PRE_TTL_SHA = 'da69b792055b88bd93532e97c970bf548f7e39024679ff38bb0b5aadb41bed26'
PRE_TTL_CAPTURE = '6f3bb89a33879fe4ac015a947d85ad0f2283ec52'
PHASES = {
    'child-apex-no-ds': ('cold', 'repeat'),
    'mixed-parent-child': ('cold', 'repeat'),
    'descendant-redirection': ('cold', 'repeat'),
    'cname-terminal-negative': ('cold', 'repeat'),
    'complete-unsigned-referral': ('cold', 'repeat'),
    'covering-optout-synthesis': ('prime', 'new-name', 'repeat'),
    'clock-and-publication-transition': ('expired', 'failure-repeat'),
    'same-context': ('prime', 'new-name', 'repeat'),
    'different-view-or-route': ('source-context', 'target-context', 'source-warm'),
    'changed-trust-or-policy': ('source-context', 'target-context', 'source-warm'),
    'ecs-outside-eligible-scope': ('source-context', 'target-context', 'source-warm'),
    'authority-publication-changed': ('before-publication', 'new-authority', 'new-authority-repeat'),
    'cd-bypass': ('unchecked', 'checked', 'checked-warm'),
    'within-budgets': ('prime', 'new-name', 'repeat'),
    'entry-or-byte-or-zone-limit': ('prime', 'new-name', 'repeat'),
    'query-work-limit': ('prime', 'new-name', 'repeat'),
    'iteration-policy-limit': ('cold', 'repeat'),
    'eviction-and-expiry': ('prime', 'second-name', 'expired-foreground', 'warm'),
    'partial-admission': ('prime', 'new-name', 'repeat'),
    'two-new-names': ('prime', 'first-name', 'second-name'),
    'one-caller-cancels': ('cancelled', 'survivor', 'warm'),
    'proof-expires-while-held': ('expired', 'failure-repeat'),
    'worker-times-out': ('timeout', 'backoff', 'foreground'),
    'cleanup-and-foreground': ('prime', 'second-name', 'expired-foreground', 'warm'),
    'wire-limit': ('udp-truncated', 'tcp-retry'),
    'client-metadata-and-diagnostic': ('cold', 'current-metadata', 'cd-inspection'),
}
# These are observations needing product or policy investigation. They grant
# no deviation approval or acceptance credit.
PRE_TTL_DIFFERENCES = {
    'complete-unsigned-referral': 'referral returns SERVFAIL without an independent child completion control',
    'wire-limit': 'truncated UDP reply retains AD under the proposed conservative profile',
    'query-work-limit': 'signature fanout produces truncated client replies retaining AD',
}
BEFORE_DIFFERENCES = {'descendant-redirection': 'authenticated DNAME redirection returns SERVFAIL',
                      **PRE_TTL_DIFFERENCES}
DIFFERENCES = {**PRE_TTL_DIFFERENCES, 'complete-unsigned-referral':
              'bare recursive-peer referral returns SERVFAIL; independent child completion is verified separately'}
SCOPE_GAPS = {
    'different-view-or-route': 'static views only, dynamic route replacement untested',
    'changed-trust-or-policy': 'static distinct anchors only, same-context trust reconfiguration untested',
    'entry-or-byte-or-zone-limit': 'ordinary entry/byte admission only, no aggressive store or per-zone budget',
    'query-work-limit': 'ordinary signature fanout only, no aggressive synthesis scan/hash budget',
    'iteration-policy-limit': 'hard limit 501 only, soft boundary and full variations remain open',
    'eviction-and-expiry': 'ordinary entry cache only, no aggressive-store index lifecycle',
    'partial-admission': 'ordinary response admission only, no aggressive proof-store transaction',
    'cleanup-and-foreground': 'ordinary expiry only, no independently held proof-store cleanup work',
}


@dataclass(frozen=True)
class Cohort:
    """Bind historical expectations to a verifier-owned producer and report.

    Duplicate or changed source identities never transfer observations between
    cohorts; historical replay remains separate from current qualification.
    """

    capture: str
    report: Path
    digest: str
    dname_fixed: bool
    differences: dict[str, str]
    iteration_boundaries: bool = False
    budget_version: int = 4
    dnscrypt_reported: bool = False


# Only verifier-owned cohorts select expectations. Capture metadata cannot
# choose an older behavior or supply a replacement producer/build identity.
COHORTS = {
    'current': Cohort(CAPTURE, REPORT, REPORT_SHA, True, DIFFERENCES, iteration_boundaries=True,
                      budget_version=6, dnscrypt_reported=True),
    'before-current-source-requalification': Cohort('bc39de29586cf8c406f455963725f5260c8aaeb6',
        ROOT / 'evidence/s05/denial-handoff/bc39de29-report.json.gz',
        'a178a0866781182a3127e6ace43184567867c7cbfe67e5728647928b5968d35f',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-udp-refresh': Cohort('3972c64f72928eadea5cf95b1b0f321b466769f2',
        ROOT / 'evidence/s05/denial-handoff/3972c64f-report.json.gz',
        '752f5d20dbc69645500b8d104909d23e6351db49d6456b0a6d696b39215a5574',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-indexed-cache': Cohort('adc2d99c52068e5661b5e960378c16a742100614',
        ROOT / 'evidence/s05/denial-handoff/adc2d99c-report.json.gz',
        'f1a6c6f09befb876742199a6ba69bacb806cfb5352811947d27abb06bd8a9cb1',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-ownership': Cohort('a270ccb18d41ae61cf79cd26b25d8a5736e419cb',
        ROOT / 'evidence/s05/denial-handoff/a270ccb1-report.json.gz',
        '51feb458cd35fcee74d0b689fb18770f5b8351a2e59fb1ebcaf0c776df13fbc0',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-report-test': Cohort('52a73aa9062746ed93b24b0be5ca12dd95b93ed5',
        ROOT / 'evidence/s05/denial-handoff/52a73aa9-report.json.gz',
        'e828f8129ec39b84c040ebd4e3213ead9c4276d4d0832dc5356f2a36688d5086',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-native-quic': Cohort('3b02f5da6cfd88cb0e25c05a4aba3a186618d4cf',
        ROOT / 'evidence/s05/denial-handoff/3b02f5da-report.json.gz',
        'd33eb328f1517cd19a7f147a079716a80adf1e7af4e41cb45b137b5126624ef2',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-persistence': Cohort('474888c85123182db036f118b660dff6e99c93fc',
        ROOT / 'evidence/s05/denial-handoff/474888c8-report.json.gz',
        '0c0d6c0aa2447aee932141d85869b3f21a9bda8eb78c073d60452f08a375115b',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-build-refresh': Cohort('6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64',
        ROOT / 'evidence/s05/denial-handoff/6e772bdb-report.json.gz',
        '899ebc7d34dc9862f64a75c7d4fc89e8a11a195ee5b9fc56b1814e75e2f0a9f7',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'pre-doh-body': Cohort('37f77426a84d1164724bd4173804d2fe23765401',
        ROOT / 'evidence/s05/denial-handoff/37f77426-report.json.gz',
        'cd6693dbbde3bc62561a6dbe9814b21bd68e7f7910d50fc317a800c097274bb7',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6, dnscrypt_reported=True),
    'before-corpus-refresh': Cohort('bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408',
        ROOT / 'evidence/s05/denial-handoff/bc8be5d9-report.json.gz',
        '418f63e0c54f5fa76771ee781070564fbda91757475ecb180213ff0824eaad43',
        True, DIFFERENCES, iteration_boundaries=True, budget_version=6),
    'pre-schema-six': Cohort('bf58869fa2c46b5e9db5c4754aa408e362c40453',
        ROOT / 'evidence/s05/denial-handoff/bf58869f-report.json.gz',
        '9942c3766c1ad0b5dea5582f45ae5f48df63dff247c9eaf8917552ebd106c7d9', True, DIFFERENCES, iteration_boundaries=True),
    'pre-doh-write': Cohort('d6f5698051106494fc0ed7c0199a3ffbd8b2685b',
        ROOT / 'evidence/s05/denial-handoff/d6f56980-report.json.gz',
        '7fbcc17b361a38032c6156ea21aa9c26e5d93b351388decb9981f1a5779d7b69', True, DIFFERENCES, iteration_boundaries=True),
    'pre-doh-sessions': Cohort('9ee95f1229f8f432aac60c831e853b13819ab065',
        ROOT / 'evidence/s05/denial-handoff/9ee95f12-report.json.gz',
        'eb7506341a4cffaebe918e651157fcff481558d24f366e43827b11042e1fb64d', True, DIFFERENCES, iteration_boundaries=True),
    'pre-sockets': Cohort('e2446ad6a15ee5d70c4a9eddf4fafefde901a3fc',
        ROOT / 'evidence/s05/denial-handoff/e2446ad6-report.json.gz',
        'e40f15a137da66833461f857f664292d316b84035d80115ad8056355f319d4e0', True, DIFFERENCES, iteration_boundaries=True),
    'pool-docs': Cohort('1618ca97119c959e620a15f0b0f9c437fa0e0a25',
        ROOT / 'evidence/s05/denial-handoff/1618ca97-report.json.gz',
        '171d48d6994066c00c82e63289e3561d3bc7294677c036dba411658eb6f1c3be',
        True, DIFFERENCES, iteration_boundaries=True),
    'admission-docs': Cohort('ad6263d41cdb154d25613daa16d7ff14de238541',
        ROOT / 'evidence/s05/denial-handoff/ad6263d4-report.json.gz',
        '4e9aa89f2c5ae63a55f1ce7c01a8cab459d894e209ee8b551268dc6d26836cde',
        True, DIFFERENCES, iteration_boundaries=True),
    'before-admission-docs': Cohort('2cb17e64e096a7cadcf64464a522f754b55de076',
        ROOT / 'evidence/s05/denial-handoff/2cb17e64-report.json.gz',
        'dd774905ca4bf7321656ae99b17b19bb34796e2dfd0045212d55849ae6f1c796',
        True, DIFFERENCES, iteration_boundaries=True),
    'pre-descriptors': Cohort('444c2cfe9d8ffc4e7ddbf43df2d42a2a633f1daa',
        ROOT / 'evidence/s05/denial-handoff/444c2cfe-report.json.gz',
        '54d9b0639dcff0b6722dff104b811bb203fbf3ee08619b3309f9956c99843d5b',
        True, DIFFERENCES, iteration_boundaries=True),
    'pre-admission': Cohort('1029825ca24d30e259478778b705466b249deb31',
        ROOT / 'evidence/s05/denial-handoff/1029825c-report.json.gz',
        '3d0b544113b8c5133fc7cfeb56deb814aaeb791b7f99a7ba90faf91c42f7c9d3',
        True, DIFFERENCES, iteration_boundaries=True),
    'pre-reload': Cohort('36937aa4548ad0e8e6b3cd6756ebd5b4a85b1942',
        ROOT / 'evidence/s05/denial-handoff/36937aa4-report.json.gz',
        '2a15a442d68ef31c2ca227ed982936501c5b20550d9d098fa600c8c99b1a5bfa',
        True, DIFFERENCES, iteration_boundaries=True),
    'pre-refresh': Cohort('fc8090379348ccb7f382df7015eff1820491130c',
        ROOT / 'evidence/s05/denial-handoff/fc809037-report.json.gz',
        '1d3acd301594c812b5ea7298c6ed9fe4ed4c625e786f769cd32a962eb6318465',
        True, DIFFERENCES, iteration_boundaries=True),
    'pre-shutdown': Cohort('a0ed595bef3c303337acc4b2ae49847eb5a7ce30',
        ROOT / 'evidence/s05/denial-handoff/report.json.gz',
        '924f668ec22de8141f5ebc4c93ab64539fe45f0dec91f18055e8a38b96cd5b7d', True, DIFFERENCES),
    'pre-dname': Cohort(BEFORE_CAPTURE, BEFORE, BEFORE_SHA, False, BEFORE_DIFFERENCES),
    'pre-ttl': Cohort(PRE_TTL_CAPTURE, PRE_TTL, PRE_TTL_SHA, True, PRE_TTL_DIFFERENCES),
    'pre-sieve': Cohort('84ffeb6441ae7e2dbc41078e4828569c634d8e7a',
        ROOT / 'evidence/s05/denial-handoff/84ffeb64-report.json.gz',
        '12edb4fb0adb3d7650dbdc1262c29de5269eb323ef764739085ba3b24a7aad50', True, DIFFERENCES),
    'pre-policy': Cohort('88da937207b11078d76b63a1e95eba3798ce053b',
        ROOT / 'evidence/s05/denial-handoff/88da9372-report.json.gz',
        'bb4beadd46e8f00dd23d5f2a1c39db386c96d19131973042f26589d24f3850a3', True, DIFFERENCES),
}


def equal(actual, expected, message):
    require(same_record(actual, expected), message)


def digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def checked_result(suffix, phase, *, before_dname):
    if suffix == 'descendant-redirection' and not before_dname:
        return 'NOERROR', True, []
    failure = suffix in ('child-apex-no-ds', 'mixed-parent-child', 'descendant-redirection',
                          'complete-unsigned-referral', 'iteration-policy-limit', *EXPIRES)
    failure |= suffix == 'changed-trust-or-policy' and phase == 'target-context'
    cancelled = phase == 'cancelled'
    timed_out = suffix == 'worker-times-out' and phase in ('timeout', 'backoff')
    if failure or cancelled or timed_out:
        return 'SERVFAIL', False, [0] if cancelled else [22, 13] if timed_out else [6]
    if phase.startswith('new-authority'):
        return 'NOERROR', False, []
    ad = suffix != 'covering-optout-synthesis' and phase not in ('unchecked', 'cd-inspection')
    return 'NXDOMAIN', ad, []


def check_signatures(fixture):
    require(digest(fixture['anchor_sha256']) and type(fixture['generated']) is int, 'fixture root or time missing')
    checks = fixture['signature_checks']
    require(checks and len({c['signature_sha256'] for c in checks}) == len(checks), 'signature witnesses missing')
    for check in checks:
        require(digest(check['signature_sha256']) and check['inception'] <= fixture['generated'] < check['expiration']
                and check['owner'].endswith('.') and check['signer'].endswith('.'),
                'independent signature witness differs')
    return fixture['anchor_sha256']


def check_quiescent(sample, *, byte_limit, budget_version, fifo_evictions=0):
    equal({k: sample[k] for k in ('workers_in_use', 'flights', 'waiters_in_use', 'worker_acquisition_waiters', 'quiescent')},
          dict(workers_in_use=0, flights=0, waiters_in_use=0, worker_acquisition_waiters=0, quiescent='true'),
          'denial work or caller ownership remains at shutdown')
    equal((sample['version'], sample['cache_expiry_reclaims'], sample['cache_fifo_evictions']),
          (budget_version, 0, fifo_evictions), 'denial cache-maintenance counters or native report version differ')
    require(type(sample['cache_entries']) is int and sample['cache_entries'] >= 0 and
            type(sample['cache_reserved_bytes']) is int and 0 <= sample['cache_reserved_bytes'] <= byte_limit and
            (sample['cache_entries'] == 0) == (sample['cache_reserved_bytes'] == 0),
            'response cache charge differs from admission')
    if budget_version == 7:
        require(sample['failure_byte_limit'] == min(byte_limit, 1024 * 1024)
                and sample['failure_reserved_bytes'] == 0 and sample['failure_expiry_records'] == 0
                and sample['failure_fifo_evictions'] == 0,
                'failure-cache byte or eviction accounting differs')


def check_trial(row, case, *, before_dname, cohort, iterations=501):
    """Check one isolated Q040 trial against its declared budgets and signed fixture.

    Historical iteration trials exercised only 501. The boundary sweep supplies
    each count explicitly so response flags and cache state follow the same input."""
    equal(row['case'], case['case_id'], 'Q040 question identity differs')
    suffix = case['case_suffix']
    limits = dict(workers=1, queue=0, waiters=2, entries=8, cache_bytes=32768,
                  client_ms=1200, worker_ms=5000, failure_secs=1)
    if suffix in ('entry-or-byte-or-zone-limit', 'partial-admission'):
        limits.update(entries=1, cache_bytes=1024)
    if suffix == 'eviction-and-expiry':
        limits['entries'] = 1
    if suffix == 'worker-times-out':
        limits['worker_ms'] = 250
    if suffix in EXPIRES:
        limits['client_ms'] = 2900
    equal(row['limits'], limits, 'declared resource and deadline budgets differ')
    fixture = row['fixture']
    anchor = check_signatures(fixture)
    if suffix == 'changed-trust-or-policy':
        require(digest(fixture['other_anchor_sha256']) and fixture['other_anchor_sha256'] != anchor,
                'alternate trust root is missing or equals the source root')
    equal([r['phase'] for r in row['replies']], list(PHASES[suffix]), 'Q040 phase coverage differs')
    require(set(row['samples']) == {r['phase'] for r in row['replies']} |
            ({'held'} if suffix in EXPIRES else {'shared'} if suffix == 'one-caller-cancels' else set()),
            'Q040 state sample missing')
    budget_version = cohort.budget_version
    for counters in row['samples'].values():
        check_dnscrypt_ownership(counters['budget'], reported=cohort.dnscrypt_reported)
    check_dnscrypt_ownership(row['shutdown'], reported=cohort.dnscrypt_reported)
    for reply in row['replies']:
        phase = reply['phase']
        fifo = {'prime': 0, 'second-name': 1, 'expired-foreground': 1, 'warm': 2}.get(phase, 0) if (
            suffix == 'eviction-and-expiry') else 0
        sample = row['samples'][phase]['budget']
        equal((sample['version'], sample['cache_expiry_reclaims'], sample['cache_fifo_evictions']),
              (budget_version, 0, fifo), 'denial cache-maintenance counters or native report version differ')
        require('local_authority' in reply and 'local_after' in reply and 'local_client' in reply,
                'interleaved local authority observation is missing')
        check_dnscrypt_ownership(reply['local_after']['budget'], reported=cohort.dnscrypt_reported)
        equal(reply['local_client'], '127.0.0.2' if phase == 'target-context' else '127.0.0.1',
              'local authority control used the wrong client context')
        last = 42 if suffix in EXPIRES or phase.startswith('new-authority') else 41
        equal(reply['local_authority'], [f'192.0.2.{last}', 60],
              'interleaved local authority generation or TTL differs')
        equal({k: v for k, v in reply['local_after'].items() if k != 'budget'},
              {k: v for k, v in row['samples'][phase].items() if k != 'budget'},
              'local authority changed resolver counters or peer attempts')
        rcode, ad, ede = checked_result(suffix, phase, before_dname=before_dname)
        if suffix == 'iteration-policy-limit' and iterations <= 500:
            rcode, ad, ede = ('NXDOMAIN', True, []) if iterations <= 100 else ('SERVFAIL', False, [])
        truncated = suffix == 'query-work-limit' or phase == 'udp-truncated'
        equal((reply['rcode'], bool(reply['flags'] & 0x20), reply['ede']), (rcode, ad, ede),
              f'{suffix}/{phase} observed verdict changed, review before changing the disposition')
        require(type(reply['flags']) is int and reply['flags'] & 0x8180 == 0x8180 and
                bool(reply['flags'] & 0x10) == bool(reply['query_flags'] & 0x10) and
                reply['ednsflags'] == (0 if truncated or phase.startswith('new-authority')
                                       else reply['query_ednsflags']) and
                reply['rcode'] == {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN'}.get(reply['flags'] & 15),
                'client envelope, CD, DO or response code differs')
        equal(bool(reply['flags'] & 0x400), phase.startswith('new-authority'), 'authority flag differs')
        equal(bool(reply['flags'] & 0x200), truncated, 'wire truncation differs')
        if truncated:
            require(not reply['answer'] and not reply['authority'] and reply['wire_bytes'] <= 1232,
                    'truncated reply leaked partial proof records')
        require(type(reply['id']) is int and 0 <= reply['id'] <= 65535 and reply['name'].endswith('.') and
                digest(reply['query_sha256']) and digest(reply['response_sha256']) and
                type(reply['start_ns']) is int and type(reply['finish_ns']) is int and
                reply['start_ns'] < reply['finish_ns'], 'client wire identity or time missing')
        if rcode == 'SERVFAIL':
            equal((reply['answer'], reply['authority']), ([], []), 'failure leaked authenticated records')
        if suffix == 'client-metadata-and-diagnostic':
            require(not reply['additional'] and 15 not in reply['ede'], 'unrelated peer metadata escaped')
    peers = row['peer']
    require(peers and len(peers) <= 64 and all(e['transport'] == (
                'tcp' if suffix == 'query-work-limit' else 'udp') for e in peers), 'peer transport or work differs')
    for event in peers:
        require(digest(event['query_sha256']) and digest(event['response_sha256']) and
                event['name'].endswith('.') and event['ednsflags'] & 0x8000, 'controlled peer envelope differs')
    final = row['shutdown']
    check_quiescent(final, byte_limit=row['limits']['cache_bytes'], budget_version=budget_version,
                    fifo_evictions=2 if suffix == 'eviction-and-expiry' else 0)
    require(final['cache_entries'] <= limits['entries'], 'response cache exceeds its entry limit')
    counters = row['samples'][row['replies'][-1]['phase']]
    requests = len(row['replies']) - (2 if suffix == 'authority-publication-changed' else 0)
    equal(counters['requests'], requests, 'resolver requests differ from recursive client reads')
    equal(counters['cache_hits'] + counters['cache_misses'], requests, 'client hit/miss accounting differs')
    if suffix == 'query-work-limit':
        require(counters['upstream_exchange_attempts'] >= len(peers),
                'TCP exchange attempts omit physical peer work')
    else:
        equal(counters['upstream_exchange_attempts'], len(peers), 'UDP counters differ from physical peer work')
    for event in peers:
        for rrset in event['answer'] + event['authority']:
            if rrset['kind'] == 'RRSIG':
                require(set(rrset['rdata_sha256']) <= {c['signature_sha256'] for c in fixture['signature_checks']},
                        'served signature has no independent validation witness')
    if suffix in ('entry-or-byte-or-zone-limit', 'partial-admission', *EXPIRES,
                  'child-apex-no-ds', 'mixed-parent-child', 'complete-unsigned-referral') or (
            suffix == 'descendant-redirection' and before_dname):
        equal((final['cache_entries'], final['cache_reserved_bytes']), (0, 0), 'failed or oversized proof retained')
    if suffix == 'descendant-redirection' and not before_dname:
        check_dname_redirection(row, case)
    if suffix in EXPIRES:
        expiry = min(c['expiration'] for c in fixture['signature_checks']) * 10**9
        require(fixture['held_at_ns'] < expiry and fixture['published_at_ns'] >= expiry + 10**9,
                'held proof did not cross strict expiry before authority publication')
    if suffix == 'one-caller-cancels':
        for phase, waiters in (('shared', 2), ('cancelled', 1)):
            budget = row['samples'][phase]['budget']
            equal((budget['workers_in_use'], budget['flights'], budget['waiters_in_use']), (1, 1, waiters),
                  'signed shared work lost its survivor or retained the cancelled slot')
        equal(row['samples']['warm']['shared_lookups'], 1, 'signed callers did not share the held fill')
    if suffix == 'wire-limit':
        udp, tcp = row['replies']
        require(udp['wire_bytes'] <= 512 and tcp['wire_bytes'] > 512 and
                not tcp['peer'] and any(r['kind'] == 'NSEC' for r in tcp['authority']),
                'TCP recovery did not return the complete cached denial')
    if suffix == 'client-metadata-and-diagnostic':
        require(row['replies'][1]['name'] == case['query']['qname'].upper() and
                not row['replies'][1]['peer'] and not row['replies'][2]['peer'],
                'warm client identity or diagnostic isolation differs')
    if suffix in ('different-view-or-route', 'changed-trust-or-policy', 'ecs-outside-eligible-scope'):
        require(all(r['name'] == case['query']['qname'] for r in row['replies']) and
                not row['replies'][-1]['peer'] and
                sum(e['kind'] == 'A' for e in row['replies'][1]['peer']) == 1,
                'same-name target context reused the source proof or destroyed its warm entry')
    if suffix == 'ecs-outside-eligible-scope':
        for reply, address in zip(row['replies'], ('203.0.113.10', '198.51.100.10', '203.0.113.10'), strict=True):
            equal(reply['query_ecs'], [dict(address=address, source=32, scope=0)], 'client ECS input differs')
            equal(reply['reply_ecs'], [dict(address=address, source=32, scope=24)], 'client ECS partition echo differs')
            for event in reply['peer']:
                ecs = [value for code, value in event['options'] if code == 8]
                if event['kind'] == 'A':
                    expected = '00011800' + ''.join(f'{int(x):02x}' for x in address.split('.')[:3])
                    equal(ecs, [expected], 'upstream ECS source cap or partition differs')
                else:
                    equal(ecs, [], 'client ECS reached trust-chain work')
    if suffix == 'authority-publication-changed':
        for reply in row['replies'][1:]:
            require(not reply['peer'] and len(reply['answer']) == 1 and
                    reply['answer'][0]['kind'] == 'A' and reply['answer'][0]['ttl'] == 60 and
                    reply['answer'][0]['rdata_sha256'] == [sha(bytes((192,0,2,48)))],
                    'new authority did not supersede cached proof selection')
    return anchor


def check_dname_redirection(row, case):
    """The standards-derived target and warm selection are independent of Rust."""
    def name_wire(value):
        return b''.join(bytes([len(label)]) + label.encode('ascii')
                        for label in value.rstrip('.').lower().split('.')) + b'\0'

    expected = {
        ('DNAME', 'redir.corpus.example.'): sha(name_wire('target.corpus.example.')),
        ('CNAME', case['query']['qname']): sha(name_wire('leaf.target.corpus.example.')),
        ('A', 'leaf.target.corpus.example.'): sha(bytes((192, 0, 2, 48))),
    }
    signatures = {check['signature_sha256'] for check in row['fixture']['signature_checks']}
    for reply in row['replies']:
        data = [record for record in reply['answer'] if record['kind'] != 'RRSIG']
        equal(sorted((record['kind'], record['owner'], record['rdata_sha256']) for record in data),
              sorted((kind, owner, [digest]) for (kind, owner), digest in expected.items()),
              'DNAME derived answer differs')
        require(len(data) == 3 and all(type(record['ttl']) is int and 0 < record['ttl'] <= 60
                                      for record in data), 'DNAME answer lifetime differs')
        ttl = {record['kind']: record['ttl'] for record in data}
        require(ttl['CNAME'] <= ttl['DNAME'], 'DNAME derived alias outlives its DNAME')
        sigs = [record for record in reply['answer'] if record['kind'] == 'RRSIG']
        require(len(sigs) == 2 and {record['owner'] for record in sigs} == {
                'redir.corpus.example.', 'leaf.target.corpus.example.'} and all(
                    len(record['rdata_sha256']) == 1 and set(record['rdata_sha256']) <= signatures
                    for record in sigs),
                'DNAME answer signature witness or synthesized CNAME signature differs')
        require(all(record['rdclass'] == 1 for record in reply['answer']), 'DNAME answer class differs')
        require(not reply['authority'] and not reply['additional'], 'DNAME reply leaked extra records')
    cold, warm = row['replies']
    equal([(event['name'], event['kind']) for event in cold['peer']],
          [(case['query']['qname'], 'A'), ('corpus.example.', 'DNSKEY'),
           ('corpus.example.', 'DS'), ('example.', 'DNSKEY'), ('example.', 'DS'), ('.', 'DNSKEY')],
          'DNAME alias performed unrelated or missing peer work')
    equal(warm['peer'], [], 'DNAME warm read refetched')
    sample = row['samples']['repeat']
    equal((sample['requests'], sample['cache_hits'], sample['cache_misses']), (2, 1, 1),
          'DNAME cold/warm accounting differs')
    require(row['shutdown']['cache_entries'] == 1 and row['shutdown']['cache_reserved_bytes'] > 0,
            'DNAME warm answer not retained')


def check_iteration_proof(row, count):
    """Reconstruct the unsigned NSEC3 RDATA independently of the fixture generator."""
    zone = 'corpus.example.'
    value = b'\x06corpus\x07example\x00'
    for _ in range(count + 1):
        value = hashlib.sha1(value).digest()
    label = base64.b32hexencode(value).decode()
    owner = label + '.' + zone
    data = f'1 0 {count} - {label.lower()} NS SOA RRSIG DNSKEY NSEC3PARAM'
    equal([rr for rr in row['fixture']['authority'] if rr['kind'] == 'NSEC3'],
          [dict(owner=owner, kind='NSEC3', rdclass=1, ttl=60, data=data)],
          'NSEC3 iteration fixture differs')
    # Algorithm 1, no flags or salt, a 20-byte next hash and the window-zero bitmap.
    wire = b'\x01\x00' + count.to_bytes(2, 'big') + b'\x00\x14' + value + bytes.fromhex('000722000000000290')
    cold, repeat = row['replies']
    equal(cold['peer'], row['peer'], 'NSEC3 cold transcript differs')
    equal(repeat['peer'], [], 'NSEC3 repeat reached the peer')
    equal([(e['name'], e['kind']) for e in row['peer']],
          [('absent.' + zone, 'A'), (zone, 'DNSKEY'), (zone, 'DS'),
           ('example.', 'DNSKEY'), ('example.', 'DS'), ('.', 'DNSKEY')],
          'NSEC3 validation chain differs')
    equal([rr for rr in row['peer'][0]['authority'] if rr['kind'] == 'NSEC3'],
          [dict(owner=owner.lower(), kind='NSEC3', rdclass=1, ttl=60, rdata_sha256=[sha(wire)])],
          'served NSEC3 iteration proof differs')
    backoff = int(100 < count <= 500)
    final = row['samples']['repeat']
    equal((final['cache_hits'], final['worker_failures'], final['foreground_started'],
           row['shutdown']['cache_entries'], row['shutdown']['failure_entries']),
          (1 - backoff, backoff, 1, 1 - backoff, backoff),
          'NSEC3 response cache or failure backoff differs')


def check_iteration_boundaries(record, cases, processes, anchors, cohort):
    """Check both execution orders with a new process and trust root per count.

    A quiet peer on repeat can mean a cached response or failure backoff.
    Check the counters as well as the wire reply before closing this scope gap."""
    limit, = (case for case in cases if case['case_suffix'] == 'iteration-policy-limit')
    runs = record['iteration_boundaries']
    require(len(runs) == 2, 'missing NSEC3 boundary repetition')
    for run, (order, counts) in zip(runs, orders([0, 99, 100, 101, 499, 500, 501]), strict=True):
        equal((run['order'], len(run['rows'])), (order, len(counts)), 'NSEC3 boundary schedule differs')
        for row, count in zip(run['rows'], counts, strict=True):
            anchor = check_trial(row, limit, before_dname=False, cohort=cohort, iterations=count)
            check_iteration_proof(row, count)
            require(digest(row['process']) and row['process'] not in processes and anchor not in anchors,
                    'NSEC3 boundary process or trust root reused')
            processes.append(row['process'])
            anchors.append(anchor)
    return dict(processes=14, replies=28, local_authority_replies=28, peers=84)


_PINNED_REPORT = object()


def validate(record=_PINNED_REPORT, *, require_current=True, cohort='current'):
    """Check one pinned runtime and retain its behavior differences and scope gaps.

    Read each cohort once during replay. An explicitly supplied record must
    still match the build in the independently pinned report.
    Explicit historical mode preserves source and build checks against that
    cohort. No mode grants new accepted corpus IDs or independent approval.
    """
    require(type(cohort) is str and cohort in COHORTS, 'unknown Q040 qualification cohort')
    require(cohort == 'current' or not require_current,
            'historical handoff observations cannot qualify the current runtime')
    selected = COHORTS[cohort]
    reference = pinned(selected.report, selected.digest)
    if record is _PINNED_REPORT:
        record = reference
    producer = selected.capture
    equal((record['schema'], record['role'], record['source_commit']), (1, 'denial', producer),
          'Q040 capture identity differs')
    build = record['build']
    qualify_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=require_current)
    if cohort == 'current' and require_current:
        require(selected.budget_version == 7,
                'current denial handoff requires a refreshed native budget version 7 capture')
    equal(build, reference['build'], 'Q040 stock build differs')
    validate_build(build, require_current=require_current)
    require(same_runtime_source(ROOT, build['source_commit'], producer),
            'Q040 capture and executable differ')
    equal(record['sources'], sources('denial', producer, current=require_current), 'Q040 harness or corpus differs')
    equal(record['versions'], dict(dnspython='2.9.2', cryptography='51.0.1'), 'Q040 fixture dependencies differ')
    cases = schedule()
    require(len(record['passes']) == 2, 'missing Q040 capture pass')
    processes, anchors = [], []
    replies = peers = 0
    for current, (order, questions) in zip(record['passes'], orders(cases), strict=True):
        equal(current['order'], order, 'Q040 pass order differs')
        require(len(current['rows']) == len(questions), 'missing Q040 question')
        for row, case in zip(current['rows'], questions, strict=True):
            anchors.append(check_trial(row, case, before_dname=not selected.dname_fixed,
                                       cohort=selected))
            processes.append(row['process'])
            replies += len(row['replies'])
            peers += len(row['peer'])
    require(len(processes) == len(set(processes)) == len(set(anchors)) == 52 and all(digest(p) for p in processes),
            'Q040 process or independently generated root reused')
    gaps = dict(SCOPE_GAPS)
    boundaries = None
    if selected.iteration_boundaries:
        boundaries = check_iteration_boundaries(record, cases, processes, anchors, selected)
        del gaps['iteration-policy-limit']
    return dict(processes=52, question_ids=26, replies=replies, peers=peers, local_authority_replies=replies,
                differences=dict(selected.differences), scope_gaps=gaps, iteration_boundaries=boundaries, accepted_new_ids=0)


def verify(*, require_current=True):
    """Preserve historical replays before checking the current runtime's report."""
    for name in COHORTS:
        if name != 'current':
            validate(require_current=False, cohort=name)
    return validate(require_current=require_current)


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
