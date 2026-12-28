"""Frozen DS-REUSE-RECEIVED-TTL schedule. Expected lifetimes come from Q040."""

from compare_policy_lists import require
from denial_corpus_cases import CANDIDATE, CASE, FOLDER, ROOT, SOURCES, corpus_data, sha

FAMILY = CASE + '/DS-REUSE-RECEIVED-TTL'
APEX = 'corpus.example.'
CUT = 'cut.' + APEX
ABSENT = 'absent.' + APEX
REFERENCE_BEFORE = ROOT / 'evidence/s05/denial-corpus-608c18b5/build.json'
BEFORE = FOLDER / 'before-build.json'
AFTER = CANDIDATE / 'build.json'
REPORT = FOLDER / 'lifetimes.json.gz'
INPUTS = (*SOURCES, 'tools/reference/validation_lifetime_cases.py',
          'tools/reference/capture_validation_lifetimes.py')
FULL = (60, 60)
# Every 'evict' reads a different DNSKEY in a one-entry answer cache. With
# reuse enabled, capacity one also displaces the prior positive DS/DNSKEY.
PROFILES = (
    ('shorter-data-ttl', 'DS', (FULL, 'evict', (5, 60))),
    ('shorter-signature-ttl', 'DS', (FULL, 'evict', (60, 5))),
    ('zero-data-or-selected-signature-ttl', 'DS', (FULL, 'evict', (0, 60), (0, 60))),
    ('zero-data-or-selected-signature-ttl', 'DS', (FULL, 'evict', (60, 0), (60, 0))),
    ('zero-data-or-selected-signature-ttl', 'DS', ((0, 60), FULL)),
    ('zero-data-or-selected-signature-ttl', 'DS', ((60, 0), FULL)),
    ('first-admission-signature-minimum', 'DS', ((60, 15), 'evict', FULL)),
    ('first-admission-signature-minimum', 'DS', ((15, 60), 'evict', FULL)),
    ('expired-or-future-after-verdict', 'DS', (FULL, 'evict', 'expired')),
    ('expired-or-future-after-verdict', 'DS', (FULL, 'evict', 'future')),
    ('parallel-rrset-controls', 'DNSKEY', ((60, 15), 'evict', FULL, 'evict', (5, 60))),
    ('parallel-rrset-controls', 'NSEC', ((60, 15), 'evict', FULL, 'evict', (5, 60), 'evict', (60, 0))),
    ('parallel-rrset-controls', 'NSEC3', ((60, 15), 'evict', FULL, 'evict', (60, 5), 'evict', (0, 60))),
)


def schedule():
    family, = [f for f in corpus_data()['families'] if f['family_id'] == FAMILY]
    cases = {c['case_suffix']: c for c in family['cases']}
    require(set(cases) == {s for s, _, _ in PROFILES} and len(cases) == 6, 'lifetime scope differs')
    for index, (suffix, kind, steps) in enumerate(PROFILES):
        case = cases[suffix]
        question = (ABSENT, 'A') if kind != 'DS' else (CUT, 'DS')
        require(case['query'] == dict(qname=question[0], qtype=question[1], qclass='IN') and
                case['expected']['aggressive_admission_must_remain_disabled'] is True, 'lifetime case differs')
        for capacity in (0, 1):
            yield dict(case=case['case_id'], index=index, kind=kind, capacity=capacity, steps=steps)


def question(kind, step):
    if step == 'evict':
        name, rrtype = ('example.' if kind == 'DNSKEY' else APEX), 'DNSKEY'
    elif kind == 'DS':
        name, rrtype = CUT, kind
    elif kind == 'DNSKEY':
        name, rrtype = APEX, kind
    else:
        name, rrtype = ABSENT, 'A'
    return dict(name=name, kind=rrtype, do=True, cd=False, ad=False)


def sources():
    return {path: sha((ROOT / path).read_bytes()) for path in INPUTS}
