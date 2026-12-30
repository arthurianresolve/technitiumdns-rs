"""Frozen scope for signed, ordinary-resolution checks from the independent Q040 corpus."""

import hashlib
import json
from pathlib import Path

from compare_policy_lists import require


ROOT = Path(__file__).resolve().parents[2]
CORPUS = 'evidence/s05/RFC8198-REVIEW-CORPUS.json'
CORPUS_SHA = 'a9a94f7472f8cabcd3eae317de828e1306169965f957cf6b182a0be7b17f73ef'
CASE = 'S05-VALIDATION-002'
FOLDER = ROOT / 'evidence/s05/denial-corpus-68dc24e0'
CANDIDATE = ROOT / 'evidence/s05/denial-corpus-97b09ef5'
PLAN = ROOT / 'evidence/s05/denial-corpus-608c18b5/plan.json'
PLAN_SHA = '70e81ca244002155e2d04b5dbd047e8047b072d84fcb5173803c60443e8bee5e'
BUILD_SHA = '4ee67bc97d63981aedafe940b88e59c26ab773b73b5c45f36194489072e3c692'
SOURCES = (CORPUS, 'tools/reference/denial_corpus_cases.py', 'tools/reference/denial_corpus_fixture.py',
           'tools/reference/capture_denial_corpus.py', 'tools/reference/compare_policy_lists.py',
           'tools/reference/replay_resolver_service.py', 'tools/reference/replay_native_stale_referral.py',
           'tools/reference/runtime_source.py')
# Additional dispatch and covered-name controls are defined separately in steps().
# Each family uses the exact question, response code and verdict in the independent corpus.
SCHEDULE = {
    'NSEC-EXACT': ('missing-mx', 'qtype-present', 'cname-present', 'existing-owner-nxdomain',
                   'known-nsec-or-rrsig', 'class-mismatch'),
    'NSEC-NAME': ('complete', 'missing-query-role', 'missing-wildcard-role', 'deeper-closest-encloser',
                  'wildcard-exists', 'one-record-multiple-roles'),
    'ENT': ('nsec-ent-nodata', 'nsec-ent-nxdomain', 'nsec3-ent-exact', 'ent-inhibits-parent-wildcard',
            'wrap-is-not-descendant-ent'),
    'CANONICAL': ('interior', 'owner-endpoint', 'successor-endpoint', 'same-zone-wrap', 'single-owner-chain',
                  'other-zone-wrap'),
    'DS-CUT': ('parent-exact-no-ds', 'parent-ds-present', 'non-ds-at-cut',
               'optout-complete-cpe', 'optout-missing-cpe'),
    'DNAME': ('owner-missing-a', 'owner-dname-query', 'descendant-denial', 'true-delegation-control'),
    'NSEC3-ROLES': ('published-name-error', 'nonoptout-name-error', 'published-exact-nodata',
                    'published-wildcard-positive', 'published-wildcard-nodata', 'missing-or-wrong-role'),
    'NSEC3-OPTOUT': ('complete-ds-cpe', 'missing-cpe', 'next-closer-not-optout', 'exact-owner-optout-flag'),
    'NSEC3-SHAPE': ('valid-shape', 'bad-owner-size-or-encoding', 'bad-next-size', 'mixed-incomplete-parameters',
                    'mixed-zones', 'unknown-algorithm-or-flags'),
    'WIRE': ('do-one', 'do-zero-ad-zero', 'do-zero-ad-one', 'cd-one-bogus-inspection'),
    'AUTHENTICATION': ('anchored-valid', 'same-leaf-wrong-or-changed-ds', 'wrong-key-or-untrusted-signer',
                       'expired-or-not-yet-valid', 'valid-selected-plus-unverified-spare',
                       'ad-only-peer-assertion', 'unrelated-signed-component'),
}
VARIATIONS = {
    'known-nsec-or-rrsig': tuple(f'NSEC-{index}' for index in range(5)),
    'unknown-algorithm-or-flags': ('algorithm', 'flags'),
    'other-zone-wrap': ('sibling', 'parent'),
    'bad-owner-size-or-encoding': ('short', 'long', 'encoding'),
    'bad-next-size': ('short', 'long', 'empty'),
    'mixed-incomplete-parameters': ('salt', 'iterations'),
    'missing-or-wrong-role': ('missing-closest', 'missing-next', 'missing-wildcard'),
    'expired-or-not-yet-valid': ('expired', 'future'),
    'owner-missing-a': ('nsec', 'nsec3'),
    'descendant-denial': ('nsec', 'nsec3'),
    'parent-exact-no-ds': ('nsec', 'nsec3'),
    'parent-ds-present': ('nsec', 'nsec3'),
}


def corpus_data():
    raw = (ROOT / CORPUS).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == CORPUS_SHA, 'denial corpus changed')
    return json.loads(raw)


def cases():
    corpus = corpus_data()
    by_id = {case['case_id']: case for family in corpus['families'] for case in family['cases']}
    require(len(by_id) == 97 and corpus['scope']['aggressive_admission_must_remain_disabled'] is True,
            'denial corpus scope differs')
    for family, suffixes in SCHEDULE.items():
        for suffix in suffixes:
            identifier = f'{CASE}/R8198-{family}/{suffix}'
            case = by_id[identifier]
            require(case['query']['qclass'] == 'IN' and case['case_suffix'] == suffix and
                    case['expected']['aggressive_admission_must_remain_disabled'] is True,
                    'ordinary denial question or scope differs')
            for variant in VARIATIONS.get(suffix, ('base',)):
                yield case, variant


def expected(case):
    verdict = case['expected']
    rcode = verdict['expected_checked_client_rcode']
    # The only peer in this schedule has no alternative alias or child resolution.
    if rcode in ('SERVFAIL_if_no_valid_alternative', 'requires_child_resolution',
                 'requires_ordinary_alias_resolution'):
        rcode = 'SERVFAIL'
    if rcode == 'NXDOMAIN_raw_input':
        rcode = 'NXDOMAIN'
    require(rcode in ('NXDOMAIN', 'NOERROR', 'SERVFAIL') and
            verdict['client_ad_for_base_request'] in ('clear', 'set', 'clear_under_adopted_RFC6840_SHOULD_profile'),
            'unsupported ordinary denial verdict')
    return dict(rcode=rcode, ad=verdict['client_ad_for_base_request'] == 'set',
                answer={'published-wildcard-positive': 'MX', 'owner-dname-query': 'DNAME'}.get(case['case_suffix']))


def steps(case):
    q = case['query']
    query = dict(name=q['qname'], kind=q['qtype'], do=q.get('dnssec_ok', True),
                 cd=q.get('checking_disabled', False), ad=q.get('authentic_data_requested', False))
    yield 'cold', query
    yield 'repeat', query
    if case['case_suffix'] == 'known-nsec-or-rrsig':
        # The engine refuses direct RRSIG requests before resolver dispatch.
        yield 'dispatch', dict(query, kind='RRSIG')
    if case['case_suffix'] in ('complete', 'valid-shape'):
        yield 'covered', dict(query, name='absent35.corpus.example.')


def identity(case, variant):
    return case['case_id'] + ':' + variant


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    return {path: sha((ROOT / path).read_bytes()) for path in SOURCES}
