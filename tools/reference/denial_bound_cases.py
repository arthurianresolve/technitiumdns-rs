"""Ordinary Q040 negative responses. No aggressive proof store is enabled."""

from compare_policy_lists import require
from denial_corpus_cases import CASE, ROOT, SOURCES, corpus_data, sha

INPUTS = (*SOURCES, 'tools/reference/native_stock_build.py', 'tools/reference/denial_bound_cases.py', 'tools/reference/capture_denial_bounds.py',
          'tools/reference/capture_validation_lifetimes.py', 'tools/reference/validation_lifetime_cases.py')
APEX = 'corpus.example.'
QUESTION = dict(name='absent.' + APEX, kind='A', do=True, cd=False, ad=False)
MIXED = 'NSEC3-SHAPE/multiple-complete-parameter-sets'
MINIMUM = 'LIFETIME/minimum-lifetime'
ZERO = 'LIFETIME/received-zero-ttl'
INCEPTION = 'LIFETIME/exact-inception'
EXPIRATION = 'LIFETIME/exact-expiration'
INVALID = 'LIFETIME/after-expiration-or-before-inception'
BOUNDS = ('proof', 'signature', 'original', 'soa', 'soa_signature', 'minimum')
# Each NSEC3 chain has a single apex owner. Every other hash is in the
# open wrap interval. Different salts give different owners and RRsets.
SALTS = {'plain': '-', 'salted': 'aabbccdd'}


def schedule():
    corpus = {c['case_id']: c for family in corpus_data()['families'] for c in family['cases']}

    def profile(suffix, kind, bound, value):
        identifier = CASE + '/R8198-' + suffix
        case = corpus[identifier]
        require(case['query'] == dict(qname=QUESTION['name'], qtype='A', qclass='IN') and
                case['zone'] == APEX and case['input_rcode'] == 'NXDOMAIN' and
                case['expected']['aggressive_admission_must_remain_disabled'] is True,
                'ordinary denial bound scope differs')
        return dict(case=identifier, kind=kind, bound=bound, value=value)

    for order in ('plain', 'salted', 'plain+salted', 'salted+plain'):
        yield profile(MIXED, 'NSEC3', 'chains', order)
    for kind in ('NSEC', 'NSEC3'):
        for bound in BOUNDS:
            yield profile(MINIMUM, kind, bound, 3)
            yield profile(ZERO, kind, bound, 0)
        yield profile(INCEPTION, kind, 'window', 'inception')
        yield profile(EXPIRATION, kind, 'window', 'expiration')
        for window in ('expired', 'future'):
            yield profile(INVALID, kind, 'window', window)


def sources():
    return {path: sha((ROOT / path).read_bytes()) for path in INPUTS}
