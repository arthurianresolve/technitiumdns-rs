"""One pinned validating resolver for Q027 outages and Q040 proof controls."""

from committed_sources import source_digests
from compare_policy_lists import require
from denial_bound_cases import QUESTION, schedule as bounds
from denial_corpus_cases import PLAN, ROOT, cases, identity, sha, steps
from validation_lifetime_cases import question
from signed_stale_ttl_cases import PHASES, SOURCES, schedule as outages


REFERENCE = 'evidence/s05/resolver-signed-stale-expiry-reference.json'
REFERENCE_SHA = 'b1700917ebae2623ef765e3e0c5dd35f15ac46831d2d886c96b45e0837832271'
INPUTS = (*SOURCES, REFERENCE, str(PLAN.relative_to(ROOT)),
          'tools/reference/ResolverValidation/ResolverValidation.csproj',
          'tools/reference/ResolverSignedHost.cs', 'tools/reference/signed_original_cases.py',
          'tools/reference/capture_signed_original.py', 'tools/reference/signed_reference_window.py',
          'tools/reference/committed_sources.py')


def sources(commit, current, *, extra=()):
    """Bind the common driver and any paired collector in a single Git read."""
    result = source_digests(ROOT, commit, (*INPUTS, *extra))
    require(result[REFERENCE] == REFERENCE_SHA, 'reference provenance differs')
    if current:
        require(all(sha((ROOT / p).read_bytes()) == digest for p, digest in result.items()),
                'signed reference inputs changed')
    return result


def schedule():
    for case, variant in cases():
        yield 'corpus', identity(case, variant), (case, variant)
    for profile in bounds():
        label = '/'.join(str(profile[k]) for k in ('kind', 'bound', 'value'))
        yield 'bounds', label, profile
        if profile['value'] == 'expiration':
            yield 'bounds', label + '/late', dict(profile, late=True)
    for kind in ('DS', 'DNSKEY'):
        for data, signature in ((0, 60), (60, 0), (5, 60), (60, 5)):
            yield 'positive', f'{kind}/{data}/{signature}', (kind, (data, signature))
    for profile in outages():
        if profile['limits']['stale_reply_ttl'] == 2 or profile['kind'] in ('NSEC', 'NSEC3'):
            # Both denial profiles use the same advertised setting as the positive controls.
            yield 'outage', profile['kind'], dict(profile, limits=dict(profile['limits'], stale_reply_ttl=2))


def reads(group, profile):
    if group == 'corpus':
        yield from steps(profile[0])
    elif group == 'bounds':
        for phase in ('cold', 'repeat', 'aged', 'expired') if profile['value'] == 3 else ('cold', 'repeat'):
            yield phase, QUESTION
    elif group == 'positive':
        kind, ttls = profile
        for phase in ('cold', 'repeat', 'aged', 'expired') if min(ttls) else ('cold', 'repeat'):
            yield phase, question(kind, ttls)
    else:
        for phase, _ in PHASES:
            yield phase, profile['question']
