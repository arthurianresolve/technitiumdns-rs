"""Synthetic signed questions from the Q040 families outside the first three schedules."""

import time

from compare_policy_lists import require
from denial_bound_cases import APEX, schedule as bounds
from denial_corpus_cases import cases, corpus_data, sha
from validation_lifetime_cases import schedule as lifetimes


OTHER = 'other.example.'
CUT = 'cut.' + APEX
EXPIRES = ('proof-expires-while-held', 'clock-and-publication-transition')


def expiry_time(now_ns):
    """Leave 750–1,750 ms for startup while preserving a bounded caller wait."""
    return (now_ns + 750_000_000 + 999_999_999) // 10**9


def schedule():
    covered = {case['case_id'] for case, _ in cases()}
    covered.update(p['case'] for p in (*bounds(), *lifetimes()))
    corpus = corpus_data()
    pending = [c for f in corpus['families'] for c in f['cases'] if c['case_id'] not in covered]
    require(len(covered) == 71 and len({c['case_id'] for c in pending}) == len(pending) == 26 and
            all(c['expected']['aggressive_admission_must_remain_disabled'] is True for c in pending),
            'Q040 schedule or synthesis policy changed')
    return pending


def hashed(zone, iterations=0, optout=0):
    import dns.dnssec
    from denial_corpus_fixture import rr
    owner = dns.dnssec.nsec3_hash(zone, None, iterations, 1)
    return rr(owner + '.' + zone, 'NSEC3', f'1 {optout} {iterations} - {owner} NS SOA RRSIG DNSKEY NSEC3PARAM')


def generate(case, *, iterations=501):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import dns.dnssec
    import dns.name
    import dns.rrset
    from dns.rdatatype import DNSKEY, DS
    from denial_corpus_fixture import Fixture, nsec, published_proofs, rr
    suffix = case['case_suffix']
    name = case['query']['qname']
    now = int(time.time())
    zones = ['.', 'example.', APEX]
    if suffix == 'cname-terminal-negative':
        zones.append(OTHER)
    if suffix == 'mixed-parent-child':
        zones.append(CUT)
    keys = {dns.name.from_text(z): Ed25519PrivateKey.generate() for z in zones}
    sets = {z: dns.rrset.from_rdata(z, 60, dns.dnssec.make_dnskey(key.public_key(), 'ED25519'))
            for z, key in keys.items()}
    checks = []

    def sign(zone, data, *, lifetime=3600, count=1):
        signer = dns.name.from_text(zone) if isinstance(zone, str) else zone
        signatures = []
        for offset in range(count):
            sig = dns.dnssec.sign(data, keys[signer], signer, sets[signer][0],
                                   inception=now - 60 - offset, expiration=now + lifetime)
            dns.dnssec.validate(data, dns.rrset.from_rdata(data.name, data.ttl, sig), sets, now=now)
            signatures.append(sig)
            checks.append(dict(owner=str(data.name), signer=str(signer), kind=dns.rdatatype.to_text(data.rdtype),
                               inception=sig.inception, expiration=sig.expiration,
                               signature_sha256=sha(sig.to_digestable())))
        return [data, dns.rrset.from_rdata_list(data.name, data.ttl, signatures)]

    chain = {(z, DNSKEY): sign(z, data) for z, data in sets.items()}
    for child in list(sets)[1:]:
        data = dns.rrset.from_rdata(child, 60, dns.dnssec.make_ds(child, sets[child][0], 'SHA256'))
        chain[child, DS] = sign(child.parent(), data)
    zone = case['zone']
    answers, authority = [], []
    if suffix == 'descendant-redirection':
        answers.extend(sign(APEX, rr('redir.' + APEX, 'DNAME', 'target.' + APEX)))
        answers.append(rr(name, 'CNAME', 'leaf.target.' + APEX))
        answers.extend(sign(APEX, rr('leaf.target.' + APEX, 'A', '192.0.2.48')))
    elif suffix == 'complete-unsigned-referral':
        authority.append(rr('c.example.', 'NS', 'ns.c.example.'))
        for data in published_proofs(dict(case_suffix='complete-ds-cpe')):
            authority.extend(sign(zone, data))
    else:
        if suffix == 'cname-terminal-negative':
            answers.extend(sign(APEX, rr(name, 'CNAME', 'missing.' + OTHER)))
        authority.extend(sign(zone, rr(zone, 'SOA', f'ns.{zone} hostmaster.{zone} 1 60 60 600 60')))
        if suffix == 'child-apex-no-ds':
            apex = published_proofs(dict(case_suffix='complete-ds-cpe'))[0]
            authority.extend(sign(zone, apex))
        elif suffix == 'mixed-parent-child':
            # Neither the parent SOA and non-covering NSEC nor the child
            # apex interval proves DS absence on the parent side of the cut.
            authority.extend(sign(zone, nsec(zone, 'a.' + zone, 'NS SOA DNSKEY')))
            authority.extend(sign(CUT, nsec(CUT, CUT, 'NS SOA DNSKEY')))
        elif suffix in ('iteration-policy-limit', 'covering-optout-synthesis'):
            optout = suffix == 'covering-optout-synthesis'
            authority.extend(sign(zone, hashed(zone, 0 if optout else iterations, int(optout))))
        elif suffix in ('wire-limit', 'partial-admission'):
            names = [zone, 'b.' + zone, 'z.' + zone, zone]
            for owner, successor in zip(names, names[1:]):
                types = 'NS SOA DNSKEY' if owner == zone else 'A'
                authority.extend(sign(zone, nsec(owner, successor, types)))
        else:
            proof = nsec(zone, zone, 'NS SOA DNSKEY')
            if suffix in ('cleanup-and-foreground', 'eviction-and-expiry'):
                proof.ttl = 1
            lifetime = expiry_time(time.time_ns()) - now if suffix in EXPIRES else 3600
            authority.extend(sign(zone, proof, lifetime=lifetime,
                                  count=10 if suffix == 'query-work-limit' else 1))
    return Fixture(sets[dns.name.root][0].key, chain, answers, authority, now, checks, None)
