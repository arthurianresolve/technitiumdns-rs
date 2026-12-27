"""Generate signed synthetic ordinary denials. Private keys never leave memory."""

from bisect import bisect_left
from functools import cache
import base64
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.name
import dns.rrset
import dns.rdata
from dns.rdatatype import DNSKEY, DS

from compare_policy_lists import require
from denial_corpus_cases import corpus_data, sha, steps


TTL = 60
APEX = 'corpus.example.'
APEX_TYPES = 'NS SOA DNSKEY RRSIG'


@cache
def published():
    oracle = corpus_data()['published_rfc5155_oracles']
    for name, digest in oracle['original_name_hashes'].items():
        require(dns.dnssec.nsec3_hash(name, 'AABBCCDD', 12, 1).lower() == digest,
                'RFC 5155 published hash differs')
    return {entry['interval_id']: entry for entry in oracle['intervals']}


def published_proofs(case):
    suffix = case['case_suffix']
    roles = {
        'published-name-error': ('X-W', 'APEX', 'A'),
        'published-exact-nodata': ('NS1',),
        'nsec3-ent-exact': ('Y-W',),
        'published-wildcard-positive': ('NS2',),
        'published-wildcard-nodata': ('W', 'NS2', 'WILDCARD-W'),
        'exact-owner-optout-flag': ('NS1',),
        'optout-complete-cpe': ('APEX', 'A'),
        'complete-ds-cpe': ('APEX', 'A'),
        'next-closer-not-optout': ('APEX', 'A'),
        'missing-cpe': ('A',),
        'optout-missing-cpe': ('A',),
    }
    result = []
    for role in roles[suffix]:
        entry = published()['RFC5155-' + role]
        bitmap = entry['bitmap_constraints_used_by_specification']
        types = [] if bitmap.get('empty') else bitmap.get('contains', ['A', 'RRSIG'])
        flag = int(not (suffix == 'next-closer-not-optout' and role == 'A'))
        result.append(rr(entry['owner_name'], 'NSEC3',
                         f"1 {flag} 12 aabbccdd {entry['next_hash_base32hex']} {' '.join(types)}"))
    return result


def rr(owner, kind, value):
    return dns.rrset.from_text(owner, TTL, 'IN', kind, value)


def nsec(owner, successor, types):
    return rr(owner, 'NSEC', f'{successor} {types} RRSIG NSEC')


class Ring:
    """Derive intervals from independently declared owner sets, including the wrap."""

    def __init__(self, zone, owners):
        self.zone = zone
        self.names = {self.digest(owner): owner for owner in owners}
        self.order = sorted(self.names)
        require(len(self.names) == len(owners), 'fixture owner digest collision')

    @staticmethod
    def digest(owner):
        return dns.dnssec.nsec3_hash(owner, None, 0, 1)

    def exact(self, owner, types=None):
        digest = self.digest(owner)
        successor = self.order[(self.order.index(digest) + 1) % len(self.order)]
        if types is None:
            types = APEX_TYPES + ' NSEC3PARAM' if owner == self.zone else 'A RRSIG'
        return rr(digest + '.' + self.zone, 'NSEC3',
                  f'1 0 0 - {successor} {types}')

    def cover(self, absent):
        digest = self.digest(absent)
        require(digest not in self.names, 'interval target is an existing owner')
        index = bisect_left(self.order, digest) - 1
        return self.exact(self.names[self.order[index]])


def proofs(case, variant):
    suffix = case['case_suffix']
    family = case['case_id'].split('/')[1]
    zone = case['zone']
    owner = case['query']['qname']
    if zone == 'example.':
        return published_proofs(case)
    if suffix == 'owner-dname-query':
        return []
    if suffix == 'known-nsec-or-rrsig':
        fixture = case['materialized_fixture']
        types = fixture['type_bitmap_variants'][int(variant.split('-')[1])]
        return [rr(owner, 'NSEC', fixture['successor'] + ' ' + ' '.join(types))]
    if suffix == 'class-mismatch':
        return [dns.rrset.from_text(owner, TTL, 'CH', 'NSEC', 'next.corpus.example. A NSEC RRSIG')]
    if suffix == 'other-zone-wrap':
        if variant == 'parent':
            return [nsec('example.', 'z.example.', 'NS SOA DNSKEY')]
        return [nsec('z.other.example.', 'other.example.', 'A'), nsec(APEX, 'a.' + APEX, 'NS SOA DNSKEY')]
    require(zone == APEX, 'unexpected synthetic zone')
    if family == 'R8198-NSEC-EXACT':
        return [nsec(owner, 'next.' + zone, 'CNAME' if suffix == 'cname-present' else 'A')]
    if family in ('R8198-DNAME', 'R8198-DS-CUT'):
        if suffix in ('owner-missing-a', 'descendant-denial'):
            cut, types = 'redir.' + zone, 'DNAME'
        else:
            cut, types = 'cut.' + zone, 'NS DS' if suffix == 'parent-ds-present' else 'NS'
        if variant == 'nsec3':
            return [Ring(zone, [zone, cut, 'z.' + zone]).exact(cut, types)]
        return [nsec(cut, 'z.' + zone, types)]

    if family in ('R8198-NSEC3-ROLES', 'R8198-NSEC3-SHAPE'):
        closest = 'branch.' + zone if family == 'R8198-NSEC3-ROLES' else zone
        names = sorted({zone, closest, *(f'n{i}.' + closest for i in range(64))})
        ring = Ring(zone, names)
        roles = {'closest': ring.exact(closest), 'next': ring.cover(owner),
                 'wildcard': ring.cover('*.' + closest)}
        require(len({record.name for record in roles.values()}) == 3, 'independent proof roles overlap')
        if suffix == 'missing-or-wrong-role':
            del roles[variant.removeprefix('missing-')]
        # Change only the wildcard proof. The other roles remain authenticated.
        if suffix == 'bad-owner-size-or-encoding':
            proof = roles['wildcard']
            digest = base64.b32hexdecode(proof.name.labels[0])
            changed = digest[:-1] if variant == 'short' else digest + b'\0'
            label = base64.b32hexencode(changed).decode().rstrip('=')
            if variant == 'encoding':
                label = 'Z' + proof.name.labels[0].decode()[1:]
            proof.name = dns.name.from_text(label + '.' + zone)
        if suffix == 'mixed-zones':
            proof = roles['wildcard']
            proof.name = dns.name.from_text(proof.name.labels[0].decode() + '.other.example.')
        if suffix == 'unknown-algorithm-or-flags':
            for key, proof in roles.items():
                changed = proof[0].replace(algorithm=253) if variant == 'algorithm' else proof[0].replace(flags=2)
                roles[key] = dns.rrset.from_rdata(proof.name, TTL, changed)
        if suffix == 'bad-next-size':
            proof = roles['wildcard']
            data = proof[0]
            successor = {'short': data.next[:-1], 'long': data.next + b'\0', 'empty': b''}[variant]
            if variant == 'empty':
                # dnspython's typed constructor rejects this explicitly specified shape.
                wire = data.to_wire()
                require(wire[4:6] == bytes([0, 20]), 'unexpected NSEC3 parameters')
                changed = dns.rdata.GenericRdata(data.rdclass, data.rdtype, wire[:5] + b'\0' + wire[26:])
            else:
                changed = data.replace(next=successor)
            roles['wildcard'] = dns.rrset.from_rdata(proof.name, TTL, changed)
        if suffix == 'mixed-incomplete-parameters':
            proof = roles['wildcard']
            changed = proof[0].replace(salt=b'abc') if variant == 'salt' else proof[0].replace(iterations=1)
            roles['wildcard'] = dns.rrset.from_rdata(proof.name, TTL, changed)
        return list(roles.values())

    branch = 'branch.' + zone if owner.endswith('.branch.' + zone) else zone
    wildcard = nsec(branch, 'a.' + branch, 'NS SOA DNSKEY' if branch == zone else 'A')
    query = nsec('a.' + branch, 'z.' + branch, 'A')
    if suffix == 'ent-inhibits-parent-wildcard':
        return [nsec('a.' + zone, 'leaf.ent.' + zone, 'A'), nsec('*.' + zone, 'a.' + zone, 'A')]
    if suffix in ('nsec-ent-nodata', 'nsec-ent-nxdomain'):
        return [nsec('a.' + zone, 'leaf.ent.' + zone, 'A')]
    if suffix in ('same-zone-wrap', 'wrap-is-not-descendant-ent'):
        return [nsec('z.' + zone, zone, 'A'), wildcard]
    if suffix == 'single-owner-chain':
        return [nsec(zone, zone, 'NS SOA DNSKEY')]
    if suffix == 'one-record-multiple-roles':
        return [nsec(zone, 'z.' + zone, 'NS SOA DNSKEY')]
    if suffix == 'missing-query-role':
        return [wildcard]
    if suffix == 'missing-wildcard-role':
        return [query]
    if suffix == 'unrelated-signed-component':
        return [query, nsec('z.' + zone, zone, 'A')]
    if suffix == 'wildcard-exists':
        return [query, nsec('*.' + zone, 'a.' + zone, 'A')]
    return [query, wildcard]


def projection(records):
    # No key or signature bytes enter the portable fixture manifest.
    return [dict(owner=str(r.name), kind=dns.rdatatype.to_text(r.rdtype), rdclass=int(r.rdclass),
                 ttl=r.ttl, data=r[0].to_text()) for r in records if r.rdtype != dns.rdatatype.RRSIG]


def fixture_plan(case, variant):
    selected = proofs(case, variant)
    for phase, query in steps(case):
        if phase == 'covered':
            other = dict(case, query=dict(case['query'], qname=query['name']))
            require(proofs(other, variant) == selected, 'alternate question is outside the frozen denial')
    return dict(roles=case['proof_roles'], proofs=projection(selected), input_rcode=case['input_rcode'],
                steps=list(steps(case)))


@dataclass
class Fixture:
    anchor: bytes
    chain: dict
    answers: list
    authority: list
    generated: int
    signature_checks: list
    parent_control: dict | None


def generate(case, variant):
    now = int(time.time())
    suffix = case['case_suffix']
    zone = dns.name.from_text(APEX if suffix == 'other-zone-wrap' else case['zone'])
    zones = [dns.name.root, dns.name.from_text('example.')]
    if zone != zones[-1]:
        zones.append(zone)
    if suffix == 'mixed-zones' or (suffix == 'other-zone-wrap' and variant == 'sibling'):
        zones.append(dns.name.from_text('other.example.'))
    private = {name: Ed25519PrivateKey.generate() for name in zones}
    keys = {name: dns.dnssec.make_dnskey(key.public_key(), 'ED25519') for name, key in private.items()}
    keysets = {name: dns.rrset.from_rdata(name, TTL, key) for name, key in keys.items()}

    checks = []

    def sign(name, data, *, fault=None):
        start, end = now - 60, now + 3600
        if fault == 'expired':
            start, end = now - 7200, now - 3600
        elif fault == 'future':
            start, end = now + 3600, now + 7200
        key = Ed25519PrivateKey.generate() if fault == 'wrong' else private[name]
        signature = dns.dnssec.sign(data, key, name, dns.dnssec.make_dnskey(key.public_key(), 'ED25519'),
                                    inception=start, expiration=end)
        signed = dns.rrset.from_rdata(data.name, TTL, signature)
        try:
            dns.dnssec.validate(data, signed, keysets, now=now)
        except dns.dnssec.ValidationFailure:
            require(fault is not None, 'fixture signature did not validate')
        else:
            require(fault is None, 'bad signature unexpectedly validated')
        checks.append(dict(signer=str(name), owner=str(data.name), kind=dns.rdatatype.to_text(data.rdtype),
                           verdict=fault or 'valid', inception=start, expiration=end,
                           signature_sha256=sha(signature.to_digestable())))
        return signed

    chain = {(name, DNSKEY): [data, sign(name, data)] for name, data in keysets.items()}
    control = None
    for child in zones[1:]:
        parent = child.parent()
        mismatch = child == zone and suffix == 'same-leaf-wrong-or-changed-ds'
        delegated = keys[child]
        if mismatch:
            good = dns.rrset.from_rdata(child, TTL, dns.dnssec.make_ds(child, delegated, 'SHA256'))
            control = {(child, DS): [good, sign(parent, good)]}
            delegated = dns.dnssec.make_dnskey(Ed25519PrivateKey.generate().public_key(), 'ED25519')
        ds = dns.dnssec.make_ds(child, delegated, 'SHA256')
        require((dns.dnssec.make_ds(child, keys[child], 'SHA256') != ds) == mismatch,
                'fixture parent-to-child binding differs')
        data = dns.rrset.from_rdata(child, TTL, ds)
        chain[child, DS] = [data, sign(parent, data)]

    answers, authority = [], []
    if suffix == 'owner-dname-query':
        answer = rr(case['query']['qname'], 'DNAME', 'target.corpus.example.')
        answers.extend([answer, sign(zone, answer)])
    elif suffix == 'published-wildcard-positive':
        answer = rr('*.w.example.', 'MX', '1 ai.example.')
        signature = sign(zone, answer)
        answer.name = signature.name = dns.name.from_text(case['query']['qname'])
        dns.dnssec.validate(answer, signature, keysets, now=now)
        answers.extend([answer, signature])
    else:
        soa = rr(zone, 'SOA', f'ns.{zone} hostmaster.{zone} 1 60 60 600 60')
        authority.extend([soa, sign(zone, soa)])
    for index, proof in enumerate(proofs(case, variant)):
        fault = None
        if index == 0:
            if suffix in ('wrong-key-or-untrusted-signer', 'cd-one-bogus-inspection'):
                fault = 'wrong'
            elif suffix == 'expired-or-not-yet-valid':
                fault = variant
        authority.append(proof)
        if suffix != 'ad-only-peer-assertion':
            signer = zone
            if proof.name.is_subdomain(dns.name.from_text('other.example.')):
                signer = dns.name.from_text('other.example.')
            elif suffix == 'other-zone-wrap' and variant == 'parent':
                signer = dns.name.from_text('example.')
            signature = sign(signer, proof, fault=fault)
            if index == 0 and suffix == 'valid-selected-plus-unverified-spare':
                signature.update(sign(zone, proof, fault='wrong'))
            authority.append(signature)
    return Fixture(keys[dns.name.root].key, chain, answers, authority, now, checks, control)
