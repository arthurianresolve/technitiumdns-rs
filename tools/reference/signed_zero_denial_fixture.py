"""Development-only standard DNSSEC signing for the frozen scoped-denial profiles."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.name
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, NSEC, NS, RRSIG, SOA

from independent_dnssec import LEAF, ZONES, chain, verify
from replay_resolver_service import require



def generate(spec, kind, now):
    """Use fresh standard signing keys; keep expected cache policy in inputs.json."""
    require(spec['zone'] == LEAF.to_text(), 'signed zero-denial zone differs')
    private = {zone: Ed25519PrivateKey.generate() for zone in ZONES}
    keys = {zone: dns.dnssec.make_dnskey(value.public_key(), 'ED25519') for zone, value in private.items()}

    def sign(signer, rrset):
        signature = dns.dnssec.sign(rrset, private[signer], signer, keys[signer],
                                    inception=now - 60, expiration=now + 3600)
        return rrset, dns.rrset.from_rdata(rrset.name, rrset.ttl, signature)

    common = {(zone, DNSKEY): sign(zone, dns.rrset.from_rdata(zone, spec['long_ttl'], keys[zone]))
              for zone in ZONES}
    for parent, child in zip(ZONES, ZONES[1:]):
        common[child, DS] = sign(parent, dns.rrset.from_rdata(
            child, spec['long_ttl'], dns.dnssec.make_ds(child, keys[child], 'SHA256')))
    common[LEAF, A] = sign(LEAF, dns.rrset.from_text(LEAF, spec['long_ttl'], 'IN', 'A', '192.0.2.99'))
    common[LEAF, NS] = (dns.rrset.from_text(LEAF, spec['long_ttl'], 'IN', 'NS', 'ns.example.com.'),)
    owner = dns.name.from_text(spec['names'][kind])
    positive = {label: sign(LEAF, dns.rrset.from_text(
        owner, spec['short_ttl'] if label == 'broad' else spec['long_ttl'], 'IN', 'A', address))
        for label, address in spec['answers'].items()}
    soa = sign(LEAF, dns.rrset.from_text(LEAF, 0, 'IN', 'SOA',
                                       'ns.lab.example.com. hostmaster.lab.example.com. 1 60 60 600 0'))
    next_name = 'zz.lab.example.com.'
    proof_owner = LEAF if kind == 'nxdomain' else owner
    bitmap = 'NS SOA RRSIG NSEC DNSKEY' if kind == 'nxdomain' else 'TXT RRSIG NSEC'
    denial = soa + sign(LEAF, dns.rrset.from_text(proof_owner, 0, 'IN', 'NSEC', next_name + ' ' + bitmap))
    anchor = keys[ZONES[0]].key
    require(chain(common, anchor, now) == 'secure', 'independent signed zero-denial chain failed')
    for pair in positive.values():
        verify(pair, LEAF, common, now)
    verify(denial[:2], LEAF, common, now)
    verify(denial[2:], LEAF, common, now)
    validate_denial(spec, kind, denial)
    return anchor, common, positive, denial


def validate_denial(spec, kind, records):
    soa, soa_signature, nsec, nsec_signature = records
    owner = dns.name.from_text(spec['names'][kind])
    types = set(nsec[0].to_text().split()[1:])
    require(soa.name == LEAF and soa.rdtype == SOA and soa[0].minimum == soa.ttl == 0 and
            soa_signature.rdtype == nsec_signature.rdtype == RRSIG and
            soa_signature[0].type_covered == SOA and nsec_signature[0].type_covered == NSEC and
            nsec.rdtype == NSEC and nsec.ttl == 0 and nsec[0].next == dns.name.from_text('zz.lab.example.com.'),
            'signed zero-denial SOA or proof shape differs')
    if kind == 'nxdomain':
        wildcard = dns.name.from_text('*.lab.example.com.')
        require(nsec.name == LEAF and LEAF < wildcard < owner < nsec[0].next and
                types == {'NS', 'SOA', 'RRSIG', 'NSEC', 'DNSKEY'},
                'signed zero-denial closest encloser, name or wildcard coverage differs')
    else:
        require(kind == 'nodata' and nsec.name == owner and types == {'TXT', 'RRSIG', 'NSEC'},
                'signed zero-denial exact-owner type proof differs')
