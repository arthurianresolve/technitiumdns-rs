"""Independent RFC 5155 parent proofs and an unsigned synthetic child."""

import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset

from compare_policy_lists import require
from denial_corpus_fixture import published_proofs, rr
from insecure_child_cases import sha


class Fixture:
    def __init__(self, profile, plan):
        self.plan = plan
        self.generated = int(time.time())
        keys = {dns.name.from_text(zone): Ed25519PrivateKey.generate() for zone in ('.', 'example.')}
        sets = {zone: dns.rrset.from_rdata(zone, 60, dns.dnssec.make_dnskey(key.public_key(), 'ED25519'))
                for zone, key in keys.items()}
        self.anchor = sets[dns.name.root][0].key
        self.witnesses = []

        def sign(zone, data):
            signer = dns.name.from_text(zone)
            sig = dns.dnssec.sign(data, keys[signer], signer, sets[signer][0],
                                  inception=self.generated - 60, expiration=self.generated + 3600)
            sigs = dns.rrset.from_rdata(data.name, data.ttl, sig)
            dns.dnssec.validate(data, sigs, sets, now=self.generated)
            self.witnesses.append(dict(owner=str(data.name).lower(), kind=dns.rdatatype.to_text(data.rdtype),
                signer=str(signer), ttl=data.ttl, data_sha256=sorted(sha(item.to_digestable()) for item in data),
                inception=sig.inception, expiration=sig.expiration, signature_sha256=sha(sig.to_digestable())))
            return [data, sigs]

        self.dnskeys = {str(zone): sign(str(zone), data) for zone, data in sets.items()}
        self.ds = sign('.', dns.rrset.from_rdata('example.', 60,
                            dns.dnssec.make_ds('example.', sets[dns.name.from_text('example.')][0], 'SHA256')))
        self.parent_ns = sign('example.', rr('example.', 'NS', 'ns1.example.'))
        self.parent_soa = sign('example.', rr('example.', 'SOA', 'ns1.example. hostmaster.example. 1 60 60 600 60'))
        self.proofs = []
        self.child_ds = []
        if profile['proof']:
            material = published_proofs(dict(case_suffix=profile['proof']))
            expected = plan['proofs'][profile['proof']]
            require([(str(data.name).lower(), [sha(item.to_digestable()) for item in data]) for data in material] ==
                    [(row['owner'], [row['rdata_sha256']]) for row in expected], 'independent parent proof differs')
            self.proofs = [item for data in material for item in sign('example.', data)]
        else:
            child_key = dns.dnssec.make_dnskey(Ed25519PrivateKey.generate().public_key(), 'ED25519')
            self.child_ds = sign('example.', dns.rrset.from_rdata('c.example.', 60,
                                                dns.dnssec.make_ds('c.example.', child_key, 'SHA256')))

    def response(self, role, query):
        q, = query.question
        name, kind = str(q.name).lower(), dns.rdatatype.to_text(q.rdtype)
        require(q.rdclass == 1, 'controlled child query is not IN class')
        result = dns.message.make_response(query)
        result.flags |= dns.flags.AA
        result.flags &= ~dns.flags.RA
        if role == 'root':
            if kind == 'DNSKEY' and name == '.':
                result.answer.extend(self.dnskeys['.'])
            elif kind == 'DS' and name == 'example.':
                result.answer.extend(self.ds)
            elif kind == 'NS' and name == '.':
                result.answer.append(rr('.', 'NS', 'ns.root.'))
                result.additional.append(rr('ns.root.', 'A', self.plan['roles']['root']))
            else:
                require(name.endswith('example.'), 'question is outside the controlled root path')
                result.flags &= ~dns.flags.AA
                result.authority.append(rr('example.', 'NS', 'ns1.example.'))
                result.authority.extend(self.ds)
                result.additional.append(rr('ns1.example.', 'A', self.plan['roles']['parent']))
        elif role == 'parent':
            if kind == 'DNSKEY' and name == 'example.':
                result.answer.extend(self.dnskeys['example.'])
            elif kind == 'DS' and name == 'c.example.':
                if self.child_ds:
                    result.answer.extend(self.child_ds)
                else:
                    result.authority.extend(self.parent_soa + self.proofs)
            elif kind == 'NS' and name == 'example.':
                result.answer.extend(self.parent_ns)
                result.additional.append(rr('ns1.example.', 'A', self.plan['roles']['parent']))
            else:
                require(name.endswith('c.example.'), 'question is outside the controlled parent cut')
                result.flags &= ~dns.flags.AA
                result.authority.append(rr('c.example.', 'NS', 'ns.c.example.'))
                result.authority.extend(self.child_ds or self.proofs)
                result.additional.append(rr('ns.c.example.', 'A', self.plan['roles']['child']))
        else:
            require(role == 'child' and name.endswith('c.example.'), 'question is outside the unsigned child')
            if kind == 'MX' and name == self.plan['question']['name']:
                value = self.plan['result']
                result.answer.append(rr(name, 'MX', f'{value["preference"]} {value["exchange"]}'))
            elif kind == 'NS' and name == 'c.example.':
                result.answer.append(rr('c.example.', 'NS', 'ns.c.example.'))
                result.additional.append(rr('ns.c.example.', 'A', self.plan['roles']['child']))
            else:
                result.authority.append(rr('c.example.', 'SOA', 'ns.c.example. hostmaster.c.example. 1 60 60 600 60'))
        return result
