"""Development-only signed leaf and known-invalid signature rejection control."""

import time

import dns.dnssec
import dns.rrset
from dns.rdatatype import A

from independent_dnssec import LEAF, chain, generate as generate_chain, verify
from replay_resolver_service import require


def generate(spec, scenario, now):
    anchor, variants = generate_chain(dict(name=spec['name'][:-1], address=spec['address']), now)
    common = variants['signed']
    require(chain(common, anchor, now) == 'secure', 'checked ECS route fixture chain failed')
    data, signature = common[LEAF, A]
    if scenario == 'altered_signature_ecs':
        value = signature[0]
        changed = bytes([value.signature[0] ^ 1]) + value.signature[1:]
        signature = dns.rrset.from_rdata(LEAF, spec['ttl'], value.replace(signature=changed))
    else:
        require(scenario == 'signed_ecs', 'unknown checked ECS route signature scenario')
    valid = signature_valid((data, signature), common, now)
    require(valid is (scenario == 'signed_ecs'), 'checked ECS route signature control was not effective')
    return anchor, common, (data, signature)


def signature_valid(pair, common, now=None):
    try:
        verify(pair, LEAF, common, int(time.time()) if now is None else now)
    except dns.dnssec.ValidationFailure:
        return False
    return True
