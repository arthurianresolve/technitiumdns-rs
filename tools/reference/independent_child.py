"""S06-REFERRAL-001. Exercise signed local delegations using only loopback UDP.

Run with the optional dnspython[dnssec] environment used by independent_dnssec.py:
python -B tools/reference/independent_child.py target/debug/tdnsd
"""
import ipaddress
import select
import sys
import time

import dns.edns
import dns.message
import dns.rrset
from dns.exception import ValidationFailure
from dns.flags import AA, AD, CD, DO, QR, RA, RD, TC
from dns.rcode import NOERROR, SERVFAIL
from dns.rdatatype import A, DNSKEY, DS

from independent_dnssec import LEAF, PARENT, TTL, chain, generate, verify
from replay_resolver_service import channel, daemon, fixture, require, target


def exchange(client, child, observers, records, ident, expected, *, cd=False, kind=A):
    request = dns.message.make_query(LEAF, kind, id=ident, want_dnssec=True, payload=1232,
                                     flags=RD | (CD if cd else 0))
    client.send(request.to_wire())
    trace = []
    while True:
        ready, _, _ = select.select([client, child, *observers], [], [], 4)
        require(ready and not any(s in ready for s in observers),
                f'{ident} timeout or traffic to a competing route')
        if child not in ready:
            response = dns.message.from_wire(client.recv(4096))
            require(request.is_response(response) and response.question == request.question
                    and not response.flags & TC and tuple(trace) == expected,
                    f'{ident} unexpected reply or child queries {trace}: {response}')
            return response
        wire, peer = child.recvfrom(4096)
        query = dns.message.from_wire(wire)
        item, = query.question
        trace.append(item.rdtype)
        require(ipaddress.ip_address(peer[0]).is_loopback and item.name == LEAF
                and tuple(trace) == expected[:len(trace)] and not query.flags & (QR | RD | CD)
                and query.ednsflags & DO and not any(o.otype == dns.edns.ECS for o in query.options),
                f'{ident} unexpected child query {query}')
        reply = dns.message.make_response(query)
        reply.flags |= AA
        reply.answer.extend(records[LEAF, item.rdtype])
        child.sendto(reply.to_wire(), peer)


def trial(label, records, *, validate=True):
    zone = LEAF.to_text()
    glue = 'ns.' + zone
    ds = records[LEAF, DS][0]
    with channel('127.0.0.19') as child, channel() as base, channel() as rule:
        ip, port = child.getsockname()
        parent = dict(origin=PARENT.to_text(), primary='ns.' + PARENT.to_text(), serial=1, records=[
            dict(name=zone, type='NS', value=glue, ttl=TTL),
            dict(name=glue, type='A', value=ip, ttl=TTL),
            dict(name=zone, type='DS', value=ds[0].to_text(), ttl=TTL),
        ])
        route = dict(zone=zone, address=f'{ip}:{port}', validate=validate)
        if validate:
            route['trust_anchor'] = records[LEAF, DNSKEY][0][0].to_text()
        views = [dict(clients='127.0.0.1/32', default=target(base), delegations=[route],
                      rules=[dict(domains=[zone.rstrip('.')], target=target(rule))])]
        with daemon(None, views=views, zone=parent) as (client, _):
            def ask(*args, **kwargs):
                return exchange(client, child, (base, rule), records, *args, **kwargs)

            local = ask(46100, (), kind=DS)
            require(local.rcode() == NOERROR and local.flags & AA and local.answer == [ds],
                    'the active parent must publish the expected DS locally')
            if label == 'signed':
                for ident, expected in ((46101, (A, DNSKEY)), (46102, ())):
                    reply = ask(ident, expected)
                    require(reply.rcode() == NOERROR and reply.flags & (AD | RA) == AD | RA
                            and not reply.flags & (AA | CD) and reply.ednsflags & DO
                            and tuple(reply.answer) == records[LEAF, A],
                            f'{ident} missing authenticated answer: {reply}')
                    verify(reply.answer, LEAF, records, int(time.time()))
            else:
                altered = label == 'altered_signature'
                if altered:
                    # Prime the unchecked cache before the independent checked lookup.
                    raw = ask(46103, (A,), cd=True)
                    require(raw.rcode() == NOERROR and raw.flags & CD and not raw.flags & AD
                            and records[LEAF, A][0] in raw.answer, 'unexpected unchecked result')
                failed = ask(46104, (A, DNSKEY) if altered else ())
                require(failed.rcode() == SERVFAIL and not failed.flags & AD
                        and not failed.answer, f'{label} failed open: {failed}')
                if not altered:
                    bypass = ask(46105, (), cd=True)
                    require(bypass.rcode() == SERVFAIL and not bypass.flags & AD
                            and not bypass.answer, f'{label} CD bypassed the DS binding')
        require(not select.select([child, base, rule], [], [], 0)[0], 'late upstream work')
    print('S06-REFERRAL-001 signed child passed', label)


def main():
    require(len(sys.argv) == 2, 'usage: independent_child.py path-to-tdnsd')
    now = int(time.time())
    spec, _ = fixture('validation')
    for algorithm, number, key_bytes, signature_bytes in (
            ('ED25519', 15, 32, 64), ('ECDSAP384SHA384', 14, 96, 96)):
        root, cases = generate(spec, now, algorithm)
        signed, wrong = cases['signed'], cases['wrong_delegation_key']
        dnskey = signed[LEAF, DNSKEY][0][0]
        data, sigs = signed[LEAF, A]
        sig = sigs[0]
        require(dnskey.algorithm == number and len(dnskey.key) == key_bytes
                and sig.algorithm == number and len(sig.signature) == signature_bytes,
                f'{algorithm} fixture wire shape changed')
        require(chain(signed, root, now) == 'secure' and chain(wrong, root, now) == 'bogus',
                f'{algorithm} independent DS controls failed')
        bad = sig.replace(signature=bytes(len(sig.signature)))
        altered = signed | {(LEAF, A): (data, dns.rrset.from_rdata(LEAF, TTL, bad))}
        try:
            verify(altered[LEAF, A], LEAF, altered, now)
        except ValidationFailure:
            pass
        else:
            raise ValueError(f'{algorithm} independent RRSIG control failed')
        print('S06-REFERRAL-001 algorithm', algorithm)
        trial('signed', signed)
        trial('wrong_delegation_key', wrong)
        trial('validation_disabled_with_ds', signed, validate=False)
        trial('altered_signature', altered)


if __name__ == '__main__':
    main()
