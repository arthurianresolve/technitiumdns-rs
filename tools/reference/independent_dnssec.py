"""Opt-in Q040 / S05-VALIDATION-001 comparison with a synthetic Ed25519 chain.

Install dnspython[dnssec]==2.9.2 in a disposable virtual environment. Run this file
without arguments for the offline check. Run independent_dnssec_controls.py
for the negative controls. To compare the real daemon, build
cargo +1.99.1 build --locked -p tdnsd --features tdns-resolver/fixture-roots
and pass target/debug/tdnsd as the sole argument. Append --native-forwarder
for the S06 Q033 overlay with a competing exact route. Only loopback is used.

The fixture models one key per zone and an exact-owner NSEC proof of no DS.
It regenerates signed data in memory and compares reviewed S05 observations.
It does not replay historical signatures or validate arbitrary DNS responses.
"""
from contextlib import nullcontext
import select
import sys
import time
from collections import Counter

import cryptography
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec as dnssec
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, NS, NSEC, SOA

from compare_resolver_clients import decode, same_record
from compare_resolver_validation import validate_trials
from replay_daemon_dnssec import request
from replay_authority_forwarding import check_fallback
from replay_resolver_service import (channel, daemon, fixture, forwarding_zone,
                                     quiet, require, target)

TTL = 60
ROOT, COM, PARENT, LEAF = ZONES = tuple(map(dns.name.from_text, (
    '.', 'com.', 'example.com.', 'lab.example.com.')))
EXPECTED = {'signed': 'secure', 'wrong_delegation_key': 'bogus', 'insecure_delegation': 'insecure'}


def generate(spec, now, algorithm='ED25519', *, scoped_leaves=()):
    """Reuse the exact DNSKEYs, signed answer and upstream chain across all cases."""
    require(spec['name'] + '.' == LEAF.to_text(), 'unexpected S05 origin')
    if algorithm == 'ED25519':
        new_key = Ed25519PrivateKey.generate
    elif algorithm == 'ECDSAP384SHA384':
        new_key = lambda: ec.generate_private_key(ec.SECP384R1())
    else:
        raise ValueError(f'unsupported synthetic DNSSEC algorithm: {algorithm}')
    private = {zone: new_key() for zone in ZONES}
    keys = {zone: dnssec.make_dnskey(key.public_key(), algorithm) for zone, key in private.items()}

    def signed(signer, rrset):
        sig = dnssec.sign(rrset, private[signer], signer, keys[signer],
                          inception=now - 60, expiration=now + 3600)
        return rrset, dns.rrset.from_rdata(rrset.name, rrset.ttl, sig)

    def delegation(parent, child, key):
        digest = dnssec.make_ds(child, key, 'SHA256')
        return signed(parent, dns.rrset.from_rdata(child, TTL, digest))

    common = {(zone, DNSKEY): signed(zone, dns.rrset.from_rdata(zone, TTL, keys[zone]))
              for zone in ZONES}
    for parent, child in zip(ZONES, ZONES[1:]):
        common[child, DS] = delegation(parent, child, keys[child])
    common[LEAF, A] = signed(LEAF, dns.rrset.from_text(LEAF, TTL, 'IN', 'A', spec['address']))
    common[LEAF, NS] = (dns.rrset.from_text(LEAF, TTL, 'IN', 'NS', 'ns.example.com.'),)
    unrelated = dnssec.make_dnskey(new_key().public_key(), algorithm)
    soa = dns.rrset.from_text(PARENT, TTL, 'IN', 'SOA',
                              'ns.example.com. hostmaster.example.com. 1 60 60 600 60')
    nsec = dns.rrset.from_text(LEAF, TTL, 'IN', 'NSEC', 'later.example.com. NS RRSIG NSEC')
    cases = {
        'signed': common,
        'wrong_delegation_key': common | {(LEAF, DS): delegation(PARENT, LEAF, unrelated)},
        # As in S05, the insecure child serves A without RRSIG.
        'insecure_delegation': common | {(LEAF, DS): signed(PARENT, soa) + signed(PARENT, nsec),
                                         (LEAF, A): common[LEAF, A][:1]},
    }
    for label, address, ttl in scoped_leaves:
        require(label not in cases, 'duplicate synthetic DNSSEC variant')
        cases[label] = common | {(LEAF, A): signed(LEAF, dns.rrset.from_text(LEAF, ttl, 'IN', 'A', address))}
    return keys[ROOT].key, cases


def verify(pair, signer, records, now):
    data, signature = pair
    dnssec.validate(data, signature, {signer: records[signer, DNSKEY][0]}, now=now)


def chain(records, anchor, now):
    """Validate every link afresh. Missing trust evidence cannot imply insecurity."""
    if anchor is None:
        return 'unverified'
    root_key = records[ROOT, DNSKEY][0]
    require(len(root_key) == 1 and root_key[0].key == anchor, 'untrusted synthetic root')
    verify(records[ROOT, DNSKEY], ROOT, records, now)
    for parent, child in zip(ZONES, ZONES[1:]):
        delegation = records[child, DS]
        if child == LEAF and len(delegation) == 4:
            soa, _, nsec, _ = delegation
            verify(delegation[:2], parent, records, now)
            verify(delegation[2:], parent, records, now)
            require(soa.name == parent and soa.rdtype == SOA
                    and nsec.name == child and nsec.rdtype == NSEC
                    and set(nsec[0].to_text().split()[1:]) == {'NS', 'RRSIG', 'NSEC'},
                    'expected exact delegation with authenticated absence of DS')
            return 'insecure'
        verify(delegation, parent, records, now)
        keyset = records[child, DNSKEY][0]
        require(keyset.name == child and len(keyset) == 1 and delegation[0].name == child
                and delegation[0].rdtype == DS, 'unexpected delegation')
        if dnssec.make_ds(child, keyset[0], 'SHA256') not in delegation[0]:
            return 'bogus'
        verify(records[child, DNSKEY], child, records, now)
    verify(records[LEAF, A], LEAF, records, now)
    return 'secure'


def receive(client, peer, records, trace):
    while True:
        ready, _, _ = select.select([client, peer], [], [], 4)
        require(ready, 'timeout waiting for daemon or peer')
        if peer not in ready:
            return client.recv(4096)
        wire, remote = peer.recvfrom(4096)
        query = dns.message.from_wire(wire)
        item, = query.question
        key = item.name, item.rdtype
        require(remote[0] == '127.0.0.22' and key in records and len(trace) < 9
                and query.flags & dns.flags.RD and query.flags & dns.flags.CD
                and query.ednsflags & dns.flags.DO and not any(o.otype == dns.edns.ECS for o in query.options),
                f'unexpected S05 peer request {query}')
        trace.append(key)
        reply = dns.message.make_response(query, recursion_available=True)
        if key == (LEAF, DS) and len(records[key]) == 4:
            reply.authority.extend(records[key])
        else:
            reply.answer.extend(records[key])
        if key == (LEAF, A):
            reply.use_edns(options=[dns.edns.EDEOption(0)])
        peer.sendto(reply.to_wire(), remote)


def compare_daemon(records, anchor, spec, row, *, native=False):
    with channel('127.0.0.12') as peer, (channel() if native else nullcontext()) as fallback:
        route = target(peer, source='127.0.0.22') | dict(validate=True, fixture_key=list(anchor))
        views = [dict(clients='127.0.0.1/32', default=route)]
        zone = None
        if native:
            zone = forwarding_zone(spec['name'])
            views[0].update(default=target(fallback), forwarders=[dict(name='blue', target=route)],
                            rules=[dict(domains=[spec['name']], target=target(fallback))])
        trace = []
        expected = Counter(records.keys())
        if row['scenario'] == 'insecure_delegation':
            del expected[LEAF, DNSKEY]
            expected[PARENT, DNSKEY] += 1
        else:
            del expected[LEAF, NS]
        with daemon(None, views=views, zone=zone) as (client, _):
            if native:
                check_fallback(client, fallback)
            for i in (0, 1, 2, 1):
                query = spec['queries'][i]
                wire = request(client, spec, i, query['cd'])
                reply = receive(client, peer, records, trace)
                require(Counter(trace) == expected, f'peer work differs {trace}')
                exchange = dict(request=wire, response=reply, peer_queries=len(trace))
                actual = decode(exchange, query, i, spec, True)
                if actual['signatures']:
                    answer = dns.message.from_wire(reply).answer
                    require(tuple(answer) == records[LEAF, A], 'daemon changed signed leaf')
                original = row['replies'][i].copy()
                actual.pop('peer_queries')
                original.pop('peer_queries')
                require(same_record(actual, original), f'got {actual}, expected {original}')
            quiet(peer)
            if native:
                quiet(fallback)
        print('  daemon cold/warm/CD/checked matched, peer requests', len(trace),
              'original', len(row['peer']))


def main():
    native = len(sys.argv) == 3 and sys.argv[2] == '--native-forwarder'
    require(len(sys.argv) <= 2 or native,
            'usage: independent_dnssec.py [path-to-fixture-tdnsd [--native-forwarder]]')
    live = len(sys.argv) >= 2
    if native:
        print('Q033 S06 native forwarding zone with competing unchecked UDP route')
    now = int(time.time()) if live else 1_800_000_000
    print('dnspython', dns.__version__, 'cryptography', cryptography.__version__,
          'validation time', now, 'kdig skipped')
    spec, report = fixture('validation')
    validate_trials(report['trials'], spec)
    anchor, cases = generate(spec, now)
    for scenario, records in cases.items():
        row = next(r for r in report['trials'] if r['scenario'] == scenario and r['validation'])
        verdict = chain(records, anchor, now)
        require(verdict == EXPECTED[scenario], f'unexpected chain verdict {verdict}')
        cold = row['replies'][0]
        require((cold['rcode'], cold['ad']) == (2 if verdict == 'bogus' else 0, verdict == 'secure'),
                'chain disagrees with checked reference')
        local = 'unsigned'
        if len(records[LEAF, A]) == 2:
            verify(records[LEAF, A], LEAF, records, now)
            local = 'valid'
            require(chain(records, None, now) == 'unverified', 'local signature replaced chain evidence')
        print(scenario, 'per-zone', local, 'anchored', verdict)
        if live:
            compare_daemon(records, anchor, spec, row, native=native)
    if not live:
        print('Offline check only, daemon comparison skipped')


if __name__ == '__main__':
    main()
