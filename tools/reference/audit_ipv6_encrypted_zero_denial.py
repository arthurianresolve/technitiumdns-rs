"""Audit retained IPv6 denial wires, independent proofs, settings and physical sockets."""

import argparse
import hashlib
import json
from pathlib import Path

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import DNSKEY, DS, RRSIG

from audit_route_settings import audit_route_settings
from independent_dnssec import ZONES, verify as verify_signature
from replay_resolver_service import require
from signed_zero_denial_fixture import validate_denial
import verify_ipv6_encrypted_zero_denial as evidence


def audit_trial(row, folder, role, position):
    evidence.physical(row)
    evidence.shared.verify_raw_trial(row, folder, role, '::1')
    spec = evidence.case.load_spec()
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    require([{k: v for k, v in e.items() if k != 'event'} for e in events if e['event'] == 'listener-ready'] ==
            row['physical_upstreams'], 'IPv6 denial actual listeners differ from retained witnesses')
    fixture, = [e for e in events if e['event'] == 'fixture-public']
    common = {}
    for packet in fixture['records']:
        response = dns.message.from_wire(bytes.fromhex(packet))
        data, signature = response.answer
        common[data.name, data.rdtype] = data, signature
    require(set(common) == {(name, DNSKEY) for name in ZONES} | {(name, DS) for name in ZONES[1:]},
            'IPv6 denial independent trust chain missing')
    anchor = common[ZONES[0], DNSKEY][0][0].key
    require(anchor.hex() == fixture['anchor_hex'] and hashlib.sha256(anchor).hexdigest() == row['anchor_sha256'],
            'IPv6 denial actual root differs from reported anchor')
    now = common[ZONES[0], DNSKEY][1][0].inception + 60
    verify_signature(common[ZONES[0], DNSKEY], ZONES[0], common, now)
    for parent, child in zip(ZONES, ZONES[1:]):
        verify_signature(common[child, DS], parent, common, now)
        require(dns.dnssec.make_ds(child, common[child, DNSKEY][0][0], 'SHA256') in common[child, DS][0],
                'IPv6 denial child key does not match authenticated DS')
        verify_signature(common[child, DNSKEY], child, common, now)

    def data_key(rrset):
        return rrset.name, rrset.rdtype, tuple(value.to_text() for value in rrset)

    def signed(records):
        for data in records:
            if data.rdtype == RRSIG:
                continue
            signatures = [r for r in records if r.rdtype == RRSIG and r.name == data.name and
                          r[0].type_covered == data.rdtype]
            require(len(signatures) == 1, 'IPv6 denial missing or repeated served signature')
            signature, = signatures
            verify_signature((data, signature), signature[0].signer, common, now)

    served = set()
    for event, query in zip([e for e in events if e['event'] == 'peer-exchange'], row['queries'], strict=True):
        request = dns.message.from_wire(bytes.fromhex(event['query_hex']))
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(request.is_response(reply) and bool(request.flags & dns.flags.RD) is query['rd'] and
                bool(request.flags & dns.flags.CD) is query['cd'] and bool(request.ednsflags & dns.flags.DO) is query['do'],
                'IPv6 denial actual peer correlation or request flags differ')
        options = [o for o in request.options if o.otype == dns.edns.ECS]
        subnet = options[0] if options else None
        require(len(options) <= 1 and (None if subnet is None else dict(address=subnet.address,
                source=subnet.srclen, scope=subnet.scopelen)) == query['ecs'],
                'IPv6 denial actual peer disclosure differs')
        signed(reply.answer + reply.authority)
        if reply.authority:
            validate_denial(spec, row['kind'], tuple(reply.authority))
        served.update(data_key(r) for r in reply.answer + reply.authority)
    for event in (e for e in events if e['event'] == 'client-exchange'):
        reply = dns.message.from_wire(bytes.fromhex(event['response_hex']))
        require(all(data_key(r) in served for r in reply.answer + reply.authority),
                'IPv6 denial client RRset or proof is not an independently verified peer object')
        if any(r.rdtype == RRSIG for r in reply.answer + reply.authority):
            signed(reply.answer + reply.authority)
    audit_route_settings(row, folder, role, position, spec | dict(name=spec['names'][row['kind']]),
                         fixture, view_clients=['127.0.0.0/8'])


def audit_identity(record, capture):
    require(json.loads((capture / 'report.json').read_bytes()) == record,
            'IPv6 denial export differs from the original capture manifest')
    if record['role'] != 'original':
        binary = capture.parent / f"zero-coexist-{record['role']}-target/debug/tdnsd"
        require(hashlib.sha256(binary.read_bytes()).hexdigest() == record['daemon_sha256'],
                'IPv6 denial actual native executable differs')
        return
    require(hashlib.sha256((capture / 'bin/ResolverValidation.dll').read_bytes()).hexdigest() == record['runner_sha256'],
            'IPv6 denial actual original runner differs')
    prefix = 'tools/reference/ResolverValidation/'
    expected = {p.removeprefix(prefix): checksum for p, checksum in record['source_sha256'].items()
                if p.startswith(prefix)}
    expected['Program.cs'] = record['runner_overlay_sha256']
    expected['ResolverSignedEcsScopes.cs'] = record['observer_sha256']
    source = capture / 'source'
    actual = {p.relative_to(source).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in source.rglob('*') if p.is_file() and
              not any(part in ('bin', 'obj') for part in p.relative_to(source).parts)}
    require(actual == expected, 'IPv6 denial actual compiled original source differs')
    for name, checksum in record['results'][0]['loaded_assemblies'].items():
        require(hashlib.sha256((capture / 'bin' / (name + '.dll')).read_bytes()).hexdigest() == checksum,
                'IPv6 denial actual original assembly differs')


def audit(raw_root, folder=evidence.FOLDER):
    rust = evidence.rust_reports(folder, require_current=True)
    count = 0
    for role in ('original', 'stock', 'observer'):
        for position in evidence.case.load_spec()['positions']:
            record = (json.loads((folder / f'original-{position}.json').read_bytes())
                      if role == 'original' else rust[f'{role}-{position}'])
            evidence.shared.validate(record, role, position, evidence.case)
            audit_identity(record, raw_root / f'ipv6-denial-{role}-{position}')
            for row in record['results']:
                trial = f"{row['transport']}-v{row['family']}-{int(row['validating'])}-{row['kind']}-{row['repeat']}"
                audit_trial(row, raw_root / f'ipv6-denial-{role}-{position}' / trial, role, position)
                count += 1
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    print(audit(parser.parse_args().raw_root), 'IPv6 encrypted denial raw/proof/socket/configuration trials audited.')
