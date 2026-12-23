"""Audit retained raw socket-client trials using authenticated public fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

from checked_ecs_routes_fixture import signature_valid
from independent_dnssec import ROOT as DNS_ROOT, ZONES, verify as verify_signature
from replay_resolver_service import require
from short_source_ecs_case import load_spec, parent_for, workload
from verify_short_source_ecs import FOLDER, query_wire, validate


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def packets(event, reported):
    query, reply = [dns.message.from_wire(bytes.fromhex(event[field])) for field in ('query_hex', 'response_hex')]
    require(query.is_response(reply) and all(hashlib.sha256(bytes.fromhex(event[field])).hexdigest() == reported[key]
            for field, key in (('query_hex', 'query_sha256'), ('response_hex', 'reply_sha256'))),
            'short-source raw query/response correlation or digest differs')
    return query, reply


def audit_trial(row, folder, role, position, *, spec=None, parent_record=None, signed_peer=True,
                query_builder=query_wire, client_ecs='required'):
    require(client_ecs in ('required', 'absent', 'optional'), 'unknown raw client ECS contract')
    require(sha(folder / 'raw.jsonl') == row['raw_capture_sha256'], 'short-source raw sidecar digest differs')
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    if spec is None:
        spec = workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    fixture, = [event for event in events if event['event'] == 'fixture-public']
    require(hashlib.sha256(bytes.fromhex(fixture['anchor_hex'])).hexdigest() == row['anchor_sha256'],
            'short-source raw public anchor binding differs')
    common = {}
    for wire in fixture['records']:
        reply = dns.message.from_wire(bytes.fromhex(wire))
        question, = reply.question
        require(question.rdtype in (DNSKEY, DS) and len(reply.answer) == 2 and reply.answer[1].rdtype == RRSIG and
                (question.name, question.rdtype) not in common, 'short-source public chain shape or uniqueness differs')
        common[question.name, question.rdtype] = tuple(reply.answer)
    require(set(common) == {(name, DNSKEY) for name in ZONES} | {(name, DS) for name in ZONES[1:]} and
            common[DNS_ROOT, DNSKEY][0][0].key.hex() == fixture['anchor_hex'], 'short-source public trust material missing')
    now = common[DNS_ROOT, DNSKEY][1][0].inception + 60
    for name in ZONES:
        verify_signature(common[name, DNSKEY], name, common, now)
    for parent, child in zip(ZONES, ZONES[1:]):
        verify_signature(common[child, DS], parent, common, now)
        require(dns.dnssec.make_ds(child, common[child, DNSKEY][0][0], 'SHA256') in common[child, DS][0],
                'short-source authenticated child key differs')
    peer_pairs = []
    frozen_peers = []
    if position == 'legacy':
        if parent_record is None:
            _, parent_record = parent_for(load_spec(), row['family'], row['kind'])
        frozen_peers = [step['peer'] for step in parent_record['trial']['rows'] if step['peer']]
    for label, queries, exchanges in (('peer-exchange', row['queries'], row['encrypted_exchanges']),
                                     ('fallback-exchange', row['fallback_queries'], row['fallback_exchanges'])):
        observed = [event for event in events if event['event'] == label]
        require(len(observed) == len(queries), 'short-source raw upstream work differs')
        for index, (event, report) in enumerate(zip(observed, queries, strict=True)):
            query, reply = packets(event, report)
            question, = query.question
            require(question.name.to_text() == report['name'] and to_text(question.rdtype) == report['type'] and
                    bool(query.flags & dns.flags.RD) is report['rd'] and bool(query.flags & dns.flags.CD) is report['cd'] and
                    bool(query.ednsflags & dns.flags.DO) is report['do'] and
                    [dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options] == report['options'],
                    'short-source raw upstream question, flags or options differ')
            require(event['connection'] is None if row['transport'] == 'udp' else
                    event['connection'] == exchanges[index]['connection'], 'short-source raw stream attribution differs')
            if label == 'fallback-exchange':
                require(len(reply.answer) == 1 and reply.answer[0].ttl == 0 and
                        reply.answer[0][0].address == spec['fallback']['address'], 'short-source raw fallback response differs')
            elif position == 'legacy':
                require(all(event[key][4:] == frozen_peers[index][key][4:] for key in ('query_hex', 'response_hex')),
                        'short-source raw original common peer packets differ from parent')
            elif question.rdtype == A:
                if signed_peer:
                    require(len(reply.answer) == 2 and signature_valid(tuple(reply.answer), common, now),
                            'short-source raw peer signature failed independent verification')
                    peer_pairs.append(tuple(reply.answer))
                else:
                    require(len(reply.answer) == 1 and reply.answer[0].rdtype == A,
                            'short-source raw peer unexpectedly supplied a signature')
            else:
                require(tuple(reply.answer) == common[question.name, question.rdtype],
                        'short-source raw served chain does not match authenticated fixture')
    clients = [event for event in events if event['event'] == 'client-exchange']
    require(len(clients) == len(row['replies']), 'short-source raw client workload missing')
    for index, (event, report, step) in enumerate(zip(clients, row['replies'], spec['steps'], strict=True)):
        query, reply = packets(event, report)
        require(event['phase'] == report['phase'] and event['source'] == step['client_bind'] == report['source'] and
                bytes.fromhex(event['query_hex']) == query_builder(spec, step, index, position == 'legacy') and
                reply.rcode() == report['rcode'] and bool(reply.flags & dns.flags.AD) is report['ad'] and
                bool(reply.flags & dns.flags.CD) is report['cd'] and bool(reply.ednsflags & dns.flags.DO) is report['do'] and
                not reply.authority and not reply.additional, 'short-source raw client input, source, flags or sections differ')
        subnets = [option for option in reply.options if option.otype == dns.edns.ECS]
        expected_count = {'required': 1, 'absent': 0, 'optional': len(subnets)}[client_ecs]
        require(len(subnets) <= 1 and len(subnets) == expected_count and
                all(option.otype in (dns.edns.ECS, dns.edns.EDE) for option in reply.options),
                'short-source raw client scope or diagnostic multiplicity differs')
        subnet = subnets[0] if subnets else None
        scope = None if subnet is None else dict(address=subnet.address, source=subnet.srclen, scope=subnet.scopelen)
        require(scope == report['ecs'], 'short-source raw client public scope differs')
        diagnostics = [dict(code=int.from_bytes(option.to_wire()[:2], 'big'), text=option.to_wire()[2:].decode())
                       for option in reply.options if option.otype == dns.edns.EDE]
        require(diagnostics == report.get('ede', []), 'short-source raw client diagnostics differ')
        answers = []
        for rrset in reply.answer:
            require(len(rrset) == 1, 'short-source raw client RRset multiplicity differs')
            result = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
            if rrset.rdtype == A:
                result['address'] = rrset[0].address
            else:
                require(rrset.rdtype == RRSIG and tuple(reply.answer) in peer_pairs and signature_valid(tuple(reply.answer), common, now),
                        'short-source raw client signature or exact peer linkage differs')
                result.update(algorithm=rrset[0].algorithm, covered=to_text(rrset[0].type_covered), independently_valid=True)
            answers.append(result)
        require(answers == report['answers'], 'short-source raw returned RRsets differ')
    for label, reports in (('authority-client', [row['authority']]), ('fallback-client', row['route_controls'])):
        observed = [event for event in events if event['event'] == label]
        require(len(observed) == len(reports), 'short-source raw readiness control missing')
        for event, report in zip(observed, reports, strict=True):
            query, reply = packets(event, report)
            require(event['name'] == report['name'] and bool(reply.flags & dns.flags.AA) is report['aa'] and
                    len(reply.answer) == 1 and reply.answer[0][0].address == report['address'] and reply.answer[0].ttl == report['ttl'],
                    'short-source raw readiness control answer differs')
    if row['transport'] in ('dot', 'doh'):
        require(sha(folder / 'cert.der') == row['certificate_sha256'], 'short-source raw TLS certificate differs')
        for prefix, sessions in (('', row['connections']), ('fallback-', row['fallback_connections'])):
            require([event['value'] for event in events if event['event'] == prefix + 'connection'] ==
                    [dict(session, requests=0) for session in sessions], 'short-source raw TLS accept identity differs')
    require([event['value'] for event in events if event['event'] == 'cache-snapshot'] == row['retained'],
            'short-source raw original direct state differs')
    snapshots = folder / 'snapshots.jsonl'
    require(([json.loads(line) for line in snapshots.read_text().splitlines()] if snapshots.exists() else []) ==
            row['fallback_snapshots'] + row['snapshots'], 'short-source raw native cache snapshots differ')
    if role == 'original':
        identity, = [event['value'] for event in events if event['event'] == 'identity']
        require(identity['runtime'] == row['runtime'] and identity['framework'] == row['framework'] and identity['process'] == row['process'] and
                {item['identity'].split(', ', 1)[0]: item['sha256'] for item in identity['assemblies']} == row['loaded_assemblies'] and
                not (folder / 'original.stderr').read_bytes(), 'short-source raw runtime or loaded identity differs')
        ds = dns.dnssec.make_ds(DNS_ROOT, common[DNS_ROOT, DNSKEY][0][0], 'SHA256')
        trust = ET.fromstring((folder / 'bin/root-anchors.xml').read_bytes()).find('KeyDigest')
        require({element.tag: element.text for element in trust} == dict(KeyTag=str(ds.key_tag), Algorithm='15',
                DigestType='2', Digest=ds.digest.hex()), 'short-source per-trial trust anchor differs')
    worker = (folder / 'worker.log').read_text()
    require('Traceback' not in worker and 'Exception in callback' not in worker, 'short-source worker emitted an exception')


def audit_capture(record, root, trial_auditor=audit_trial):
    role, position = record['role'], record['position']
    if role == 'original':
        prefix = 'tools/reference/ResolverValidation/'
        expected = {path.removeprefix(prefix): checksum for path, checksum in record['source_sha256'].items() if path.startswith(prefix)}
        expected.update({'Program.cs': record['runner_overlay_sha256'], 'ResolverSignedEcsScopes.cs': record['observer_sha256']})
        source = root / 'source'
        actual = {path.relative_to(source).as_posix(): sha(path) for path in source.rglob('*') if path.is_file() and
                  not any(part in ('bin', 'obj') for part in path.relative_to(source).parts)}
        require(actual == expected and sha(root / 'bin/ResolverValidation.dll') == record['runner_sha256'],
                'short-source compiled original source or runner differs')
    for row in record['results']:
        name = f"{row['transport']}-v{row['family']}-{int(row['validating'])}-{row['kind']}-{row['repeat']}"
        if role == 'original':
            require(sha(root / name / 'bin/ResolverValidation.dll') == record['runner_sha256'],
                    'short-source per-trial runner differs')
            require((root / name / 'bin/ResolverValidation.dll').samefile(root / 'bin/ResolverValidation.dll'),
                    'short-source immutable runner copies were not shared')
        trial_auditor(row, root / name, role, position)
    return len(record['results'])


def audit(raw_root, folder=FOLDER):
    count = 0
    for role, positions in (('original', ['legacy', *load_spec()['positions']]),
                            ('stock', load_spec()['positions']), ('observer', load_spec()['positions'])):
        for position in positions:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            root = raw_root / (f'short-source-{role}-{position}' if position != 'legacy' else 'short-source-original-legacy-final')
            count += audit_capture(record, root)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'short-source raw trials, parent packets and independent signatures audited.')
