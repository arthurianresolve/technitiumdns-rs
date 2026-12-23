"""Audit source-zero route wire, independent signatures, state and actual setup."""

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

from audit_short_source_ecs import audit_capture, packets, sha
from checked_ecs_routes_fixture import signature_valid
from independent_dnssec import ROOT as DNS_ROOT, ZONES, verify as verify_signature
from replay_resolver_service import require
from source_zero_routes_case import load_spec, workload
from verify_source_zero_routes import FOLDER, POSITIONS, query_wire, validate


def audit_trial(row, folder, role, position):
    require(sha(folder / 'raw.jsonl') == row['raw_capture_sha256'], 'source-zero raw sidecar digest differs')
    spec = workload(load_spec(), row['family'], row['kind'], position == 'legacy')
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    fixture, = [event for event in events if event['event'] == 'fixture-public']
    anchor = bytes.fromhex(fixture['anchor_hex'])
    require(hashlib.sha256(anchor).hexdigest() == row['anchor_sha256'], 'source-zero public anchor binding differs')
    common = {}
    for wire in fixture['records']:
        reply = dns.message.from_wire(bytes.fromhex(wire))
        question, = reply.question
        require(question.rdtype in (DNSKEY, DS) and len(reply.answer) == 2 and reply.answer[1].rdtype == RRSIG and
                (question.name, question.rdtype) not in common, 'source-zero public chain shape or uniqueness differs')
        common[question.name, question.rdtype] = tuple(reply.answer)
    require(set(common) == {(name, DNSKEY) for name in ZONES} | {(name, DS) for name in ZONES[1:]} and
            common[DNS_ROOT, DNSKEY][0][0].key == anchor, 'source-zero public trust material missing')
    now = common[DNS_ROOT, DNSKEY][1][0].inception + 60
    for name in ZONES:
        verify_signature(common[name, DNSKEY], name, common, now)
    for parent, child in zip(ZONES, ZONES[1:]):
        verify_signature(common[child, DS], parent, common, now)
        require(dns.dnssec.make_ds(child, common[child, DNSKEY][0][0], 'SHA256') in common[child, DS][0],
                'source-zero authenticated child key differs')
    peer_pairs = []
    for label, queries, exchanges in (('peer-exchange', row['queries'], row['encrypted_exchanges']),
                                     ('fallback-exchange', row['fallback_queries'], row['fallback_exchanges'])):
        observed = [event for event in events if event['event'] == label]
        require(len(observed) == len(queries), 'source-zero raw upstream work differs')
        leaf_index = 0
        for index, (event, report) in enumerate(zip(observed, queries, strict=True)):
            query, reply = packets(event, report)
            question, = query.question
            subnets = [option for option in query.options if option.otype == dns.edns.ECS]
            subnet = None if not subnets else dict(address=subnets[0].address, source=subnets[0].srclen, scope=subnets[0].scopelen)
            require(len(subnets) <= 1 and subnet == report['ecs'] and question.name.to_text() == report['name'] and
                    to_text(question.rdtype) == report['type'] and bool(query.flags & dns.flags.RD) is report['rd'] and
                    bool(query.flags & dns.flags.CD) is report['cd'] and bool(query.ednsflags & dns.flags.DO) is report['do'] and
                    [dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options] == report['options'] and
                    reply.rcode() == 0 and not reply.authority and not reply.additional,
                    'source-zero raw upstream question, flags, options or sections differ')
            require(event['connection'] is None if row['transport'] == 'udp' else
                    event['connection'] == exchanges[index]['connection'], 'source-zero raw stream attribution differs')
            if label == 'fallback-exchange':
                require(len(reply.answer) == 1 and reply.answer[0].ttl == 0 and
                        reply.answer[0][0].address == spec['fallback']['address'], 'source-zero raw fallback response differs')
            elif question.rdtype == A:
                step = spec['steps'][leaf_index]
                require(reply.answer[0][0].address == step['peer_answer'] and reply.answer[0].ttl == spec['ttl'] and
                        len(reply.options) == 1 and reply.options[0].otype == dns.edns.ECS and
                        (reply.options[0].address, reply.options[0].srclen, reply.options[0].scopelen) ==
                        (step['address'], step['source'], step['peer_scope']), 'source-zero raw fixture answer or scope differs')
                if row['validating']:
                    require(len(reply.answer) == 2 and signature_valid(tuple(reply.answer), common, now),
                            'source-zero raw peer signature failed independent verification')
                else:
                    require(len(reply.answer) == 1, 'source-zero nonvalidating fixture supplied a signature')
                peer_pairs.append(tuple(reply.answer))
                leaf_index += 1
            else:
                require(tuple(reply.answer) == common[question.name, question.rdtype],
                        'source-zero raw served chain differs from authenticated fixture')
    clients = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange']
    require(len(clients) == len(row['replies']), 'source-zero raw client workload missing')
    for index, ((prefix, event), report, step) in enumerate(zip(clients, row['replies'], spec['steps'], strict=True)):
        query, reply = packets(event, report)
        require(event['phase'] == report['phase'] and event['source'] == step['client_bind'] == report['source'] and
                bytes.fromhex(event['query_hex']) == query_wire(spec, step, index, position == 'legacy') and
                reply.rcode() == report['rcode'] and bool(reply.flags & dns.flags.AD) is report['ad'] and
                bool(reply.flags & dns.flags.CD) is report['cd'] and bool(reply.ednsflags & dns.flags.DO) is report['do'] and
                not reply.authority and not reply.additional and
                sum(prior['event'] == 'peer-exchange' for prior in events[:prefix]) == report['peer_queries'],
                'source-zero raw client input, flags, sections or actual prefix work differs')
        subnets = [option for option in reply.options if option.otype == dns.edns.ECS]
        subnet = None if not subnets else dict(address=subnets[0].address, source=subnets[0].srclen, scope=subnets[0].scopelen)
        require(len(subnets) <= 1 and len(subnets) == len(reply.options) and subnet == report['ecs'] and
                tuple(reply.answer) in peer_pairs, 'source-zero raw selected RRset or public ECS differs')
        answers = []
        for rrset in reply.answer:
            require(len(rrset) == 1, 'source-zero raw client RRset multiplicity differs')
            result = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
            if rrset.rdtype == A:
                result['address'] = rrset[0].address
            else:
                require(rrset.rdtype == RRSIG and signature_valid(tuple(reply.answer), common, now),
                        'source-zero raw client signature failed independent verification')
                result.update(algorithm=rrset[0].algorithm, covered=to_text(rrset[0].type_covered), independently_valid=True)
            answers.append(result)
        require(answers == report['answers'], 'source-zero raw client answer differs')
    for label, reports in (('authority-client', [row['authority']]), ('fallback-client', row['route_controls'])):
        observed = [event for event in events if event['event'] == label]
        require(len(observed) == len(reports), 'source-zero raw live control missing')
        for event, report in zip(observed, reports, strict=True):
            query, reply = packets(event, report)
            require(event['name'] == report['name'] == query.question[0].name.to_text() and
                    bool(reply.flags & dns.flags.AA) is report['aa'] and len(reply.answer) == 1 and
                    reply.answer[0][0].address == report['address'] and reply.answer[0].ttl == report['ttl'],
                    'source-zero raw live control differs')
    if row['transport'] in ('dot', 'doh'):
        require(sha(folder / 'cert.der') == row['certificate_sha256'], 'source-zero raw TLS certificate differs')
        for prefix, sessions in (('', row['connections']), ('fallback-', row['fallback_connections'])):
            require([event['value'] for event in events if event['event'] == prefix + 'connection'] ==
                    [dict(session, requests=0) for session in sessions], 'source-zero raw TLS accept identity differs')
    require([event['value'] for event in events if event['event'] == 'cache-snapshot'] == row['retained'],
            'source-zero raw original direct state differs')
    snapshots = folder / 'snapshots.jsonl'
    require(([json.loads(line) for line in snapshots.read_text().splitlines()] if snapshots.exists() else []) ==
            row['fallback_snapshots'] + row['snapshots'], 'source-zero raw native cache snapshots differ')
    if role == 'original':
        identity, = [event['value'] for event in events if event['event'] == 'identity']
        require(identity['runtime'] == row['runtime'] and identity['framework'] == row['framework'] and identity['process'] == row['process'] and
                {item['identity'].split(', ', 1)[0]: item['sha256'] for item in identity['assemblies']} == row['loaded_assemblies'] and
                not (folder / 'original.stderr').read_bytes(), 'source-zero raw original loaded identity differs')
        ds = dns.dnssec.make_ds(DNS_ROOT, common[DNS_ROOT, DNSKEY][0][0], 'SHA256')
        trust = ET.fromstring((folder / 'bin/root-anchors.xml').read_bytes()).find('KeyDigest')
        require({element.tag: element.text for element in trust} == dict(KeyTag=str(ds.key_tag), Algorithm='15',
                DigestType='2', Digest=ds.digest.hex()), 'source-zero actual original root trust differs')
        config = json.loads((folder / 'inputs.json').read_bytes())
        peer = ('https://peer.lab.example.com:8854/dns-query (127.0.0.11:8854)' if row['transport'] == 'doh' else
                'peer.lab.example.com:8854 (127.0.0.11:8854)' if row['transport'] == 'dot' else '127.0.0.11:8854')
        require(config['max_source'] == spec['clients'][str(row['family'])]['maximum'] and config['ecs_family'] == row['family'] and
                config['name'] == spec['name'][:-1] and config['zone'] == spec['zone'][:-1] and config['peer'] == peer and
                config['transport'] == {'udp': 'udp', 'tcp': 'tcp', 'dot': 'tls', 'doh': 'https'}[row['transport']] and
                config['trials'][0]['validation'] is row['validating'], 'source-zero actual original settings differ')
    else:
        config = json.loads((folder / 'resolver.json').read_bytes())
        require(len(config['views']) == 1 and config['views'][0]['clients'] == ('0.0.0.0/0' if row['family'] == 4 else '::/0') and
                config['limits'] == {f"max_ecs_v{row['family']}": spec['clients'][str(row['family'])]['maximum']},
                'source-zero actual native view or cap differs')
        view = config['views'][0]
        target = view['default'] if position == 'default' else view['rules'][0]['target'] if position == 'conditional' else view['forwarders'][0]['target']
        require(target['ecs'] is True and target['validate'] is row['validating'] and target['fixture_key'] == list(anchor) and
                target['address'] == '127.0.0.11:8854' and
                target['mode'] == {'udp': 'udp', 'tcp': 'tcp', 'dot': 'tls', 'doh': 'https'}[row['transport']],
                'source-zero actual native target, validation or trust differs')
        require(target.get('tls_name') == (spec['tls_name'] if row['transport'] in ('dot', 'doh') else None),
                'source-zero actual TLS target name differs')
        if position != 'default':
            require(view['default']['address'] == '127.0.0.12:8854' and view['default']['validate'] is False,
                    'source-zero actual default fallback differs')
            if position == 'conditional':
                require(view['rules'][0]['domains'] == [spec['zone'][:-1]], 'source-zero actual conditional domain differs')
            else:
                require(view['forwarders'][0]['name'] == 'blue' and
                        view['rules'][0]['domains'] == [spec['zone'][:-1], 'rule-control.test'] and
                        view['rules'][0]['target'] == view['default'], 'source-zero actual named binding or competing rule differs')
    worker = (folder / 'worker.log').read_text()
    require('Traceback' not in worker and 'Exception in callback' not in worker, 'source-zero worker emitted an exception')


def audit(raw_root, folder=FOLDER):
    count = 0
    for role, positions in (('original', ['legacy', *POSITIONS]), ('stock', POSITIONS), ('observer', POSITIONS)):
        for position in positions:
            record = json.loads((folder / f'{role}-{position}.json').read_bytes())
            validate(record, role, position)
            count += audit_capture(record, raw_root / f'sourcezero-{role}-{position}', audit_trial)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'source-zero route trials independently audited.')
