"""Audit retained private raw sidecars; requires the development DNSSEC environment."""

import argparse
import hashlib
import json
from pathlib import Path

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

from checked_ecs_routes_case import load_spec
from checked_ecs_routes_fixture import signature_valid
from independent_dnssec import ROOT as DNS_ROOT, ZONES, verify as verify_signature
from replay_resolver_service import require
from verify_checked_ecs_routes import FOLDER, query_wire, rust_reports, validate


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_trial(row, folder, role):
    spec = load_spec()
    require(sha(folder / 'raw.jsonl') == row['raw_capture_sha256'], 'checked route retained raw digest differs')
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    if row['transport'] in ('dot', 'doh'):
        for prefix, sessions in (('', row['connections']), ('fallback-', row['fallback_connections'])):
            require([event['value'] for event in events if event['event'] == prefix + 'connection'] ==
                    [dict(session, requests=0) for session in sessions],
                    'checked route raw TLS accept identity or session count differs')
    common, leaf_pairs = {}, []
    for label, queries, exchanges in (('peer-exchange', row['queries'], row['encrypted_exchanges']),
                                     ('fallback-exchange', row['fallback_queries'], row['fallback_exchanges'])):
        packets = [event for event in events if event['event'] == label]
        require(len(packets) == len(queries), 'checked route raw peer request count differs')
        for index, (packet, reported) in enumerate(zip(packets, queries, strict=True)):
            query, reply = [dns.message.from_wire(bytes.fromhex(packet[key + '_hex'])) for key in ('query', 'response')]
            question, = query.question
            require(query.is_response(reply) and all(hashlib.sha256(bytes.fromhex(packet[key + '_hex'])).hexdigest() ==
                    reported[digest] for key, digest in (('query', 'query_sha256'), ('response', 'reply_sha256'))),
                    'checked route raw upstream correlation or packet binding differs')
            require(question.name.to_text() == reported['name'] and to_text(question.rdtype) == reported['type'] and
                    bool(query.flags & dns.flags.RD) is reported['rd'] and bool(query.flags & dns.flags.CD) is reported['cd'] and
                    bool(query.ednsflags & dns.flags.DO) is reported['do'] and
                    [dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options] == reported['options'],
                    'checked route raw upstream fields differ')
            if row['transport'] == 'udp':
                require(packet['connection'] is None, 'checked route raw UDP substituted stream attribution')
            else:
                require(packet['connection'] == exchanges[index]['connection'], 'checked route raw stream binding differs')
            if label == 'fallback-exchange':
                require(len(reply.answer) == 1 and reply.answer[0][0].address == spec['fallback']['address'] and
                        reply.answer[0].ttl == 0, 'checked route raw fallback answer differs')
                continue
            require(len(reply.answer) == 2 and reply.answer[1].rdtype == RRSIG,
                    'checked route raw signed peer response shape differs')
            if question.rdtype == A:
                require(len(reply.options) == 2 and reply.options[1].otype == dns.edns.EDE and
                        reply.options[1].to_wire() == b'\0\0', 'checked route raw terminal EDE0 missing')
                leaf_pairs.append(tuple(reply.answer))
            else:
                require(not reply.options, 'checked route raw trust response added EDNS data')
                key = question.name, question.rdtype
                require(key not in common or common[key] == tuple(reply.answer), 'checked route raw trust material changed')
                common[key] = tuple(reply.answer)
    require(set(common) == {(name, DNSKEY) for name in ZONES} | {(name, DS) for name in ZONES[1:]},
            'checked route independent chain material missing')
    root = common[DNS_ROOT, DNSKEY][0][0]
    require(hashlib.sha256(root.key).hexdigest() == row['anchor_sha256'], 'checked route raw anchor differs')
    # Verify using a time inside the archived fixture validity interval, so this audit
    # remains possible after the live capture's one-hour signatures have expired.
    now = common[DNS_ROOT, DNSKEY][1][0].inception + 60
    for zone in ZONES:
        verify_signature(common[zone, DNSKEY], zone, common, now)
    for parent, child in zip(ZONES, ZONES[1:]):
        verify_signature(common[child, DS], parent, common, now)
        require(dns.dnssec.make_ds(child, common[child, DNSKEY][0][0], 'SHA256') in common[child, DS][0],
                'checked route raw authenticated DS does not match the child key')
    for pair in leaf_pairs:
        require(signature_valid(pair, common, now) is row['fixture_leaf_valid'],
                'checked route raw peer signature validity differs')
    clients = [event for event in events if event['event'] == 'client-exchange']
    require(len(clients) == 6, 'checked route raw client schedule missing')
    for index, (packet, reply_row) in enumerate(zip(clients, row['replies'], strict=True)):
        require(bytes.fromhex(packet['query_hex']) == query_wire(spec, row['family'], index) and
                packet['phase'] == reply_row['phase'] and all(hashlib.sha256(bytes.fromhex(packet[key + '_hex'])).hexdigest() ==
                reply_row[digest] for key, digest in (('query', 'query_sha256'), ('response', 'reply_sha256'))),
                'checked route raw client schedule or packet binding differs')
        query, reply = [dns.message.from_wire(bytes.fromhex(packet[key + '_hex'])) for key in ('query', 'response')]
        require(query.is_response(reply) and reply.rcode() == reply_row['rcode'] and
                bool(reply.flags & dns.flags.AD) is reply_row['ad'] and bool(reply.flags & dns.flags.CD) is reply_row['cd'] and
                bool(reply.ednsflags & dns.flags.DO) is reply_row['do'] and not reply.authority and not reply.additional,
                'checked route raw client flags, correlation or sections differ')
        answers = []
        for rrset in reply.answer:
            data = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
            require(len(rrset) == 1, 'checked route raw answer multiplicity differs')
            if rrset.rdtype == A:
                data['address'] = rrset[0].address
            else:
                require(rrset.rdtype == RRSIG and tuple(reply.answer) in leaf_pairs,
                        'checked route client signature did not come from its peer')
                data.update(algorithm=rrset[0].algorithm, covered=to_text(rrset[0].type_covered),
                            independently_valid=signature_valid(tuple(reply.answer), common, now))
            answers.append(data)
        require(answers == reply_row['answers'], 'checked route raw client RRsets differ')
        options = [option for option in reply.options if option.otype == dns.edns.ECS]
        require(len(options) == 1 and dict(address=options[0].address, source=options[0].srclen,
                                         scope=options[0].scopelen) == reply_row['ecs'],
                'checked route raw client ECS differs')
        ede = [dict(code=int.from_bytes(option.to_wire()[:2], 'big'), text=option.to_wire()[2:].decode())
               for option in reply.options if option.otype == dns.edns.EDE]
        require(ede == reply_row['ede'] and len(ede) + 1 == len(reply.options), 'checked route raw client diagnostics differ')
    require([event['value'] for event in events if event['event'] == 'cache-snapshot'] == row['retained'],
            'checked route raw original cache observations differ')
    snapshot_path = folder / 'snapshots.jsonl'
    snapshots = [json.loads(line) for line in snapshot_path.read_text().splitlines()] if snapshot_path.exists() else []
    require(snapshots == row['fallback_snapshots'] + row['snapshots'], 'checked route native cache sidecar differs')
    controls = [event for event in events if event['event'] == 'fallback-client']
    require(len(controls) == len(row['route_controls']), 'checked route raw fallback client control missing')
    for packet, control in zip(controls, row['route_controls'], strict=True):
        require(packet['name'] == control['name'] and all(hashlib.sha256(bytes.fromhex(packet[key + '_hex'])).hexdigest() ==
                control[digest] for key, digest in (('query', 'query_sha256'), ('response', 'reply_sha256'))),
                'checked route raw fallback control binding differs')
    if role == 'original':
        identity, = [event['value'] for event in events if event['event'] == 'identity']
        require(identity['runtime'] == row['runtime'] and identity['framework'] == row['framework'] and
                identity['process'] == row['process'] and
                {item['identity'].split(', ', 1)[0]: item['sha256'] for item in identity['assemblies']} == row['loaded_assemblies'],
                'checked route raw actual runtime or loaded assemblies differ')
        require(not (folder / 'original.stderr').read_bytes(), 'checked route original emitted diagnostics')
    worker = (folder / 'worker.log').read_text()
    require('Traceback' not in worker and 'Exception in callback' not in worker, 'checked route worker emitted an exception')


def audit(raw_root, folder=FOLDER):
    rust = rust_reports(folder, require_current=True)
    count = 0
    for role, positions in (('original', ['legacy', *load_spec()['positions']]),
                            ('stock', load_spec()['positions']), ('observer', load_spec()['positions'])):
        for position in positions:
            record = (json.loads((folder / f'original-{position}.json').read_bytes())
                      if role == 'original' else rust[f'{role}-{position}'])
            validate(record, role, position)
            root = raw_root / f'checked-routes-{role}-{position}'
            if position == 'legacy':
                root = raw_root / 'checked-routes-original-legacy-final'
            if role == 'original':
                prefix = 'tools/reference/ResolverValidation/'
                expected = {path.removeprefix(prefix): checksum for path, checksum in record['source_sha256'].items()
                            if path.startswith(prefix)}
                expected.update({'Program.cs': record['runner_overlay_sha256'],
                                 'ResolverSignedEcsScopes.cs': record['observer_sha256']})
                source = root / 'source'
                actual = {path.relative_to(source).as_posix(): sha(path) for path in source.rglob('*') if path.is_file() and
                          not any(part in ('bin', 'obj') for part in path.relative_to(source).parts)}
                require(actual == expected and sha(root / 'bin/ResolverValidation.dll') == record['runner_sha256'],
                        'checked route compiled reference source or runner differs')
            for row in record['results']:
                name = f"{row['transport']}-v{row['family']}-{row['scenario']}-{row['repeat']}"
                audit_trial(row, root / name, role)
                count += 1
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    args = parser.parse_args()
    print(audit(args.raw_root), 'CD/checked route raw trials and independent signature controls audited.')
