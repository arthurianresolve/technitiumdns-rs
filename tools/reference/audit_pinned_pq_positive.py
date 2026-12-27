"""Audit positive DNSSEC interoperability against independent fixture libraries."""

import argparse
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

import dns.dnssec
import dns.flags
import dns.message
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

from capture_pinned_pq_positive import observed
from independent_positive_dnssec import MtlVerifier, verify_fixture
from pinned_pq_positive_case import ROOT, load_spec
from replay_resolver_service import require
from verify_pinned_pq_positive import FOLDER, rust_reports, validate


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_trial(row, folder, role, library):
    require(sha(folder / 'raw.jsonl') == row['raw_capture_sha256'], 'positive raw sidecar digest differs')
    events = [json.loads(line) for line in (folder / 'raw.jsonl').read_text().splitlines()]
    fixtures = [dns.message.from_wire(bytes.fromhex(event['response_hex'])) for event in events if event['event'] == 'fixture-control']
    require(len(fixtures) == 8 and {(reply.question[0].name.to_text(), reply.question[0].rdtype) for reply in fixtures} ==
        {(load_spec()['name'], A), *[(name, DNSKEY) for name in ('.', 'com.', 'example.com.', load_spec()['name'])],
         *[(name, DS) for name in ('com.', 'example.com.', load_spec()['name'])]}, 'positive raw fixture controls missing')
    root = (folder / 'peer/key').read_bytes()
    require(hashlib.sha256(root).hexdigest() == row['root_key_sha256'], 'positive fixture public root differs')
    now = max(signature.inception for reply in fixtures for rrset in reply.answer if rrset.rdtype == RRSIG for signature in rrset) + 60
    require(verify_fixture(fixtures, root, library, now=now) == row['fixture_verified'], 'positive independent fixture audit differs')
    for reply in fixtures:
        expected = [dict(code=0, text='')] if reply.question[0].rdtype == A else []
        require([dict(code=int(option.code), text=option.text or '') for option in reply.options] == expected,
                'positive fixture-supplied diagnostic changed')
    peers = [event for event in events if event['event'] == 'peer-exchange']
    require(len(peers) == len(row['queries']) > 0, 'positive raw peer observation missing')
    fixture_answers = {(reply.question[0].name.to_text(), reply.question[0].rdtype): reply.answer for reply in fixtures}
    for event, report in zip(peers, row['queries'], strict=True):
        wire, response = bytes.fromhex(event['query_hex']), bytes.fromhex(event['response_hex'])
        query, reply = dns.message.from_wire(wire), dns.message.from_wire(response)
        question, = query.question
        require(query.is_response(reply) and hashlib.sha256(wire).hexdigest() == report['query_sha256'] and
                hashlib.sha256(response).hexdigest() == report['reply_sha256'] and
                (question.name.to_text(), to_text(question.rdtype)) == (report['name'], report['type']) and
                bool(reply.flags & dns.flags.TC) is report['truncated'] and len(response) == report['bytes'] and
                bool(query.flags & dns.flags.CD) is report['cd'] and bool(query.ednsflags & dns.flags.DO) is report['do'],
                'positive raw peer input, response or truncation differs')
        if report['truncated']:
            require(report['transport'] == 'udp' and not reply.answer, 'positive truncated peer response contains data')
        else:
            require(reply.answer == fixture_answers[question.name.to_text(), question.rdtype],
                    'positive peer data differs from independently verified fixture')
    clients = [(index, event) for index, event in enumerate(events) if event['event'] == 'client-exchange']
    require(len(clients) == len(row['replies']), 'positive raw client phase missing')
    class Count:
        rows = []
    for (index, event), report in zip(clients, row['replies'], strict=True):
        query = dns.message.from_wire(bytes.fromhex(event['query_hex']))
        wire = bytes.fromhex(event['response_hex'])
        Count.rows = [None] * sum(prior['event'] == 'peer-exchange' for prior in events[:index])
        require(observed(query, wire, event['phase'], Count) == report, 'positive raw typed client result differs')
        reply = dns.message.from_wire(wire)
        require(not reply.authority and not reply.additional and reply.answer == fixture_answers[load_spec()['name'], A],
                'positive client RRset or retained signatures differ from verified fixture')
        require(all(55 <= rrset.ttl <= 60 for rrset in reply.answer), 'positive client TTL differs beyond the observation window')
    control, = [event for event in events if event['event'] == 'authority-control']
    require(hashlib.sha256(bytes.fromhex(control['query_hex'])).hexdigest() == row['authority']['query_sha256'] and
            hashlib.sha256(bytes.fromhex(control['response_hex'])).hexdigest() == row['authority']['reply_sha256'],
            'positive raw authority control differs')
    if role == 'original':
        require([event['value'] for event in events if event['event'] == 'identity'] == [row['original_identity']] and
                [event['value'] for event in events if event['event'] == 'cache-snapshot'] == row['retained'],
                'positive raw original identity or direct state differs')
        trust = ET.fromstring((folder / 'bin/root-anchors.xml').read_bytes()).find('KeyDigest')
        root_records = next(reply.answer[0] for reply in fixtures if reply.question[0].name == dns.name.root)
        ds = dns.dnssec.make_ds(dns.name.root, root_records[0], 'SHA256')
        require({element.tag: element.text for element in trust} == dict(KeyTag=str(ds.key_tag), Algorithm='15', DigestType='2', Digest=ds.digest.hex()),
                'positive per-process original root trust differs')
    snapshots = folder / 'snapshots.jsonl'
    require(([json.loads(line) for line in snapshots.read_text().splitlines()] if snapshots.exists() else []) == row['snapshots'],
            'positive raw native snapshots differ')
    require(not (folder / 'server.stderr').read_bytes() and not (folder / 'peer.stderr').read_bytes(),
            'positive raw server or fixture emitted diagnostics')


def audit(raw_root, library_path, folder=FOLDER):
    require(sha(library_path) == load_spec()['ldns_library_sha256'], 'positive independent LDNS binary differs')
    library = MtlVerifier(library_path)
    rust = rust_reports(folder, require_current=True)
    count = 0
    for role in ('original', 'stock', 'observer'):
        record = json.loads((folder / 'original.json').read_bytes()) if role == 'original' else rust[role]
        validate(record, role)
        capture = raw_root / f'pinned-pq-{role}'
        if role == 'original':
            require(sha(capture / 'bin/ResolverValidation.dll') == record['runner_sha256'], 'positive raw original runner differs')
            prefix = 'tools/reference/ResolverValidation/'
            expected = {path.removeprefix(prefix): value for path, value in record['source_sha256'].items() if path.startswith(prefix)}
            expected.update({'Program.cs': record['runner_overlay_sha256'], 'ResolverSignedEcsScopes.cs': record['observer_sha256']})
            actual = {path.relative_to(capture / 'source').as_posix(): sha(path) for path in (capture / 'source').rglob('*')
                      if path.is_file() and not any(part in ('bin', 'obj') for part in path.relative_to(capture / 'source').parts)}
            require(actual == expected, 'positive compiled original source does not match the recorded overlay')
        for row in record['results']:
            trial = capture / f'{row["scenario"]}-{row["repeat"]}'
            if role == 'original':
                require(sha(trial / 'bin/ResolverValidation.dll') == record['runner_sha256'] and
                        (trial / 'bin/ResolverValidation.dll').samefile(capture / 'bin/ResolverValidation.dll'),
                        'positive raw original runner identity or immutable sharing differs')
            audit_trial(row, trial, role, library)
            count += 1
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('raw_root', type=Path)
    parser.add_argument('--ldns-library', type=Path, required=True)
    args = parser.parse_args()
    print(audit(args.raw_root, args.ldns_library), 'positive algorithm trials independently audited.')
