"""Check paired original S07 AXFR and IXFR observations before freezing them."""

import argparse
import copy
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import struct

from compare_policy_lists import require
from compare_update_permission import signed_parts
from policy_report_wire import read_name, record_sections

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s07/zone-transfer-inputs.json'
FROZEN = ROOT / 'evidence/s07/zone-transfer-reference.json'
HARNESS = ROOT / 'tools/reference/ZoneTransfer'
LABELS = ('denied-axfr', 'allowed-axfr', 'equal-ixfr', 'missing-history-ixfr',
          'malformed-ixfr', 'journal-ixfr', 'restart-ixfr')
TYPES = (252, 252, 251, 251, 251, 251, 251)
RCODES = ('Refused', 'NoError', 'NoError', 'NoError', 'FormatError', 'NoError', 'NoError')
WIRE_RCODE = {'NoError': 0, 'FormatError': 1, 'Refused': 5}
AUTH_LABELS = ('unsigned-tsig-required', 'unlisted-signed-key',
               'listed-signed-key', 'zone-deny-with-tsig', 'global-allowlist-bypass')
AUTH_RCODES = ('Refused', 'Refused', 'NoError', 'Refused', 'NoError')
SIGNED_MARKER = '<exact signed wire in signed_runs>'
BASELINE_SHA256 = '989f6e7c77c13f50c7f6049c8b61fe5dea6005fbbfa1ee8e087279d10a25a7bd'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def flip_tsig_mac(packet_hex):
    wire = bytearray.fromhex(packet_hex)
    _, _, additional = record_sections(wire)
    require(len(additional) == 1 and additional[0].kind == 250,
            'signed transfer control has no TSIG')
    _, offset = read_name(wire, additional[0].offset)
    wire[offset + 10] ^= 1
    return wire.hex()


def corrupt_secondary_frame(report):
    report['observation']['secondary']['observations'][1]['frame_sha256'][1] = '0' * 64


def provenance():
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())['provenance']
    assemblies = [row for row in core['assemblies'] if row['identity'].split(',')[0] in
                  ('DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')]
    require(len(assemblies) == 3, 'missing pinned transfer assemblies')
    return dict(runtime=core['runtime'], culture=core['culture'], assemblies=assemblies,
                source=json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json')
                                  .read_bytes())['source'],
                harness_sha256={path.name: sha(path) for path in sorted(HARNESS.iterdir())
                                if path.suffix in ('.cs', '.csproj') and path.is_file()})


def wire_check(observed, index, input):
    query = bytes.fromhex(observed['query_hex'])
    reply = bytes.fromhex(observed['reply_hex'])
    require(len(query) >= 17 and len(reply) >= 17, 'short transfer packet')
    ident = input['first_id'] + index
    qid, qflags, qd, an, ns, ar = struct.unpack_from('!6H', query)
    rid, rflags, rqd, ran, rns, rar = struct.unpack_from('!6H', reply)
    require((qid, qflags, qd, an, ar) == (ident, 0, 1, 0, 0)
            and ns == (1 if index in (2, 3, 5, 6) else 0), 'transfer query header drift')
    require(rid == ident and rflags & 0x8000 and rqd == 1 and
            rflags & 15 == WIRE_RCODE[observed['rcode']] and
            ran == len(observed['answers']) and rns == 0 and rar == 0,
            'transfer response header differs from typed observation')
    for wire, kind in ((query, TYPES[index]), (reply, TYPES[index])):
        name, offset = read_name(wire, 12)
        require(name == input['zone'] and struct.unpack_from('!HH', wire, offset) == (kind, 1),
                'transfer question drift')
    if ns:
        owner, offset = read_name(query, 12)
        owner, offset = read_name(query, offset + 4)
        kind, dns_class, ttl, size = struct.unpack_from('!HHIH', query, offset)
        end = offset + 10 + size
        primary, offset = read_name(query, offset + 10)
        mailbox, offset = read_name(query, offset)
        serial, refresh, retry, expire, minimum = struct.unpack_from('!5I', query, offset)
        expected_serial = input['missing_history_serial'] if index == 3 else input['initial_serial']
        require(owner == input['zone'] and kind == 6 and dns_class == 1 and ttl == 300 and
                primary == 'ns.' + input['zone'] and mailbox == 'hostmaster.' + input['zone'] and
                (serial, refresh, retry, expire, minimum) ==
                (expected_serial, 14400, 3600, 604800, 300) and offset + 20 == end == len(query),
                'transfer IXFR authority SOA drift')


def validate(row, input):
    require(row['case_id'] == input['case'] == 'S07-XFR-001', 'transfer case drift')
    before, changed, restarted = (row[key] for key in ('before', 'after_change', 'after_restart'))
    require(before['serial'] == input['initial_serial'] == 100 and
            before['policy'] == 'Deny' and before['existing'] == [input['initial_address']] and
            before['added'] == [] and changed['policy'] == 'Allow' and
            changed['existing'] == [input['initial_address']] and
            changed['added'] == [input['added_address']] and
            changed['serial'] == 101 and restarted == changed,
            'transfer primary state or restart drift')
    observations = row['observations']
    require(len(observations) == len(LABELS) and
            tuple(item['id'] for item in observations) == LABELS and
            tuple(item['rcode'] for item in observations) == RCODES,
            'transfer case order or response code drift')
    for index, observed in enumerate(observations):
        wire_check(observed, index, input)
    answers = [item['answers'] for item in observations]
    require(not answers[0] and not answers[4], 'denied or malformed transfer returned records')
    require(len(answers[1]) >= 3 and answers[1][0]['type'] == answers[1][-1]['type'] == 'SOA' and
            all(item['type'] != 'A' or item['name'] != input['added'] for item in answers[1]),
            'initial AXFR layout drift')
    require(len(answers[2]) == 1 and answers[2][0]['type'] == 'SOA' and
            answers[2][0]['data'] == answers[1][0]['data'], 'equal-serial IXFR drift')
    require(answers[3] == answers[1], 'missing-history IXFR no longer falls back to AXFR')
    for transfer in answers[5:]:
        require(len(transfer) >= 3 and transfer[0]['type'] == transfer[-1]['type'] == 'SOA' and
                any(item['name'] == input['added'] and item['type'] == 'A' and
                    input['added_address'] in item['data'] for item in transfer),
                'journal IXFR or restart transfer missing committed change')
    require(answers[5] == answers[6], 'IXFR changed after restart')
    baseline = {key: value for key, value in row.items()
                if key not in ('auth_observations', 'after_auth', 'auth_policy', 'custom_soa',
                               'multi_frame', 'secondary')}
    require(hashlib.sha256(json.dumps(baseline, sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest() == BASELINE_SHA256,
            'original seven-case transfer baseline changed')
    validate_auth(row, input)
    validate_custom_soa(row, input)
    validate_multi_frame(row, input)
    validate_secondary(row, input)


def validate_secondary(row, input):
    secondary = row['secondary']
    primary = row['multi_frame']['observation']
    require(input['secondary_server'] != input['server'],
            'secondary and primary share a listener')
    require(input['secondary_upstream_observer'] not in
            (input['secondary_server'], input['server']),
            'secondary observer shares a listener')
    validate_secondary_upstream(secondary['upstream_queries'], input,
                                row['multi_frame']['serial'])
    expected_state = dict(type='Secondary', policy='Allow',
                          serial=row['multi_frame']['serial'],
                          records=input['multi_frame']['records'] + 5,
                          existing=[input['initial_address']],
                          changed=[input['multi_frame']['address']],
                          bulk_last=[input['multi_frame']['address']])
    require(secondary['before'] == secondary['after_restart'] == expected_state,
            'secondary changed or lost its durable zone state')
    observations = secondary['observations']
    require(len(observations) == 2 and
            [item['id'] for item in observations] ==
            ['secondary-axfr', 'secondary-restart-axfr'],
            'downstream transfer case inventory drift')
    query_digest = hashlib.sha256(bytes.fromhex(primary['query_hex'])).hexdigest()
    frame_digests = [hashlib.sha256(bytes.fromhex(frame['reply_hex'])).hexdigest()
                     for frame in primary['frames']]
    counts = [len(frame['answers']) for frame in primary['frames']]
    for observed in observations:
        if 'frames' in observed:
            require(observed['query_hex'] == primary['query_hex'] and
                    observed['frames'] == primary['frames'],
                    'secondary downstream wire or typed records differ from primary')
        else:
            require(set(observed) == {'id', 'query_sha256', 'frame_sha256', 'answer_counts'} and
                    observed['query_sha256'] == query_digest and
                    observed['frame_sha256'] == frame_digests and
                    observed['answer_counts'] == counts,
                    'secondary downstream digest differs from primary')
    validate_secondary_update(secondary['update'], input, expected_state)


def validate_secondary_upstream(queries, input, serial):
    require(len(queries) == 5, 'secondary upstream request count drift')
    for index, (packet, kind) in enumerate(zip(queries, (6, 6, 252, 6, 251), strict=True)):
        wire = bytes.fromhex(packet)
        require(len(wire) >= 12 and struct.unpack_from('!6H', wire)[1:] ==
                (0, 1, 0, 1 if index == 4 else 0, 1),
                'secondary upstream request header drift')
        name, end = read_name(wire, 12)
        require(name == input['zone'] and struct.unpack_from('!HH', wire, end) == (kind, 1),
                'secondary upstream question drift')
        answers, authority, additional = record_sections(wire)
        require(not answers and len(authority) == (1 if index == 4 else 0) and
                len(additional) == 1 and additional[0].owner == '' and
                additional[0].kind == 41 and additional[0].dns_class == 1232 and
                additional[0].ttl == 0 and
                additional[0].data == (b'' if index == 0 else b'\x00\x09\x00\x00'),
                'secondary upstream sections or OPT drift')
        if index == 4:
            soa = input['custom_soa']
            record = authority[0]
            primary, end = read_name(wire, record.offset)
            mailbox, end = read_name(wire, end)
            require(record.owner == input['zone'] and record.kind == 6 and
                    record.dns_class == 1 and record.ttl == soa['ttl'] and
                    end + 20 == record.offset + len(record.data) and
                    primary == soa['primary'] and mailbox == soa['mailbox'] and
                    struct.unpack_from('!5I', wire, end) ==
                    (serial, soa['refresh'], soa['retry'], soa['expire'], soa['minimum']),
                    'secondary upstream IXFR authority SOA drift')


def validate_secondary_update(update, input, previous):
    old_serial = previous['serial']
    new_serial = old_serial + 1
    changed = input['secondary_update']
    expected_state = dict(previous, serial=new_serial, changed=[changed['address']])
    require(update['after_refresh'] == update['after_restart'] == expected_state,
            'secondary refresh or restart lost the changed record')
    soa = input['custom_soa']
    soa_data = lambda serial: (f"{soa['primary']}. {soa['mailbox']}. {serial} "
                               f"{soa['refresh']} {soa['retry']} {soa['expire']} {soa['minimum']}")
    expected_answers = [
        dict(name=input['zone'], type='SOA', ttl=soa['ttl'], data=soa_data(new_serial)),
        dict(name=input['zone'], type='SOA', ttl=soa['ttl'], data=soa_data(old_serial)),
        dict(name=changed['name'], type='A', ttl=60, data=input['multi_frame']['address']),
        dict(name=input['zone'], type='SOA', ttl=soa['ttl'], data=soa_data(new_serial)),
        dict(name=changed['name'], type='A', ttl=60, data=changed['address']),
        dict(name=input['zone'], type='SOA', ttl=soa['ttl'], data=soa_data(new_serial)),
    ]
    keys = ('primary_delta', 'downstream_delta', 'restart_downstream_delta')
    labels = ('primary-updated-ixfr', 'secondary-updated-ixfr',
              'secondary-update-restart-ixfr')
    expected_query = expected_reply = None
    for key, label in zip(keys, labels, strict=True):
        observed = update[key]
        require(observed['id'] == label and observed['rcode'] == 'NoError' and
                observed['answers'] == expected_answers,
                'updated IXFR typed answer or case drift')
        query = bytes.fromhex(observed['query_hex'])
        reply = bytes.fromhex(observed['reply_hex'])
        ident = input['first_id'] + 14
        require(len(query) >= 12 and len(reply) >= 12, 'short updated IXFR packet')
        require(struct.unpack_from('!6H', query) == (ident, 0, 1, 0, 1, 0) and
                struct.unpack_from('!6H', reply) == (ident, 0x8400, 1, 6, 0, 0),
                'updated IXFR header drift')
        for wire in (query, reply):
            name, end = read_name(wire, 12)
            require(name == input['zone'] and struct.unpack_from('!HH', wire, end) == (251, 1),
                    'updated IXFR question drift')
        q_answers, q_authority, q_additional = record_sections(query)
        answers, authority, additional = record_sections(reply)
        require(not q_answers and len(q_authority) == 1 and not q_additional and
                len(answers) == 6 and not authority and not additional and
                [record.kind for record in answers] == [6, 6, 1, 6, 1, 6],
                'updated IXFR wire record layout drift')
        for source, record, serial in ((query, q_authority[0], old_serial),
                                       (reply, answers[0], new_serial),
                                       (reply, answers[1], old_serial),
                                       (reply, answers[3], new_serial),
                                       (reply, answers[5], new_serial)):
            primary, end = read_name(source, record.offset)
            mailbox, end = read_name(source, end)
            require(record.owner == input['zone'] and record.dns_class == 1 and
                    record.ttl == (300 if source is query else soa['ttl']) and
                    end + 20 == record.offset + len(record.data) and
                    primary == (f"ns.{input['zone']}" if source is query else soa['primary']) and
                    mailbox == (f"hostmaster.{input['zone']}" if source is query else soa['mailbox']) and
                    struct.unpack_from('!5I', source, end) ==
                    ((serial, 14400, 3600, 604800, 300) if source is query else
                     (serial, soa['refresh'], soa['retry'], soa['expire'], soa['minimum'])),
                    'updated IXFR SOA wire fields drift')
        for record, address in ((answers[2], input['multi_frame']['address']),
                                (answers[4], changed['address'])):
            require(record.owner == changed['name'] and record.dns_class == 1 and
                    record.ttl == 60 and str(ipaddress.IPv4Address(record.data)) == address,
                    'updated IXFR old or new address drift')
        if expected_query is None:
            expected_query, expected_reply = query, reply
        else:
            require(query == expected_query and reply == expected_reply,
                    'secondary IXFR differs from primary or after restart')


def validate_multi_frame(row, input):
    multi = row['multi_frame']
    setting = input['multi_frame']
    count = setting['records']
    require(count == multi['added_records'] == 400 and
            multi['serial'] == input['custom_soa']['serial'] + count,
            'large transfer input or serial drift')
    observed = multi['observation']
    frames = observed['frames']
    ident = input['first_id'] + 14
    require(observed['id'] == 'multi-frame-axfr' and 2 <= len(frames) <= 32,
            'large transfer did not span multiple bounded frames')
    query = bytes.fromhex(observed['query_hex'])
    require(struct.unpack_from('!6H', query) == (ident, 0, 1, 0, 0, 0),
            'large transfer query header drift')
    name, end = read_name(query, 12)
    require(name == input['zone'] and end + 4 == len(query) and
            struct.unpack_from('!HH', query, end) == (252, 1),
            'large transfer query question drift')
    records = []
    typed = []
    for index, frame in enumerate(frames):
        wire = bytes.fromhex(frame['reply_hex'])
        require(12 <= len(wire) <= 65535, 'large transfer frame size drift')
        rid, flags, questions, answers, authority, additional = struct.unpack_from('!6H', wire)
        require(rid == ident and flags & 0x8000 and not flags & 0x0200 and
                flags & 15 == 0 and questions == (1 if index == 0 else 0) and
                answers == len(frame['answers']) > 0 and authority == additional == 0,
                'large transfer frame header drift')
        if questions:
            name, end = read_name(wire, 12)
            require(name == input['zone'] and struct.unpack_from('!HH', wire, end) == (252, 1),
                    'large transfer response question drift')
        answer, _, _ = record_sections(wire)
        require(len(answer) == answers, 'large transfer answer count drift')
        records.extend((wire, record) for record in answer)
        typed.extend(frame['answers'])
    require(len(records) == count + 5 and
            [record.kind for _, record in records[:2]] == [6, 2] and
            [record.kind for _, record in records[-1:]] == [6] and
            all(record.kind == 1 for _, record in records[2:-1]),
            'large transfer record sequence drift')
    soa = input['custom_soa']
    presentation = (f"{soa['primary']}. {soa['mailbox']}. {multi['serial']} "
                    f"{soa['refresh']} {soa['retry']} {soa['expire']} {soa['minimum']}")
    require(typed[0] == typed[-1] and typed[0] ==
            dict(name=input['zone'], type='SOA', ttl=soa['ttl'], data=presentation),
            'large transfer typed SOA drift')
    for wire, record in (records[0], records[-1]):
        primary, end = read_name(wire, record.offset)
        mailbox, end = read_name(wire, end)
        require(record.owner == input['zone'] and record.dns_class == 1 and
                record.ttl == soa['ttl'] and
                end + 20 == record.offset + len(record.data) and
                primary == soa['primary'] and mailbox == soa['mailbox'] and
                struct.unpack_from('!5I', wire, end) ==
                (multi['serial'], soa['refresh'], soa['retry'], soa['expire'], soa['minimum']),
                'large transfer opening or closing SOA drift')
    wire, ns = records[1]
    target, end = read_name(wire, ns.offset)
    require(ns.owner == input['zone'] and ns.dns_class == 1 and ns.ttl == 14400 and
            target == 'ns.' + input['zone'] and end == ns.offset + len(ns.data) and
            typed[1] == dict(name=input['zone'], type='NS', ttl=14400,
                             data='ns.' + input['zone'] + '.'),
            'large transfer apex NS drift')
    addresses = {(record.owner, str(ipaddress.IPv4Address(record.data)))
                 for _, record in records[2:-1]}
    expected = {(input['existing'], input['initial_address']),
                (input['added'], input['added_address'])}
    expected.update((f"{setting['prefix']}{index:04d}.{input['zone']}", setting['address'])
                    for index in range(count))
    require(len(addresses) == count + 2 and addresses == expected and
            all(record.dns_class == 1 and record.ttl == 60
                for _, record in records[2:-1]),
            'large transfer address set drift')
    require(all(item['name'] == record.owner and item['ttl'] == record.ttl and
                item['type'] == {1: 'A', 2: 'NS', 6: 'SOA'}[record.kind]
                for item, (_, record) in zip(typed, records, strict=True)) and
            all(item['data'] == str(ipaddress.IPv4Address(record.data))
                for item, (_, record) in zip(typed[2:-1], records[2:-1], strict=True)),
            'large transfer typed output differs from wire')


def validate_custom_soa(row, input):
    custom = row['custom_soa']
    expected = input['custom_soa']
    require(expected['mailbox'].endswith('.' + input['zone']),
            'custom SOA mailbox is outside the synthetic zone')
    field_values = dict(expected, mailbox=expected['mailbox'].replace('.', '@', 1))
    require(custom['fields_before'] == field_values and
            custom['fields_after_restart'] == field_values,
            'custom SOA fields changed before or after restart')
    before = custom['before']
    require(before['serial'] == expected['serial'] and before['policy'] == 'Allow' and
            before['existing'] == [input['initial_address']] and
            before['added'] == [input['added_address']] and
            custom['after_restart'] == before, 'custom SOA state or journal changed after restart')
    observations = custom['observations']
    require(len(observations) == 2 and
            [item['id'] for item in observations] ==
            ['custom-soa-axfr', 'custom-soa-restart-axfr'] and
            all(item['rcode'] == 'NoError' for item in observations),
            'custom SOA transfer sequence drift')
    for index, observed in enumerate(observations):
        query = bytes.fromhex(observed['query_hex'])
        reply = bytes.fromhex(observed['reply_hex'])
        ident = input['first_id'] + 12 + index
        require(len(query) >= 17 and len(reply) >= 17, 'short custom SOA transfer packet')
        require(struct.unpack_from('!6H', query) == (ident, 0, 1, 0, 0, 0) and
                struct.unpack_from('!H', reply)[0] == ident and
                struct.unpack_from('!H', reply, 6)[0] == len(observed['answers']) and
                (reply[3] & 15) == 0, 'custom SOA transfer header drift')
        for question_index, wire in enumerate((query, reply)):
            name, offset = read_name(wire, 12)
            require(name == input['zone'] and offset + 4 <= len(wire) and
                    struct.unpack_from('!HH', wire, offset) == (252, 1),
                    'custom SOA transfer question drift')
            if question_index == 0:
                require(len(query) == offset + 4,
                        'custom SOA transfer query has extra records')
        answer, authority, additional = record_sections(reply)
        require(len(answer) == 5 and not authority and not additional and
                [record.kind for record in answer] == [6, 2, 1, 1, 6] and
                all(record.owner == input['zone'] and record.dns_class == 1
                    for record in (answer[0], answer[-1])),
                'custom SOA AXFR layout drift')
        for record in (answer[0], answer[-1]):
            primary, end = read_name(reply, record.offset)
            mailbox, end = read_name(reply, end)
            require(end + 20 == record.offset + len(record.data),
                    'custom SOA transfer data length drift')
            values = struct.unpack_from('!5I', reply, end)
            require(primary == expected['primary'] and mailbox == expected['mailbox'] and
                    values == tuple(expected[key] for key in
                                    ('serial', 'refresh', 'retry', 'expire', 'minimum')) and
                    record.ttl == expected['ttl'],
                    'custom SOA transfer wire fields drift')
        presentation = (f"{expected['primary']}. {expected['mailbox']}. "
                        f"{expected['serial']} {expected['refresh']} {expected['retry']} "
                        f"{expected['expire']} {expected['minimum']}")
        require(observed['answers'][0] == observed['answers'][-1] and
                observed['answers'][0]['ttl'] == expected['ttl'] and
                observed['answers'][0]['data'] == presentation,
                'custom SOA typed transfer fields drift')
    require(observations[0]['answers'] == observations[1]['answers'] and
            observations[0]['reply_hex'][4:] == observations[1]['reply_hex'][4:],
            'custom SOA transfer changed after restart')


def validate_auth(row, input):
    auth = row['auth_observations']
    require(len(auth) == len(AUTH_LABELS) and
            tuple(item['id'] for item in auth) == AUTH_LABELS and
            tuple(item['rcode'] for item in auth) == AUTH_RCODES,
            'transfer authentication case or RCODE drift')
    state = row['after_auth']
    previous = row['after_restart']
    require(state == dict(previous, policy='Deny') and
            row['auth_policy'] == dict(allowed_keys=[input['listed_key']],
                                       global_networks=[input['global_allow_network']]),
            'transfer authentication policy changed primary state')
    baseline_query = bytes.fromhex(row['observations'][1]['query_hex'])[2:]
    refused_reply = bytes.fromhex(row['observations'][0]['reply_hex'])[2:]
    for index in (0, 3, 4):
        observed = auth[index]
        query = bytes.fromhex(observed['query_hex'])
        reply = bytes.fromhex(observed['reply_hex'])
        require(struct.unpack_from('!H', query)[0] == input['first_id'] + 7 + index and
                struct.unpack_from('!H', reply)[0] == input['first_id'] + 7 + index and
                query[2:] == baseline_query and
                len(observed['answers']) == struct.unpack_from('!H', reply, 6)[0] and
                reply[3] & 15 == WIRE_RCODE[observed['rcode']],
                'unsigned transfer authentication packet drift')
    require(all(not auth[index]['answers'] and auth[index]['reply_hex'][4:] == refused_reply.hex()
                for index in (0, 3)),
            'unsigned TSIG-required or denied-zone transfer was not refused')
    require(len(auth[4]['answers']) == 5 and
            auth[4]['answers'][0]['type'] == auth[4]['answers'][-1]['type'] == 'SOA' and
            any(item['name'] == input['added'] and item['type'] == 'A'
                for item in auth[4]['answers']), 'global allow-list did not bypass zone policy')
    for index, key_name, material in (
        (1, input['other_key'], bytes.fromhex(input['other_key_material_hex'])),
        (2, input['listed_key'], bytes.fromhex(input['listed_key_material_hex'])),
    ):
        observed = auth[index]
        ident = input['first_id'] + 7 + index
        query, request_fields, request_time, request_mac, answers, authority = signed_parts(
            bytes.fromhex(observed['query_hex']), key_name, ident)
        require(query[2:] == baseline_query and not answers and not authority and
                hmac.compare_digest(request_mac,
                                    hmac.digest(material, query + request_fields, 'sha256')),
                'signed transfer request MAC or content drift')
        reply, response_fields, response_time, response_mac, answer, authority = signed_parts(
            bytes.fromhex(observed['reply_hex']), key_name, ident)
        target = refused_reply if index == 1 else bytes.fromhex(auth[4]['reply_hex'])[2:]
        require(reply[2:] == target and not authority and len(answer) == len(observed['answers']) and
                abs(response_time - request_time) <= 300 and
                hmac.compare_digest(response_mac, hmac.digest(material,
                    struct.pack('!H', len(request_mac)) + request_mac + reply + response_fields,
                    'sha256')), 'signed transfer response MAC or content drift')
    require(not auth[1]['answers'] and auth[2]['answers'] == auth[4]['answers'],
            'signed transfer authorization did not select the expected records')


def paired(directory):
    input = json.loads(INPUT.read_bytes())
    expected = provenance()
    rows = []
    pids = []
    namespaces = []
    signed_runs = []
    upstream_runs = []
    for label in ('a', 'b'):
        lines = (directory / f'reference-{label}.jsonl').read_text().splitlines()
        require(len(lines) == 1, 'one transfer result required per process')
        row = json.loads(lines[0])
        pids.append(row.pop('process'))
        namespaces.append(row.pop('network_namespace'))
        require(row['runtime'] == expected['runtime'] and row['culture'] == expected['culture'] and
                row['assemblies'] == expected['assemblies'], 'transfer assembly or runtime drift')
        validate(row, input)
        packets = []
        for index in (1, 2):
            signed = row['auth_observations'][index]
            packets.append(dict(id=signed['id'], query_hex=signed['query_hex'],
                                reply_hex=signed['reply_hex']))
            signed['query_hex'] = signed['reply_hex'] = SIGNED_MARKER
        for observed in row['secondary']['observations']:
            observed['query_sha256'] = hashlib.sha256(
                bytes.fromhex(observed.pop('query_hex'))).hexdigest()
            frames = observed.pop('frames')
            observed['frame_sha256'] = [hashlib.sha256(
                bytes.fromhex(frame['reply_hex'])).hexdigest() for frame in frames]
            observed['answer_counts'] = [len(frame['answers']) for frame in frames]
        upstream = row['secondary']['upstream_queries']
        upstream_runs.append(dict(process=pids[-1], ids=[int(packet[:4], 16)
                            for packet in upstream], sha256=[hashlib.sha256(bytes.fromhex(packet))
                            .hexdigest() for packet in upstream]))
        row['secondary']['upstream_queries'] = ['0000' + packet[4:]
                                                for packet in upstream]
        signed_runs.append(dict(process=pids[-1], packets=packets))
        rows.append(row)
    require(all(type(pid) is int and pid > 0 for pid in pids) and
            len(set(pids)) == 2, 'transfer processes are not independent')
    require(len(set(namespaces)) == 2 and all(
        isinstance(ns, str) and re.fullmatch(r'net:\[\d+\]', ns) for ns in namespaces),
        'transfer network namespaces are not independent')
    require(any(a['query_hex'] != b['query_hex'] for a, b in zip(
        signed_runs[0]['packets'], signed_runs[1]['packets'], strict=True)),
        'paired signed transfer timestamps did not differ')
    require(rows[0] == rows[1], 'paired transfer observations differ')
    return dict(provenance=expected, input_sha256=sha(INPUT), runs=2,
                processes=pids, network_namespaces=namespaces,
                observation=rows[0], signed_runs=signed_runs,
                upstream_runs=upstream_runs)


def controls(report, input):
    for mutate in (
        lambda r: r['observation']['observations'][0].update(rcode='NoError'),
        lambda r: r['observation']['after_restart'].update(serial=102),
        lambda r: r['observation']['observations'].pop(),
        lambda r: r['observation']['observations'][1].update(reply_hex='00'),
        lambda r: r['observation']['observations'][2].update(query_hex='00'),
        lambda r: r['provenance']['assemblies'][0].update(sha256='0' * 64),
        lambda r: r['observation']['auth_observations'][0].update(rcode='NoError'),
        lambda r: r['observation']['auth_policy'].update(allowed_keys=[]),
        lambda r: r['signed_runs'][0]['packets'][0].update(query_hex='00'),
        lambda r: r['signed_runs'][0]['packets'][0].update(query_hex=flip_tsig_mac(
            r['signed_runs'][0]['packets'][0]['query_hex'])),
        lambda r: r['signed_runs'][1]['packets'][1].update(reply_hex=flip_tsig_mac(
            r['signed_runs'][1]['packets'][1]['reply_hex'])),
        lambda r: r['observation']['auth_observations'][4].update(rcode='Refused'),
        lambda r: r['observation']['custom_soa']['fields_after_restart'].update(minimum=181),
        lambda r: r['observation']['custom_soa']['observations'][0].update(reply_hex='00'),
        lambda r: r['observation']['custom_soa']['observations'][1].update(query_hex='00'),
        lambda r: r['observation']['multi_frame']['observation']['frames'].pop(),
        lambda r: r['observation']['multi_frame']['observation']['frames'][1].update(reply_hex='00'),
        lambda r: r['observation']['multi_frame'].update(added_records=399),
        lambda r: r['observation']['secondary']['before'].update(serial=501),
        lambda r: r['observation']['secondary']['after_restart'].update(records=404),
        corrupt_secondary_frame,
        lambda r: r['observation']['secondary']['update']['after_refresh']
            .update(changed=['192.0.2.20']),
        lambda r: r['observation']['secondary']['update']['after_restart'].update(serial=502),
        lambda r: r['observation']['secondary']['update']['primary_delta']['answers'][2]
            .update(data='192.0.2.21'),
        lambda r: r['observation']['secondary']['update']['downstream_delta']
            .update(reply_hex='00'),
        lambda r: r['observation']['secondary']['update']['restart_downstream_delta']
            .update(query_hex='00'),
        lambda r: r['observation']['secondary']['upstream_queries'].__setitem__(4, '00'),
        lambda r: r['upstream_runs'][0]['ids'].__setitem__(4, 65536),
        lambda r: r['upstream_runs'][1]['sha256'].__setitem__(4, '0' * 64),
    ):
        trial = copy.deepcopy(report)
        mutate(trial)
        try:
            check_report(trial, input)
        except (ValueError, KeyError, AssertionError):
            continue
        raise ValueError('transfer negative control was not rejected')


def check_report(report, input):
    require(report['provenance'] == provenance() and report['input_sha256'] == sha(INPUT) and
            report['runs'] == 2 and len(set(report['processes'])) == 2 and
            len(set(report['network_namespaces'])) == 2 and all(
                isinstance(ns, str) and re.fullmatch(r'net:\[\d+\]', ns)
                for ns in report['network_namespaces']) and
            [run['process'] for run in report['signed_runs']] == report['processes'] and
            [run['process'] for run in report['upstream_runs']] == report['processes'] and
            any(a['query_hex'] != b['query_hex'] for a, b in zip(
                report['signed_runs'][0]['packets'], report['signed_runs'][1]['packets'], strict=True)),
            'transfer frozen provenance drift')
    for run, upstream in zip(report['signed_runs'], report['upstream_runs'], strict=True):
        row = copy.deepcopy(report['observation'])
        require([item['id'] for item in run['packets']] == list(AUTH_LABELS[1:3]),
                'signed transfer packet inventory drift')
        for index, packet in zip((1, 2), run['packets'], strict=True):
            observed = row['auth_observations'][index]
            require(observed['query_hex'] == observed['reply_hex'] == SIGNED_MARKER,
                    'signed transfer wire marker drift')
            observed['query_hex'] = packet['query_hex']
            observed['reply_hex'] = packet['reply_hex']
        normalized = row['secondary']['upstream_queries']
        require(len(normalized) == len(upstream['ids']) == len(upstream['sha256']) == 5 and
                all(type(ident) is int and 0 <= ident <= 65535 for ident in upstream['ids']),
                'secondary upstream request identity inventory drift')
        restored = [f'{ident:04x}' + packet[4:]
                    for ident, packet in zip(upstream['ids'], normalized, strict=True)]
        require(all(packet.startswith('0000') and hashlib.sha256(bytes.fromhex(raw)).hexdigest()
                    == digest for packet, raw, digest in
                    zip(normalized, restored, upstream['sha256'], strict=True)),
                'secondary upstream raw request digest drift')
        row['secondary']['upstream_queries'] = restored
        validate(row, input)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('capture', 'verify'))
    parser.add_argument('path', type=Path, nargs='?')
    args = parser.parse_args()
    if args.action == 'capture':
        require(args.path is not None, 'capture directory required')
        report = paired(args.path)
        output = args.path / 'review.json'
        with output.open('x') as file:
            json.dump(report, file, indent=2)
            file.write('\n')
        controls(report, json.loads(INPUT.read_bytes()))
        print(f'Paired transfer observations and twenty-nine controls passed; review {output}')
    else:
        report = json.loads(FROZEN.read_bytes())
        input = json.loads(INPUT.read_bytes())
        check_report(report, input)
        controls(report, input)
        print('Frozen transfer observation and twenty-nine controls passed')
