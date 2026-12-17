"""Validate paired original S07 UPDATE permission, prerequisite and restart observations."""

import argparse
import copy
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from policy_report_wire import read_name, record_sections

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s07/update-permission-inputs.json'
FROZEN = ROOT / 'evidence/s07/update-permission-reference.json'
HARNESS = ROOT / 'tools/reference/UpdatePermission'
STEPS = (
    ('denied-add', 'Deny', 'none', 'add', 60, 'none', 'none', 'Refused', 'NoError', 5, 100, None),
    ('denied-missing-prerequisite', 'Deny', 'missing-name', 'add', 60, 'none', 'none', 'NxDomain', 'NoError', 5, 100, None),
    ('allowed-missing-prerequisite', 'Allow', 'missing-name', 'add', 60, 'none', 'none', 'NxDomain', 'NoError', 5, 100, None),
    ('allowed-add', 'Allow', 'none', 'add', 60, 'none', 'none', 'NoError', 'NoError', 8, 101, 60),
    ('denied-ttl-only', 'Deny', 'none', 'replace-ttl', 90, 'none', 'none', 'Refused', 'NoError', 8, 101, 60),
    ('allowed-ttl-only', 'Allow', 'none', 'replace-ttl', 90, 'none', 'none', 'NoError', 'NoError', 14, 103, 90),
    ('unsigned-tsig-required', 'Allow', 'none', 'replace-ttl', 90, 'require-tsig', 'none', 'Refused', 'NoError', 14, 103, 90),
    ('unknown-tsig-key', 'Allow', 'none', 'replace-ttl', 90, 'require-tsig', 'unknown-key', 'NotAuth', 'BADKEY', 14, 103, 90),
    ('bad-tsig-mac', 'Allow', 'none', 'replace-ttl', 90, 'require-tsig', 'bad-mac', 'NotAuth', 'BADSIG', 14, 103, 90),
    ('authenticated-unlisted-key', 'Allow', 'none', 'replace-ttl', 120, 'require-tsig', 'other-key', 'Refused', 'NoError', 14, 103, 90),
    ('signed-unlisted-owner', 'Allow', 'none', 'add-unlisted-owner', 120, 'require-tsig', 'valid', 'Refused', 'NoError', 14, 103, 90),
    ('signed-unlisted-type', 'Allow', 'none', 'add-aaaa', 120, 'require-tsig', 'valid', 'Refused', 'NoError', 14, 103, 90),
    ('valid-tsig-ttl-only', 'Allow', 'none', 'replace-ttl', 120, 'require-tsig', 'valid', 'NoError', 'NoError', 20, 105, 120),
)
RCODES = {'NoError': 0, 'NxDomain': 3, 'Refused': 5, 'NotAuth': 9}
TSIG_ERRORS = {'BADKEY': 17, 'BADSIG': 16}
SIGNED_WIRE_MARKER = '<exact signed wire in signed_runs>'
SIGNED_STEPS = ((9, 'authenticated-unlisted-key'), (10, 'signed-unlisted-owner'),
                (11, 'signed-unlisted-type'), (12, 'valid-tsig-ttl-only'))
POST_RESTART_ID = 'signed-after-restart-ttl-only'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provenance():
    core = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())['provenance']
    assemblies = [row for row in core['assemblies'] if row['identity'].split(',')[0] in
                  ('DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')]
    require(len(assemblies) == 3, 'missing pinned UPDATE assemblies')
    return dict(runtime=core['runtime'], culture=core['culture'], assemblies=assemblies,
                source=json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json')
                                  .read_bytes())['source'],
                harness_sha256={path.name: sha(path) for path in sorted(HARNESS.iterdir())
                                if path.suffix in ('.cs', '.csproj', '.json') and path.is_file()})


def name_wire(name):
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'


def child_wire(name, zone):
    suffix = '.' + zone
    require(name.endswith(suffix), 'UPDATE owner outside zone')
    label = name[:-len(suffix)].encode('ascii')
    require(0 < len(label) <= 63 and b'.' not in label, 'unexpected synthetic UPDATE owner')
    return bytes([len(label)]) + label + b'\xc0\x0c'


def invalid_tsig_wire(zone, signature, ident, response=False):
    key = 'unknown-key' if signature == 'unknown-key' else 'fixture-key'
    owner = child_wire(key + '.' + zone, zone)
    mac = b'' if response else bytes(32)
    error = TSIG_ERRORS['BADKEY' if signature == 'unknown-key' else 'BADSIG'] if response else 0
    data = (name_wire('hmac-sha256') + (1_700_000_000).to_bytes(6, 'big') +
            struct.pack('!HH', 300, len(mac)) + mac + struct.pack('!HHH', ident, error, 0))
    return owner + struct.pack('!HHIH', 250, 255, 0, len(data)) + data


def expected_update_wire(input, step, ident):
    zone = input['zone']
    prereq = step['prerequisite'] == 'missing-name'
    operation = step.get('operation', 'add')
    replace = operation == 'replace-ttl'
    signature = step.get('signature', 'none')
    header = struct.pack('!6H', ident, 0x2800, 1, int(prereq), 1 + int(replace),
                         int(signature != 'none'))
    question = name_wire(zone) + struct.pack('!HH', 6, 1)
    prerequisite = (child_wire(input['missing'], zone) + struct.pack('!HHIH', 255, 255, 0, 0)
                    if prereq else b'')
    address = ipaddress.IPv4Address(input['added_address']).packed
    first_owner = len(header) + len(question) + len(prerequisite)
    delete = (child_wire(input['added'], zone) + struct.pack('!HHIH', 1, 254, 0, 4) + address
              if replace else b'')
    if operation == 'add-unlisted-owner':
        owner = child_wire(input['unlisted'], zone)
        address = ipaddress.IPv4Address(input['unlisted_address']).packed
        kind = 1
    elif operation == 'add-aaaa':
        owner = child_wire(input['added'], zone)
        address = ipaddress.IPv6Address(input['added_v6_address']).packed
        kind = 28
    else:
        owner = (struct.pack('!H', 0xC000 | first_owner) if replace
                 else child_wire(input['added'], zone))
        kind = 1
    add = owner + struct.pack('!HHIH', kind, 1, step.get('ttl', 60), len(address)) + address
    tsig = invalid_tsig_wire(zone, signature, ident) if signature in ('unknown-key', 'bad-mac') else b''
    return header + question + prerequisite + delete + add + tsig


def expected_reply_wire(input, ident, rcode, signature):
    zone = input['zone']
    question = name_wire(zone) + struct.pack('!HH', 6, 1)
    header = struct.pack('!6H', ident, 0xa800 | RCODES[rcode], 1, 0, 0,
                         int(signature != 'none'))
    tsig = invalid_tsig_wire(zone, signature, ident, True) if signature in ('unknown-key', 'bad-mac') else b''
    return header + question + tsig


def signed_parts(wire, owner, ident):
    answer, authority, additional = record_sections(wire)
    require(len(additional) == 1, 'signed UPDATE TSIG count drift')
    record = additional[0]
    owner_wire = child_wire(owner, owner.split('.', 1)[1])
    start = record.offset - 10 - len(owner_wire)
    require(start >= 12 and wire[start:record.offset - 10] == owner_wire and
            record.offset + len(record.data) == len(wire) and
            (record.owner, record.kind, record.dns_class, record.ttl) == (owner, 250, 255, 0),
            'signed UPDATE TSIG record drift')
    algorithm, offset = read_name(wire, record.offset)
    require(algorithm == 'hmac-sha256' and
            wire[record.offset:offset] == name_wire('hmac-sha256') and
            offset + 10 <= len(wire), 'signed UPDATE algorithm drift')
    signed_at = int.from_bytes(wire[offset:offset + 6], 'big')
    fudge, mac_size = struct.unpack_from('!HH', wire, offset + 6)
    offset += 10
    require(offset + mac_size + 6 <= len(wire), 'signed UPDATE MAC truncated')
    mac = wire[offset:offset + mac_size]
    original_id, error, other_size = struct.unpack_from('!HHH', wire, offset + mac_size)
    other = wire[offset + mac_size + 6:]
    require(other_size == len(other) and original_id == ident and error == 0 and not other and
            fudge == 300 and mac_size == 32, 'signed UPDATE TSIG fields drift')
    fields = (name_wire(owner) + struct.pack('!HI', 255, 0) + name_wire(algorithm) +
              signed_at.to_bytes(6, 'big') + struct.pack('!HHH', fudge, error, len(other)) + other)
    header = list(struct.unpack_from('!6H', wire))
    require(header[5] == 1, 'signed UPDATE additional count drift')
    header[5] = 0
    unsigned = struct.pack('!6H', *header) + wire[12:start]
    return unsigned, fields, signed_at, mac, answer, authority


def check_authenticated_signed_wire(input, step, observed, ident, rcode):
    key, material = (('other-key', bytes([1]) * 32) if step['signature'] == 'other-key'
                     else ('fixture-key', bytes(32)))
    owner = key + '.' + input['zone']
    query = bytes.fromhex(observed['update_query_hex'])
    reply = bytes.fromhex(observed['update_reply_hex'])
    unsigned_query, request_fields, request_time, request_mac, answers, authority = signed_parts(
        query, owner, ident)
    unsigned_step = {**step, 'signature': 'none'}
    require(unsigned_query == expected_update_wire(input, unsigned_step, ident) and
            not answers and len(authority) == (2 if step['operation'] == 'replace-ttl' else 1),
            'signed UPDATE request wire drift')
    expected_request_mac = hmac.digest(material, unsigned_query + request_fields, 'sha256')
    require(hmac.compare_digest(request_mac, expected_request_mac),
            'signed UPDATE request MAC mismatch')
    unsigned_reply, response_fields, response_time, response_mac, answers, authority = signed_parts(
        reply, owner, ident)
    require(unsigned_reply == expected_reply_wire(input, ident, rcode, 'none') and
            not answers and not authority and abs(response_time - request_time) <= 300,
            'signed UPDATE response wire drift')
    expected_response_mac = hmac.digest(material, struct.pack('!H', len(request_mac)) +
                               request_mac + unsigned_reply + response_fields, 'sha256')
    require(hmac.compare_digest(response_mac, expected_response_mac),
            'signed UPDATE response MAC mismatch')


def check_question(wire, name, kind):
    owner, end = read_name(wire, 12)
    require(owner == name and wire[end:end + 4] == struct.pack('!HH', kind, 1),
            'UPDATE question drift')


def check_snapshot(state, input, policy, serial, history, added_ttl, security_keys):
    require(state['policy'] == policy and state['serial'] == serial, 'UPDATE state policy or serial drift')
    require(state['security_keys'] == security_keys, 'UPDATE security policy keys drift')
    expected_bindings = ([dict(key=security_keys[0], owner=input['added'], types=['A'])]
                         if security_keys else [])
    require(state['security_bindings'] == expected_bindings, 'UPDATE security bindings drift')
    require(state['existing'] == [dict(ttl=60, address=input['existing_address'])],
            'UPDATE existing RRset changed')
    require(state['added'] == ([dict(ttl=added_ttl, address=input['added_address'])]
                               if added_ttl is not None else []),
            'UPDATE added RRset drift')
    require(state['unlisted_a_count'] == state['added_aaaa_count'] == 0,
            'UPDATE unlisted owner or type changed')
    require(len(state['history']) == history, 'UPDATE journal length drift')
    tail = state['history'][-1]
    if added_ttl is not None:
        require(tail == dict(name=input['added'], type='A', ttl=added_ttl,
                             data=input['added_address']), 'UPDATE journal tail drift')
    else:
        require(tail['type'] == 'SOA' and ' 100 ' in tail['data'],
                'UPDATE journal tail drift')


def check_probe(probe, input, ident, added_ttl):
    positive = added_ttl is not None
    require(probe['query_id'] == ident and probe['rcode'] ==
            ('NoError' if positive else 'NxDomain'), 'UPDATE probe typed result drift')
    require(probe['addresses'] == ([input['added_address']] if positive else []),
            'UPDATE probe addresses drift')
    require(probe['ttls'] == ([added_ttl] if positive else []), 'UPDATE probe typed TTL drift')
    wire = bytes.fromhex(probe['response_hex'])
    require(struct.unpack_from('!6H', wire) ==
            (ident, 0x8400 if positive else 0x8403, 1, int(positive),
             int(not positive), 0), 'UPDATE probe header drift')
    check_question(wire, input['added'], 1)
    answer, authority, additional = record_sections(wire)
    require(not additional, 'UPDATE probe unexpected additional record')
    if positive:
        require(not authority and len(answer) == 1 and
                (answer[0].owner, answer[0].kind, answer[0].dns_class, answer[0].ttl,
                 answer[0].data) ==
                (input['added'], 1, 1, added_ttl, ipaddress.IPv4Address(input['added_address']).packed),
                'UPDATE probe positive wire drift')
    else:
        require(not answer and len(authority) == 1 and
                (authority[0].owner, authority[0].kind, authority[0].dns_class,
                 authority[0].ttl) == (input['zone'], 6, 1, 300),
                'UPDATE probe negative wire drift')
        soa = authority[0]
        server, offset = read_name(wire, soa.offset)
        mailbox, offset = read_name(wire, offset)
        require((server, mailbox) == ('ns.' + input['zone'], 'hostmaster.' + input['zone']) and
                offset + 20 == soa.offset + len(soa.data) and
                struct.unpack_from('!5I', wire, offset) == (100, 14400, 3600, 604800, 300),
                'UPDATE probe negative SOA drift')


def check_observation(row, input):
    require(row['case_id'] == input['case'] == 'S07-UPDATE-001', 'UPDATE case drift')
    before = row['before']
    check_snapshot(before, input, 'Deny', 100, 5, None, [])
    require(len(row['observations']) == len(STEPS) == len(input['steps']),
            'UPDATE step count drift')
    previous_history = before['history']
    for index, (observed, step, expected) in enumerate(zip(row['observations'], input['steps'],
                                                            STEPS, strict=True)):
        (label, policy, prerequisite, operation, ttl, security, signature, rcode,
         tsig_error, history, serial, added_ttl) = expected
        expected_step = dict(id=label, policy=policy, prerequisite=prerequisite)
        if operation != 'add':
            expected_step.update(operation=operation, ttl=ttl)
        if security == 'require-tsig':
            expected_step.update(security=security)
        if signature != 'none':
            expected_step.update(signature=signature)
        require(step == expected_step,
                'UPDATE input step drift')
        require((observed['id'], observed['policy'], observed['prerequisite'], observed['operation'],
                 observed['security'], observed['signature'], observed['update_rcode'],
                 observed['tsig_error']) ==
                (label, policy, prerequisite, operation, security, signature, rcode, tsig_error),
                'UPDATE typed reply drift')
        ident = input['first_id'] + index
        if signature in ('valid', 'other-key'):
            check_authenticated_signed_wire(input, step, observed, ident, rcode)
        else:
            require(bytes.fromhex(observed['update_query_hex']) == expected_update_wire(input, step, ident),
                    'UPDATE query wire drift')
            reply = bytes.fromhex(observed['update_reply_hex'])
            require(reply == expected_reply_wire(input, ident, rcode, signature),
                    'UPDATE reply wire drift')
        keys = ['fixture-key.' + input['zone']] if security == 'require-tsig' else []
        check_snapshot(observed['state'], input, policy, serial, history, added_ttl, keys)
        if rcode != 'NoError':
            require(observed['state']['history'] == previous_history,
                    'denied or unmet UPDATE changed journal')
        previous_history = observed['state']['history']
        check_probe(observed['probe'], input, ident + 100, added_ttl)
    for history, first, serials, ttls in (
        (row['observations'][5]['state']['history'], 8, [101, 102, 102, 103], [60, 90]),
        (row['observations'][-1]['state']['history'], 14, [103, 104, 104, 105], [90, 120]),
    ):
        tail = history[first:]
        require([item['type'] for item in tail] == ['SOA', 'A', 'SOA', 'SOA', 'SOA', 'A'] and
                [int(item['data'].split()[2]) for item in tail if item['type'] == 'SOA'] ==
                serials and [item['ttl'] for item in tail if item['type'] == 'A'] == ttls,
                'UPDATE TTL-only journal sequence drift')
    require(row['after_restart'] == row['observations'][-1]['state'],
            'UPDATE restart state drift')
    check_probe(row['restart_probe'], input, input['first_id'] + 100 + len(STEPS), 120)
    step = input['after_restart_step']
    require(step == dict(id=POST_RESTART_ID, policy='Allow', prerequisite='none',
                         operation='replace-ttl', ttl=150, security='require-tsig',
                         signature='valid'), 'post-restart UPDATE input drift')
    observed = row['post_restart_update']
    require((observed['id'], observed['update_rcode'], observed['tsig_error']) ==
            (POST_RESTART_ID, 'NoError', 'NoError'), 'post-restart UPDATE typed reply drift')
    check_authenticated_signed_wire(input, step, observed, input['first_id'] + len(STEPS), 'NoError')
    check_snapshot(observed['state'], input, 'Allow', 107, 26, 150,
                   ['fixture-key.' + input['zone']])
    require(observed['state']['history'][:20] == row['after_restart']['history'],
            'post-restart UPDATE changed earlier journal')
    tail = observed['state']['history'][20:]
    require([item['type'] for item in tail] == ['SOA', 'A', 'SOA', 'SOA', 'SOA', 'A'] and
            [int(item['data'].split()[2]) for item in tail if item['type'] == 'SOA'] ==
            [105, 106, 106, 107] and
            [item['ttl'] for item in tail if item['type'] == 'A'] == [120, 150],
            'post-restart UPDATE journal sequence drift')
    check_probe(observed['probe'], input, input['first_id'] + 101 + len(STEPS), 150)
    require(row['after_second_restart'] == observed['state'],
            'second UPDATE restart state drift')
    check_probe(row['second_restart_probe'], input, input['first_id'] + 102 + len(STEPS), 150)


def read_capture(path):
    rows = path.read_text().splitlines()
    require(len(rows) == 1, 'UPDATE capture must contain one JSON line')
    return json.loads(rows[0])


def paired(directory):
    input = json.loads(INPUT.read_bytes())
    expected = provenance()
    rows = [read_capture(directory / f'reference-{label}.jsonl') for label in ('a', 'b')]
    processes = [row.pop('process') for row in rows]
    require(all(type(pid) is int and pid > 0 for pid in processes) and
            processes[0] != processes[1], 'UPDATE processes not independent')
    for row in rows:
        require(row['runtime'] == expected['runtime'] and row['culture'] == expected['culture'] and
                row['assemblies'] == expected['assemblies'], 'UPDATE loaded assembly drift')
        check_observation(row, input)
    signed_runs = []
    for pid, row in zip(processes, rows, strict=True):
        packets = []
        for index, step_id in SIGNED_STEPS:
            signed = row['observations'][index]
            require(signed['id'] == step_id, 'UPDATE signed step order drift')
            packets.append(dict(step_id=step_id, update_query_hex=signed['update_query_hex'],
                                update_reply_hex=signed['update_reply_hex']))
            signed['update_query_hex'] = SIGNED_WIRE_MARKER
            signed['update_reply_hex'] = SIGNED_WIRE_MARKER
        signed = row['post_restart_update']
        require(signed['id'] == POST_RESTART_ID, 'post-restart UPDATE signed step drift')
        packets.append(dict(step_id=POST_RESTART_ID,
                            update_query_hex=signed['update_query_hex'],
                            update_reply_hex=signed['update_reply_hex']))
        signed['update_query_hex'] = SIGNED_WIRE_MARKER
        signed['update_reply_hex'] = SIGNED_WIRE_MARKER
        signed_runs.append(dict(process=pid, packets=packets))
    require(rows[0] == rows[1], 'UPDATE reference processes disagree')
    return dict(provenance=expected, input_sha256=sha(INPUT), runs=2,
                observation=rows[0], signed_runs=signed_runs)


def verify():
    report = json.loads(FROZEN.read_bytes())
    require(report['provenance'] == provenance() and report['input_sha256'] == sha(INPUT) and
            report['runs'] == 2, 'UPDATE frozen provenance drift')
    require(len(report['signed_runs']) == 2 and
            len({item['process'] for item in report['signed_runs']}) == 2 and
            all(type(item['process']) is int and item['process'] > 0 for item in report['signed_runs']),
            'UPDATE frozen signed process identities drift')
    for index, step_id in SIGNED_STEPS:
        marked = report['observation']['observations'][index]
        require(marked['id'] == step_id and marked['update_query_hex'] == SIGNED_WIRE_MARKER and
                marked['update_reply_hex'] == SIGNED_WIRE_MARKER,
                'UPDATE signed wire marker drift')
    marked = report['observation']['post_restart_update']
    require(marked['id'] == POST_RESTART_ID and marked['update_query_hex'] == SIGNED_WIRE_MARKER and
            marked['update_reply_hex'] == SIGNED_WIRE_MARKER,
            'post-restart UPDATE signed wire marker drift')
    input = json.loads(INPUT.read_bytes())
    for item in report['signed_runs']:
        row = copy.deepcopy(report['observation'])
        restore_signed(row, item['packets'])
        check_observation(row, input)
    restored = copy.deepcopy(report)
    restore_signed(restored['observation'], report['signed_runs'][0]['packets'])
    return restored


def restore_signed(row, packets):
    require(len(packets) == len(SIGNED_STEPS) + 1 and
            [packet['step_id'] for packet in packets] ==
            [*[step_id for _, step_id in SIGNED_STEPS], POST_RESTART_ID],
            'UPDATE signed packet inventory drift')
    for (index, _), packet in zip(SIGNED_STEPS, packets[:-1], strict=True):
        row['observations'][index]['update_query_hex'] = packet['update_query_hex']
        row['observations'][index]['update_reply_hex'] = packet['update_reply_hex']
    row['post_restart_update']['update_query_hex'] = packets[-1]['update_query_hex']
    row['post_restart_update']['update_reply_hex'] = packets[-1]['update_reply_hex']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('capture', 'verify'))
    parser.add_argument('path', type=Path, nargs='?')
    args = parser.parse_args()
    if args.action == 'capture':
        require(args.path is not None, 'capture directory required')
        report = paired(args.path)
        out = args.path / 'review.json'
        with out.open('x') as file:
            json.dump(report, file, indent=2)
            file.write('\n')
        print(f'Paired UPDATE observations written to {out}')
    else:
        verify()
        print('Fourteen original UPDATE replies, signed MACs, state transitions and two restarts verified.')
