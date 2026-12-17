"""Check paired original S07 AXFR and IXFR observations before freezing them."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from policy_report_wire import read_name

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s07/zone-transfer-inputs.json'
FROZEN = ROOT / 'evidence/s07/zone-transfer-reference.json'
HARNESS = ROOT / 'tools/reference/ZoneTransfer'
LABELS = ('denied-axfr', 'allowed-axfr', 'equal-ixfr', 'missing-history-ixfr',
          'malformed-ixfr', 'journal-ixfr', 'restart-ixfr')
TYPES = (252, 252, 251, 251, 251, 251, 251)
RCODES = ('Refused', 'NoError', 'NoError', 'NoError', 'FormatError', 'NoError', 'NoError')
WIRE_RCODE = {'NoError': 0, 'FormatError': 1, 'Refused': 5}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def paired(directory):
    input = json.loads(INPUT.read_bytes())
    expected = provenance()
    rows = []
    pids = []
    for label in ('a', 'b'):
        lines = (directory / f'reference-{label}.jsonl').read_text().splitlines()
        require(len(lines) == 1, 'one transfer result required per process')
        row = json.loads(lines[0])
        pids.append(row.pop('process'))
        require(row['runtime'] == expected['runtime'] and row['culture'] == expected['culture'] and
                row['assemblies'] == expected['assemblies'], 'transfer assembly or runtime drift')
        validate(row, input)
        rows.append(row)
    require(all(type(pid) is int and pid > 0 for pid in pids) and
            len(set(pids)) == 2, 'transfer processes are not independent')
    require(rows[0] == rows[1], 'paired transfer observations differ')
    return dict(provenance=expected, input_sha256=sha(INPUT), runs=2,
                processes=pids, observation=rows[0])


def controls(report, input):
    for mutate in (
        lambda r: r['observation']['observations'][0].update(rcode='NoError'),
        lambda r: r['observation']['after_restart'].update(serial=102),
        lambda r: r['observation']['observations'].pop(),
        lambda r: r['observation']['observations'][1].update(reply_hex='00'),
        lambda r: r['observation']['observations'][2].update(query_hex='00'),
        lambda r: r['provenance']['assemblies'][0].update(sha256='0' * 64),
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
            report['runs'] == 2 and len(set(report['processes'])) == 2,
            'transfer frozen provenance drift')
    validate(report['observation'], input)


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
        print(f'Paired transfer observations and six controls passed; review {output}')
    else:
        report = json.loads(FROZEN.read_bytes())
        input = json.loads(INPUT.read_bytes())
        check_report(report, input)
        controls(report, input)
        print('Frozen transfer observation and six controls passed')
