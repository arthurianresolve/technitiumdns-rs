"""Compare S06 native-primary replies at capacity. Preserve each system's own queue semantics."""
import argparse
import hashlib
import json
from pathlib import Path

from compare_authority import ROOT, paired, provenance, query, response, write_review
from compare_policy_lists import require

FROZEN = ROOT / 'evidence/s06/native-admission-reference.json'
DIGEST = 'a71d53f504d9c24e736929a97c12d44678e3738e178b3c6f6c2beaf37436c10e'
MARKER = 'S06-ADMISSION-OBS '
FIRST, SECOND = 'S05-ADMISSION-001', 'S05-ADMISSION-002'
WARM, ACTIVE, OTHER = (f'{label}.prime.example.com' for label in ('warm', 'active', 'other'))
LOCAL = 'host.lab.example.com'
NAMES = [WARM, ACTIVE, ACTIVE, WARM, LOCAL, LOCAL, OTHER, OTHER]


def normalize(row, original):
    report = dict(row)
    steps = []
    for ident, (item, name) in enumerate(zip(row['steps'], NAMES, strict=True), 45001):
        require(item['id'] == ident and bytes.fromhex(item['query_hex']) == query(ident, name, 1, 0x100),
                f'{ident} input drift')
        reply = None if item['response_hex'] is None else response(item, name, 1, 0x100)
        peers = []
        for exchange in item['upstream']:
            require(response(exchange, name, 1, 0x100, dnssec_ok=not original) ==
                    ['8180', [f'{name}. 60 IN A 192.0.2.9'], [], []], f'{ident} upstream drift')
            peers.append(exchange['peer'])
        step = dict(id=ident, case_id=item['case_id'], transport=item['transport'],
                    question=f'{name}. IN A', reply=reply, peers=peers)
        if original:
            step['dispatch_ids'] = item['dispatch_ids']
        steps.append(step)
    report['steps'] = steps
    return report


def validate(report):
    expected = dict(case_id=FIRST, queued=50, completed=50, running=1, remaining=0,
                    quiet_ms=100, pending_ids=[45002, 45003], dropped=True, dispatch_control=45009)
    require({k: v for k, v in report.items() if k != 'steps'} == expected, 'capacity, drop or cleanup drift')
    for ident, (step, name) in enumerate(zip(report['steps'], NAMES, strict=True), 45001):
        local = name == LOCAL
        address = '192.0.2.2' if local else '192.0.2.9'
        reply = ['8580' if local else '8180', [f'{name}. 60 IN A {address}'], [], ['OPT 1232']]
        expected = dict(id=ident, case_id=SECOND if 45004 <= ident <= 45006 else FIRST,
                        transport='tcp' if ident in (45003, 45006) else 'udp',
                        question=f'{name}. IN A', reply=None if ident == 45007 else reply,
                        peers=['default'] if ident in (45001, 45002, 45008) else [],
                        dispatch_ids=[] if local else [ident])
        require(step == expected, f'{ident} reply, route or dispatch drift')


def decode(rows):
    row, = rows
    report = normalize(row, True)
    validate(report)
    return report


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'native admission reference changed')
    report = json.loads(data)
    require(report['provenance'] == provenance('NativeAdmission') and report['runs'] == 2,
            'native admission capture provenance drift')
    validate(report['cases'])
    return report['cases']


def match(reference, rust):
    # The daemon exposes wire outcomes. Do not copy upstream worker, callback
    # or dispatch counts into them. Rust pool counters are tested in process.
    expected = []
    for step in reference['steps']:
        entry = dict(step)
        del entry['dispatch_ids']
        expected.append(entry)
    require(rust == dict(steps=expected, quiet_ms=reference['quiet_ms'],
                         pending_ids=reference['pending_ids']), 'native admission observation drift')


def compare(path):
    row, = [json.loads(line.split(MARKER, 1)[1]) for line in path.read_text().splitlines() if MARKER in line]
    match(verify(), normalize(row, False))
    print('Eight native admission outcomes matched, including local UDP/TCP, silence and retry.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'capture':
        write_review(args.path, paired(args.path, 'NativeAdmission', decode))
    else:
        compare(args.path)
