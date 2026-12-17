"""Review valid original name layouts separately from Rust work and allocation limits."""
import argparse
import csv
import hashlib
from itertools import product
import json
from pathlib import Path

from compare_authority import ROOT, paired, provenance, write_review
from compare_policy_lists import require

FROZEN = ROOT / 'evidence/s06/decode-reference.json'
DIGEST = '276c1090315cc82776e6b78fdfa1da1a53f14b5de7f95c57ad8c2a968c48ed76'
ALLOCATION = FROZEN.with_name('decode-alloc.csv')
ALLOC_DIGEST = '47ac2338d301a6c4bb27cb080dc2ec1575b36eaa5b860b3b65b0a62a216b3634'
MARKER = 'S02-DECODE-OBS '
LAYOUTS = tuple(product((False, True), repeat=3))


def validate(rows):
    """The DNS header and NS question end at 33. Check each subsequent boundary."""
    require(len(rows) == len(LAYOUTS), 'incomplete layout matrix')
    zone = 'lab.example.com.'
    for ident, (row, layout) in enumerate(zip(rows, LAYOUTS), 43001):
        boundary, empty, compressed = layout
        prefix = '.'.join(c * n for c, n in zip('abcd', [63, 63, 63, 45])) if boundary else 'ns'
        target = f'{prefix}.{zone}'
        owner_size = 2 if compressed else len(target) + 1
        ns_size = len(prefix) + 1 + (2 if compressed else len(zone) + 1)
        opaque = 33 + (2 if compressed else len(zone) + 1) + 10 + ns_size
        last = opaque + owner_size + 10 + (0 if empty else 3)
        records = [
            dict(offset=33, owner=zone, type=2, ttl=300, data=target),
            dict(offset=opaque, owner=target, type=65003, ttl=60, data='' if empty else '010203'),
            dict(offset=last, owner=target, type=1, ttl=90, data='192.0.2.17'),
        ]
        expected = dict(case_id='S02-DECODE-001', id=ident, boundary=boundary, empty=empty,
                        compressed=compressed, input_sha256=row['input_sha256'], question=zone,
                        consumed=last + owner_size + 14, rrs=[dict(r, **{'class': 1}) for r in records])
        require(row == expected, f'{ident} changed record, layout or consumption')


def normalize(rows):
    results = []
    for item in rows:
        row = dict(item)
        wire = bytes.fromhex(row.pop('input_hex'))
        require(len(wire) == row['consumed'] and int.from_bytes(wire[:2], 'big') == row['id'],
                'wrong input or partial consumption')
        row['input_sha256'] = hashlib.sha256(wire).hexdigest()
        results.append(row)
    validate(results)
    return results


def check_work(rows):
    charges = {'plain': 0, 'direct': 7, 'chain': 14}
    cases = {'valid': 'accepted', 'trailing': 'trailing', 'truncated': 'invalid', 'over-budget': 'invalid'}
    expected = {(layout, empty, case) for layout, empty, case in product(charges, [True, False], cases)
                if layout != 'plain' or case != 'over-budget'}
    require(len(rows) == len(expected) and {(r['layout'], r['empty'], r['case']) for r in rows} == expected,
            'missing or repeated work observation')
    for row in rows:
        layout, empty, case = row['layout'], row['empty'], row['case']
        charge = charges[layout]
        denied = case == 'over-budget'
        finished = case in ('valid', 'trailing')
        size = (49 if layout == 'plain' else 47) + int(not empty)
        payload = size + int(case == 'trailing') - int(case == 'truncated')
        scanned = (20 if layout == 'direct' else 32 + int(not empty)) if denied else payload - 1
        require(row == dict(layout=layout, empty=empty, case=case, verdict=cases[case],
                            payload_bytes=payload, scanned_pairs=scanned,
                            limit=charge - int(denied), pointer_bound=charge, passes=int(not denied),
                            consumed=12 if denied else size if finished else size - 4,
                            records_checked=2 if finished else 0, empty_conversions=int(empty and finished)),
                f'{layout} {case} empty={empty} incomplete work')


def check_allocations(rows):
    layouts = product(['4096', '65535'], ['false', 'true'], ['false', 'true'], ['valid', 'truncated'])
    for row, layout in zip(rows, layouts, strict=True):
        require(tuple(row[k] for k in ('size', 'compressed', 'empty', 'case')) == layout,
                'allocation corpus changed')
        require(0 < int(row['calls']) <= 65536 and int(row['retained']) == 0
                and 0 < int(row['peak_live']) <= 16 * 1024**2
                and int(row['peak_live']) <= int(row['requested']) <= 32 * 1024**2,
                'allocation budget exceeded')


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'decoder reference digest changed')
    report = json.loads(data)
    require(report['provenance'] == provenance('Decode') and report['runs'] == 2,
            'decoder capture provenance drift')
    validate(report['cases'])
    require(hashlib.sha256(ALLOCATION.read_bytes()).hexdigest() == ALLOC_DIGEST,
            'allocation evidence changed')
    check_allocations(csv.DictReader(ALLOCATION.read_text().splitlines()))
    return report['cases']


def compare(path):
    rows = [json.loads(line.split(MARKER, 1)[1]) for line in path.read_text().splitlines() if MARKER in line]
    reference = verify()
    require(normalize(rows[:len(reference)]) == reference, 'decoder input or result differs from original')
    work = rows[len(reference):]
    check_work(work)
    # Keep the trailing-byte verdict intact. Exercise the actual comparison
    # with a missing conversion, a hidden section pass and a reduced charge.
    at = next(i for i, row in enumerate(work)
              if row['empty'] and row['layout'] == 'direct' and row['case'] == 'trailing')
    for key, value in [('empty_conversions', 0), ('passes', 0), ('pointer_bound', 4)]:
        altered = work.copy()
        altered[at] = dict(work[at], **{key: value})
        try:
            check_work(altered)
        except ValueError:
            continue
        raise ValueError(f'accepted incomplete {key}')
    print(f'{len(reference)} decoder observations matched, {len(work)} Rust work traces verified, '
          'three incomplete traces rejected.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'capture':
        write_review(args.path, paired(args.path, 'Decode', normalize))
    else:
        compare(args.path)
