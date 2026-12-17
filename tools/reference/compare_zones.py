"""Compare the S06 Rust publication and delegation trials to two pinned original runs."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from compare_authority import ROOT, paired, provenance, response, write_review
from compare_policy_lists import require

FROZEN = ROOT / 'evidence/s06/zone-reference.json'
DIGEST = '6c68daf8e21bc9fdb2027ccf59f568ceefe31ef5427130deee4c4b10a1741a4c'
FIRST, SECOND = 'S06-PUBLISH-001', 'S06-PUBLISH-002'
CHILD = 'child.lab.example.com'
QUESTIONS = [(CHILD, 2), ('ns.' + CHILD, 1), (CHILD, 43), (CHILD, 61440), (CHILD, 54), (CHILD, 65003)]
TYPES = [[], [54, 61440], [], [54, 61440], [61440], [54], [54, 61440, 65003]]
SEQUENCE = {
    FIRST: ['initial', 'restart-initial', 'reject-apex-cname', 'duplicate-zone-file',
            'restart-rejected', 'replacement', 'restart-replacement'],
    SECOND: ['initial', 'restart-initial', 'duplicate-origin', 'self-catalog', 'non-catalog',
             'enroll', 'duplicate-membership', 'restart-enrolled', 'refresh', 'restart-refreshed',
             'remove', 'restart-removed'],
}


def publication(rows):
    """Check original lifecycle invariants before using any observed state."""
    expected = [(case, step) for case, steps in SEQUENCE.items() for step in steps]
    require([(r['case_id'], r['step']) for r in rows] == expected, 'publication stage drift')
    states = {}
    for (case, step), row in zip(expected, rows):
        zones = row['zones']
        require(len(zones) == (1 if case == FIRST else 2), f'{step} incomplete zone list')
        require(row['members'] == sorted(z['name'] for z in zones if z['catalog'] is not None),
                f'{step} catalogue metadata and member targets disagree')
        states[case, step] = zones
    before = states[FIRST, 'initial']
    after = states[FIRST, 'replacement']
    require(all(before[0][key] != after[0][key] for key in ('serial', 'target', 'address')),
            'primary replacement is indistinguishable from initial state')
    for step in SEQUENCE[FIRST]:
        expected_zone = after if step in ('replacement', 'restart-replacement') else before
        require(states[FIRST, step] == expected_zone, f'{step} changed primary')
    other = states[SECOND, 'initial'][1]
    refreshed = states[SECOND, 'refresh'][1]
    require(other['catalog'] == refreshed['catalog'] == 'catalog.example.com.'
            and all(other[key] != refreshed[key] for key in ('serial', 'target', 'address')),
            'neighbour did not refresh under the same catalogue')
    for step in SEQUENCE[SECOND]:
        enrolled = step in ('enroll', 'duplicate-membership', 'restart-enrolled', 'refresh', 'restart-refreshed')
        neighbour = refreshed if step in ('refresh', 'restart-refreshed', 'remove', 'restart-removed') else other
        primary = dict(before[0], catalog=other['catalog']) if enrolled else before[0]
        require(states[SECOND, step] == [primary, neighbour], f'{step} membership or content drift')
    return states


def phase(row, number, stage):
    require((row['phase'], row['stage'], row['serial']) == (number, stage, 100 + number),
            f'phase {number} {stage} identity drift')
    require([r['type'] for r in row['opaque']] == TYPES[number], f'phase {number} opaque type drift')
    answers = []
    for offset, ((name, kind), item) in enumerate(zip(QUESTIONS, row['queries'], strict=True)):
        ident = 42001 + 10 * number + offset
        require(item['id'] == ident and bytes.fromhex(item['query_hex'])[:2] == ident.to_bytes(2, 'big'),
                f'{ident} input identity drift')
        flags, answer, authority, additional = response(item, name, kind, 0, edns=False)
        answers.append(dict(id=ident, question=f'{name}. IN TYPE{kind}', flags=flags,
                            answer=answer, authority=authority, additional=additional))
    return dict(phase=number, serial=row['serial'], opaque=row['opaque'], replies=answers)


def decode(rows):
    size = sum(map(len, SEQUENCE.values()))
    publication(rows[:size])
    observations = iter(rows[size:])
    phases = []
    require(len(rows) == size + len(TYPES) * 2, 'missing or repeated delegation observations')
    for number in range(len(TYPES)):
        first = phase(next(observations), number, 'initial')
        require(first == phase(next(observations), number, 'reloaded'),
                f'original delegation stage {number} changed across reload')
        phases.append(first)
    return dict(publication=rows[:size], delegation=phases)


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'S06 zone reference digest changed')
    report = json.loads(data)
    require(report['provenance'] == provenance('ZoneLifecycle') and report['runs'] == 2,
            'zone capture provenance drift')
    reference = report['cases']
    publication(reference['publication'])
    phases = reference['delegation']
    require(len(phases) == len(TYPES), 'missing delegation phase')
    for number, item in enumerate(phases):
        require((item['phase'], item['serial']) == (number, 100 + number)
                and [r['type'] for r in item['opaque']] == TYPES[number]
                and len(item['replies']) == len(QUESTIONS), 'wrong delegation case')
    # The SOA serial in a negative DS answer follows the current zone. All
    # ordinary referrals, including those for an opaque type, must stay intact.
    for left, right in ((0, 1), (2, 3)):
        for base, mixed in zip(phases[left]['replies'], phases[right]['replies'], strict=True):
            if base['question'].endswith('TYPE43'):
                continue
            require(base['flags'] == '8000' and base['answer'] == [] and base['authority']
                    and base['additional'] and dict(base, id=mixed['id']) == mixed,
                    'mixed delegation changed legacy referral')
    return reference


def expected_publication(original):
    """Map equivalent states. Explicit upstream enrolment has no Rust manifest analogue."""
    states = publication(original)
    a = states[FIRST, 'initial']
    b = states[FIRST, 'replacement']
    for step in ('initial', 'rejected', 'rejected-restart', 'timeout', 'timeout-restart',
                 'shutdown', 'shutdown-restart', 'renamed', 'committed', 'committed-restart',
                 'sync-failed', 'sync-retried', 'sync-restart'):
        new = step in ('committed', 'committed-restart', 'sync-retried', 'sync-restart')
        yield dict(case_id=FIRST, step=step, generation=2 if new else 1, zones=b if new else a)
    # Rust rejects a direct ownership change. Refreshing only the neighbour
    # gives the same state as the original after explicitly detaching lab.
    for step, generation, zones in [
        ('independent', 1, a),
        ('add', 2, states[SECOND, 'initial']),
        ('duplicate', 2, states[SECOND, 'duplicate-origin']),
        ('restart', 2, states[SECOND, 'restart-initial']),
        ('takeover', 2, states[SECOND, 'initial']),
        ('refresh', 3, states[SECOND, 'remove']),
        ('restart-refreshed', 3, states[SECOND, 'restart-removed']),
        ('drop-neighbour', 4, a), ('replay', 4, a), ('restart-removed', 4, a),
    ]:
        yield dict(case_id=SECOND, step=step, generation=generation, zones=zones)


def match_publication(reference, rows):
    expected = list(expected_publication(reference))
    require(len(rows) == len(expected), 'missing or repeated publication observation')
    for original, row in zip(expected, rows):
        require(original == row, f"{original['case_id']} {original['step']} snapshot drift")


def match_phase(original, candidate, stage):
    number = original['phase']
    label = f'phase {number} {stage}'
    for key in ('phase', 'serial', 'opaque'):
        require(original[key] == candidate[key], f'{label} {key} drift')
    for wanted, actual in zip(original['replies'], candidate['replies'], strict=True):
        for key in wanted:
            require(wanted[key] == actual[key], f"{label} {wanted['id']} {key} drift")


def compare(reference, path):
    groups = {'PUBLISH': [], 'DELEG': []}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r'(?:test [\w:]+ \.\.\. )?S06-(PUBLISH|DELEG)-OBS (.+)', line)
        if match:
            groups[match[1]].append(json.loads(match[2]))
    match_publication(reference['publication'], groups['PUBLISH'])
    stages = ('initial', 'imported', 'reloaded')
    require(len(groups['DELEG']) == len(TYPES) * len(stages), 'missing or repeated delegation observation')
    rows = iter(groups['DELEG'])
    for original in reference['delegation']:
        for stage in stages:
            match_phase(original, phase(next(rows), original['phase'], stage), stage)
    print('S06 matched 23 publication snapshots and 126 UDP replies across seven delegation cases.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.mode == 'capture':
        write_review(args.path, paired(args.path, 'ZoneLifecycle', decode))
    else:
        compare(verify(), args.path)
