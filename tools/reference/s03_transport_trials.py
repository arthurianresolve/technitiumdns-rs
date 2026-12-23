"""Validate isolated daemon trials shared by supplementary transport suites."""

import json

from compare_policy_lists import require
from compare_resolver_validation import same_record
from s03_linked_counters import selected
from verify_s03_matrix import sha, validate_profile_counts


def validate(root, base, extensions, report, reports, linked, suite, label, empty_extensions=()):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['binary_sha256'] == base['binary_sha256'] and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['map_sha256'] == sha(root / 'evidence/s03/current/map.json')
            and report['extensions_sha256'] == sha(root / 'evidence/s03/current/transport-extensions.json')
            and report['inputs'] == suite.inputs(root),
            f'S03 {label} boundary inputs differ')
    validate_profile_counts(report, base, suite.CASES, suite.expected)
    extra = dict(trials=[{case: dict(**{k: v for k, v in row.items() if k != 'counts'}, counts=row['extensions'])
                        for case, row in trial.items()} for trial in report['trials']])
    validate_profile_counts(extra, extensions, suite.CASES, suite.expected, empty_cases=empty_extensions)
    used = {row['profile_sha256'] for old in reports.values() for trial in old['trials'] for row in trial.values()}
    symbols = selected(base), selected(extensions)
    new = {}
    for trial in report['trials']:
        for row in trial.values():
            digest = row['profile_sha256']
            require(digest not in used and digest not in new, f'S03 {label} profile reused')
            require(same_record(row['ordinary'], row['outcome']), 'S03 ordinary HTTP result differs')
            new[digest] = row['extensions']
            for names, counts, inventory in zip(symbols, (row['counts'], row['extensions']),
                                                 (linked['symbols'], extensions['linked']['symbols']), strict=True):
                for ref, keys in names.items():
                    require(inventory[ref]['blocks'] or not counts.keys() & set(keys),
                            f'S03 {label} counterless symbol received counts')
                    if ref in symbols[0] and ref in symbols[1]:
                        require(row['counts'].get(symbols[0][ref][0], [0, 0, 0])[2]
                                == row['extensions'].get(symbols[1][ref][0], [0, 0, 0])[2],
                                f'S03 {label} shared function count differs')
    first, second = report['trials']
    for case in suite.CASES:
        require(same_record(first[case]['counts'], second[case]['counts'])
                and same_record(first[case]['extensions'], second[case]['extensions']),
                f'S03 {label} {case} repeated counts differ')
    require(len(new) == 2 * len(suite.CASES), f'S03 {label} profile set differs')
    return new
