"""Validate CLI outcomes and occurrence counts without awarding condition pairs."""

import json

from compare_policy_lists import require
from compare_resolver_validation import same_record
import s03_cli_cases as cases
from s03_linked_counters import selected
from verify_s03_matrix import sha, validate_profile_counts


def validate(root, base, extensions, linked, report):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['schema'] == 'technitiumdns-rs.s03-cli-trials.v1'
            and report['binary_sha256'] == base['binary_sha256']
            and report['ordinary_sha256'] == package['builds'][0]['daemon']
            and report['inputs'] == cases.inputs(root)
            and report['map_sha256'] == sha(root / 'evidence/s03/current/map.json')
            and report['extensions_sha256'] == sha(root / 'evidence/s03/current/transport-extensions.json')
            and report['review_status'] == 'pending independent review'
            and report['scope_status'] == 'configuration guards and startup only; no DNS exchange or protocol claim',
            'S03 CLI input or scope differs')
    validate_profile_counts(report, base, cases.CASES, cases.expected)
    extra = dict(trials=[{name: dict(row, counts=row['extensions']) for name, row in trial.items()}
                         for trial in report['trials']])
    validate_profile_counts(extra, extensions, cases.CASES, cases.expected,
                            empty_cases=[name for name, definition in cases.CASES.items()
                                         if definition['error'] or name == 'no-listener'])
    for trial in report['trials']:
        for row in trial.values():
            require(same_record(row['ordinary'], row['outcome']), 'S03 ordinary CLI outcome differs')
            for mapping, field, inventory in ((base, 'counts', linked['symbols']),
                                               (extensions, 'extensions', extensions['linked']['symbols'])):
                for ref, keys in selected(mapping).items():
                    require(inventory[ref]['blocks'] or not row[field].keys() & set(keys),
                            'S03 CLI counterless symbol received counts')
    return 2 * len(cases.CASES)
