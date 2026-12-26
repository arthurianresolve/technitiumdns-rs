"""Qualify current cache schedules while retaining the broader integration gate."""

import argparse
import json
from pathlib import Path

import cache_state_refresh as case
from compare_policy_lists import require
from reviewed_evidence import verify_group

PREVIOUS = case.ROOT / 'evidence/s05/cache-state-current'
ACCOUNTING = case.ROOT / 'evidence/s05/cache-state-accounting-refresh'
PREVIOUS_SHA = '75f49c919012a32f0219a98dd3bc712db61ad18a94f0ab9f38e8e29573df4b35'
ACCOUNTING_SHA = '225e62af23dbabeaf498aace9198febceadec3ceed30e9dc7992ea3dea8aa5e0'
FOLDER = case.ROOT / 'evidence/s05/cache-state-d08ea0f9'
GROUP_SHA = '4d4e7343036260b760bc426ccc25df3b00fafccf821a34a3d9530f483d4d78bf'


def validate(report, *, current=True):
    count = case.validate(report, current=current)
    require(len(report['runs']) == 52 and sum(len(r['report'].get('process_ids', [r['report'].get('process_id')]))
            for r in report['runs']) == 72 and sum(len(r['snapshots']) for r in report['runs']) == 108,
            'cache refresh process or snapshot matrix differs')
    return count


def verify():
    for folder, digest in ((PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA)):
        path = folder / 'report.json'
        verify_group(case.ROOT, [path], digest, f'archived {folder.name}')
        require(validate(json.loads(path.read_bytes()), current=False) == 13,
                f'archived {folder.name} matrix incomplete')
    verify_group(case.ROOT, [FOLDER / 'report.json'], GROUP_SHA, 'current native cache-state comparison')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()))


def audit(work, report):
    require(case.same(case.build_report(work), report), 'cache refresh report differs from retained artifacts')
    return validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path); parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(audit(args.work.resolve(), report), 'cache-state suites raw audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        print(verify(), 'current cache-state suites verified; broader integration remains open.')
