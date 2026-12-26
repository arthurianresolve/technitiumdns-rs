"""Qualify the current admission snapshot; independent review remains open."""

import argparse
import json
from pathlib import Path

import admission_cache_refresh as case
from compare_policy_lists import require
from reviewed_evidence import verify_group

PREVIOUS = case.ROOT / 'evidence/s05/admission-cache-current'
ACCOUNTING = case.ROOT / 'evidence/s05/admission-cache-accounting-refresh'
PREVIOUS_SHA = '4d7e7a7c7cf6913171b2cc02579717e2387ece488040b0579a0ecc0b0f5cbc88'
ACCOUNTING_SHA = '6d971bb08a3c2780068df33cde9099f26cc3206d7c7eeb43fec8b258d7fc39f2'
FOLDER = case.ROOT / 'evidence/s05/admission-cache-8c282fed'
GROUP_SHA = '43bbe7e29bcb5d2e28a9fea2dc46e917cac49627f3443ef09cd7ca518494ccd2'


def validate(report, *, current=True):
    count = case.validate(report, current=current)
    build = report['build']
    require(case.same(build['stock']['project_artifacts'], build['observer']['project_artifacts']),
            'admission refresh observer did not recompile the complete repository package set')
    return count


def verify():
    for folder, digest in ((PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA)):
        path = folder / 'report.json'
        verify_group(case.ROOT, [path], digest, f'archived {folder.name}')
        require(validate(json.loads(path.read_bytes()), current=False) == 8,
                f'archived {folder.name} matrix incomplete')
    verify_group(case.ROOT, [FOLDER / 'report.json'], GROUP_SHA, 'current native cache-admission comparison')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()))


def audit(work, report):
    require(case.same(case.build_report(work), report), 'admission refresh report differs from retained artifacts')
    return validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path); parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(audit(args.work.resolve(), report), 'admission refresh daemon runs audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        print(verify(), 'current native admission daemon runs verified; broader integration remains open.')
