"""Verify the scoped original/index/prior-scan comparison; acceptance stays open."""

import argparse
import json
from pathlib import Path

from compare_policy_lists import require
import forwarding_index_evidence as evidence
from reviewed_evidence import verify_group

PREVIOUS = evidence.ROOT / 'evidence/s05/forwarding-index-current'
ACCOUNTING = evidence.ROOT / 'evidence/s05/forwarding-index-accounting-refresh'
MATERIAL = evidence.ROOT / 'evidence/s05/forwarding-index-material-refresh'
REFRESHED = evidence.ROOT / 'evidence/s05/forwarding-index-f698fba4'
FOLDER = evidence.ROOT / 'evidence/s05/forwarding-index-4fc0c7d8'
PREVIOUS_SHA = '42e90a1e5266ed5c126a7bdfeab6de77956e489b97d92079eb56a61ea281ead4'
ACCOUNTING_SHA = '18003df1637c2eb6b1555e5efe3bd5207ef9d464c0a5fbbfedf9fe7712ca792c'
MATERIAL_SHA = 'cfd05f16d93a44911e252928f8773fa88e739ee4a1eeeceef59a76216f2e5b37'
REFRESHED_SHA = '4b88b05c4e1ab9bcd6bd11204e4405ad7710728951870220b156c1c29ab2ac0a'
GROUP_SHA = 'a6513a6cfc7f9d63a555e84b1f71764db763485ba585693fac7f56235f2faa49'


def verify():
    verify_group(evidence.ROOT, [PREVIOUS / 'inputs.json', PREVIOUS / 'report.json'], PREVIOUS_SHA, 'previous forwarding index replay')
    require(evidence.validate(json.loads((PREVIOUS / 'report.json').read_bytes()), current=False) == 10,
            'previous forwarding index matrix incomplete')
    require((PREVIOUS / 'inputs.json').read_bytes() == (FOLDER / 'inputs.json').read_bytes(),
            'forwarding-index refresh changed the frozen inputs')
    verify_group(evidence.ROOT, [ACCOUNTING / 'inputs.json', ACCOUNTING / 'report.json'], ACCOUNTING_SHA,
                 'archived accounting forwarding-index replay')
    require(evidence.validate(json.loads((ACCOUNTING / 'report.json').read_bytes()), current=False) == 10,
            'archived accounting forwarding-index matrix incomplete')
    verify_group(evidence.ROOT, [MATERIAL / 'inputs.json', MATERIAL / 'report.json'], MATERIAL_SHA,
                 'archived material forwarding-index replay')
    require(evidence.validate(json.loads((MATERIAL / 'report.json').read_bytes()), current=False) == 10,
            'archived material forwarding-index matrix incomplete')
    verify_group(evidence.ROOT, [REFRESHED / 'inputs.json', REFRESHED / 'report.json'], REFRESHED_SHA,
                 'archived f698fba4 forwarding-index replay')
    require(evidence.validate(json.loads((REFRESHED / 'report.json').read_bytes()), current=False) == 10,
            'archived f698fba4 forwarding-index matrix incomplete')
    require(GROUP_SHA is not None, 'forwarding-index campaign not qualified')
    verify_group(evidence.ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'],
                 GROUP_SHA, 'forwarding-index scoped comparison')
    report = json.loads((FOLDER / 'report.json').read_bytes())
    require(evidence.case.sha(Path(__file__).with_name('collect_forwarding_candidates.py')) ==
            report['collection_gate']['driver_sha256'], 'forwarding-index candidate driver differs')
    return evidence.validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(evidence.audit(args.work.resolve(), report), 'forwarding-index raw candidate runs audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        print(verify(), 'forwarding-index candidate runs compared; no performance, MC/DC or acceptance credit.')
