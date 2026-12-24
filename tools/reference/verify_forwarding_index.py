"""Verify the scoped original/index/prior-scan comparison; acceptance stays open."""

import argparse
import json
from pathlib import Path

from compare_policy_lists import require
import forwarding_index_evidence as evidence
from reviewed_evidence import verify_group

FOLDER = evidence.ROOT / 'evidence/s05/forwarding-index-current'
GROUP_SHA = '42e90a1e5266ed5c126a7bdfeab6de77956e489b97d92079eb56a61ea281ead4'


def verify():
    require(GROUP_SHA is not None, 'forwarding-index campaign not qualified')
    verify_group(evidence.ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'],
                 GROUP_SHA, 'forwarding-index scoped comparison')
    return evidence.validate(json.loads((FOLDER / 'report.json').read_bytes()))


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
