"""Re-read original waiter wires, runtime identities and compiled observer source."""

import argparse
import json
from pathlib import Path

import original_waiter_lifecycle as case
from compare_policy_lists import read_capture, require
from verify_original_waiter_lifecycle import normalize, validate


def audit(work):
    report = json.loads((work / 'report.json').read_bytes())
    count = validate(report)
    build = report['build']
    require(json.loads((work / 'build-record.json').read_bytes()) == build and
            case.sha(work / 'project/Program.cs') == build['runner_source_sha256'] and
            case.sha(work / 'project/WaiterInspector.cs') == build['source_sha256'][case.PROBE] and
            case.sha(work / 'project/OriginalWaiterLifecycle.csproj') == build['source_sha256'][case.PROJECT] and
            case.sha(work / 'build.log') == build['build_log_sha256'], 'original waiter actual build inputs differ')
    case.check_binaries(work, build)
    for row in report['results']:
        path = work / f'{row["role"]}-{row["callers"]}-{row["repeat"]}.jsonl'
        header, raw = read_capture(path)
        require(case.sha(path) == row['raw_sha256'] and header['process'] == row['process'] and
                {k: v for k, v in header.items() if k not in ('netns', 'parent_netns')} == row['header'] and
                normalize(header, raw, row['role'], row['callers']) == row['observation'],
                'original waiter raw process, inputs, packets or direct observations differ')
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    print(audit(parser.parse_args().work), 'original waiter raw profiles and exact observer build audited.')
