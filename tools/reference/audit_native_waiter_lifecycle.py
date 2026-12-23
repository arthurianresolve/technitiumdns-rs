"""Re-read retained native lifecycle logs, executables and exact test overlays."""

import argparse
import json
from pathlib import Path
import subprocess

import native_waiter_lifecycle as case
from compare_policy_lists import require
from verify_native_waiter_lifecycle import validate


def audit(work):
    record = json.loads((work / 'report.json').read_bytes())
    count = validate(record)
    build = record['build']
    require(json.loads((work / 'build-record.json').read_bytes()) == build, 'waiter build record substituted')
    checkout = work / 'checkout'
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == build['source_commit'],
            'waiter build checkout revision differs')
    require(subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines() == [case.POOL, case.TESTS],
            'waiter observer changed other tracked sources')
    require(not subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard'], cwd=checkout),
            'waiter observer has untracked sources')
    for role, variant in build['variants'].items():
        require(case.sha(work / f'{role}-tests') == variant['binary_sha256'] and
                case.sha(work / f'build-{role}.log') == variant['build_log_sha256'] and
                case.sha(work / f'build-{role}.jsonl') == variant['build_artifacts_sha256'],
                'waiter binary or compiler artifacts differ')
    for source, field in ((case.POOL, 'pool_source_sha256'), (case.TESTS, 'test_source_sha256')):
        require(case.sha(checkout / source) == build['variants']['observer'][field], 'waiter actual overlay differs')
    for row in record['results']:
        path = work / f'{row["role"]}-{row["mode"].replace("::", "-")}-{row["repeat"]}.log'
        require(case.sha(path) == row['log_sha256'], 'waiter raw log differs')
        lines = path.read_text().splitlines()
        process, = [json.loads(line.removeprefix('synthetic-waiter-process ')) for line in lines
                    if line.startswith('synthetic-waiter-process ')]
        observations = [json.loads(line[len(case.PREFIX):]) for line in lines if line.startswith(case.PREFIX)]
        require(process == row['process'] and observations == row['observations'] and
                sum(line.startswith('test result: ok. 1 passed; 0 failed;') for line in lines) == 1,
                'waiter raw process, observations or completed test differ')
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    print(audit(parser.parse_args().work), 'retained native waiter processes and exact build overlays audited.')
