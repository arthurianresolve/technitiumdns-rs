"""Re-read paired deadline wires, physical socket witnesses and copied source builds."""

import argparse
import json
from pathlib import Path
import subprocess

import capture_waiter_deadlines as capture
from compare_policy_lists import require
from verify_waiter_deadlines import normalize_original, normalize_native, validate


def audit(work):
    report = json.loads((work / 'report.json').read_bytes())
    count = validate(report); build = report['build']
    require(json.loads((work / 'build-record.json').read_bytes()) == build, 'deadline build record substituted')
    capture.check_binaries(work, build)
    if 'recipe_source_sha256' in build['stock']:
        from native_stock_build import audit as audit_stock_build
        audit_stock_build(capture.binaries(work)['stock'].parent, build['stock'])
    require(capture.sha(work / 'original-project/Program.cs') == build['original']['program_sha256'] and
            capture.sha(work / 'original-project/WaiterInspector.cs') == build['source_sha256'][capture.case.original.PROBE] and
            capture.sha(work / 'original-project/DeadlineClient.cs') == build['source_sha256'][capture.case.CS_CLIENTS] and
            capture.sha(work / 'original-project/WaiterDeadlines.csproj') == build['source_sha256'][capture.case.original.PROJECT] and
            capture.sha(work / 'original-build.log') == build['original']['build_log_sha256'],
            'deadline original source or build log changed')
    checkout = work / 'rust-checkout'
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == build['source_commit'] and
            subprocess.check_output(['git', 'diff', '--name-only'], cwd=checkout, text=True).splitlines() == [capture.case.NATIVE, capture.case.POOL],
            'deadline observer checkout or changed source scope differs')
    require(capture.sha(checkout / capture.case.NATIVE) == build['observer']['native_sha256'] and
            capture.sha(checkout / capture.case.POOL) == build['observer']['pool_sha256'] and
            capture.sha(work / 'rust-build.log') == build['observer']['build_log_sha256'] and
            capture.sha(work / 'rust-artifacts.jsonl') == build['observer']['artifact_sha256'],
            'deadline native overlay, log or compiler artifact stream differs')
    original_rows = []
    for row in report['results']:
        token = '-'.join(row['transports']); name = f'{row["role"]}-{row["mode"]}-{token}-{row["repeat"]}'
        log = work / f'{name}.log'
        require(capture.sha(log) == row['log_sha256'], 'deadline raw worker log differs')
        if row['role'] in ('legacy', 'original'):
            observed = normalize_original(log, row['mode'], row['transports']); original_rows.append(row)
        else:
            observed = normalize_native(work / name, row['mode'], row['transports'])
        require(observed == row['observation'], 'deadline raw packets, clocks, socket/state witnesses or process differ')
    require(json.loads((work / 'original-results.json').read_bytes()) == original_rows,
            'deadline original-before-native artifact differs')
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    print(audit(parser.parse_args().work), 'paired deadline raw processes, actual transports and exact source overlays audited.')
