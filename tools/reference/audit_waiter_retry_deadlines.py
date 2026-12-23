"""Re-read private retry/deadline captures and their unchanged native build parent."""

import argparse
import json
from pathlib import Path

from audit_waiter_deadlines import audit as audit_parent
import capture_waiter_retry_deadlines as capture
from compare_policy_lists import require
import verify_waiter_retry_deadlines as verify


def audit(work):
    report = json.loads((work / 'report.json').read_bytes()); count = verify.validate(report); build = report['build']
    require(json.loads((work / 'build-record.json').read_bytes()) == build, 'retry build record changed')
    capture.check_binaries(work, build)
    native_parent = Path((work / 'native-parent.path').read_text().strip())
    require(audit_parent(native_parent) == 32 and
            json.loads((native_parent / 'build-record.json').read_bytes())['observer'] == build['observer'], 'retry native parent audit differs')
    project = work / 'original-project'
    require(capture.parent.sha(project / 'Program.cs') == build['original']['program_sha256'] and
            capture.parent.sha(work / 'original-build.log') == build['original']['build_log_sha256'], 'retry original program/build log differs')
    for path, name in ((capture.parent.case.original.PROBE, 'WaiterInspector.cs'),
                       (capture.parent.case.CS_CLIENTS, 'DeadlineClient.cs'),
                       (capture.parent.case.original.PROJECT, 'WaiterRetryDeadlines.csproj')):
        require(capture.parent.sha(project / name) == build['source_sha256'][path], 'retry original helper source changed')
    originals = []
    for row in report['results']:
        token = '-'.join(row['transports']); name = f'{row["role"]}-{row["mode"]}-{row["order"]}-{token}-{row["repeat"]}'
        log = work / f'{name}.log'
        require(capture.parent.sha(log) == row['log_sha256'], 'retry raw worker log differs')
        if row['role'] in ('legacy', 'original'):
            observed = verify.normalize_original(log, row['mode'], row['transports'], row['order']); originals.append(row)
        else:
            observed = verify.normalize_native(work / name, row['mode'], row['transports'], row['order'])
        require(observed == row['observation'], 'retry raw packets, endpoints, clocks or state differ')
    require(json.loads((work / 'original-results.json').read_bytes()) == originals, 'retry original-first record differs')
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('work', type=Path)
    print(audit(parser.parse_args().work), 'retry deadline raw processes and native build parent audited.')
