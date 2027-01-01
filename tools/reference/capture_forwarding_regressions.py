"""Capture current-source locked release tests for the S05 forwarder requalification."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from runtime_source import runtime_objects


ROOT = Path(__file__).resolve().parents[2]
TESTS = (
    ('forwarding_config', ('-p', 'tdnsd', '--test', 'forwarding_config'), (), 134),
    ('q046_shutdown', ('-p', 'tdnsd', '--test', 'forwarding_reload'),
     ('s05_multi_cap_004_reload_can_create_the_first_forwarder',), 1),
    ('resolver_pool', ('-p', 'tdns-resolver'), ('pool',), None),
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def test_summary(output):
    names = re.findall(r'^test ([^\s]+) \.\.\. ok$', output, re.MULTILINE)
    summary = re.search(
        r'^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; '
        r'(\d+) measured; (\d+) filtered out;', output, re.MULTILINE,
    )
    if summary is None:
        raise ValueError('release regression test summary is missing or failed')
    passed, failed, ignored, measured, filtered = map(int, summary.groups())
    if failed or passed != len(names):
        raise ValueError('release regression test names do not match the passing count')
    return names, dict(status='ok', passed=passed, failed=failed, ignored=ignored,
                       measured=measured, filtered=filtered)


def binary_from_build(output, target_name):
    rows = []
    for line in output.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (row.get('reason') == 'compiler-artifact' and row.get('target', {}).get('name') == target_name
                and row.get('executable')):
            rows.append(Path(row['executable']))
    if len(rows) != 1 or not rows[0].is_file():
        raise ValueError(f'expected one release test binary for {target_name}')
    return rows[0]


def capture(output_dir):
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=False)
    source_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runtime_sha = sha256(json.dumps(runtime_objects(ROOT, source_commit), sort_keys=True,
                                    separators=(',', ':')).encode())
    records = {}
    for name, selector, filters, expected_count in TESTS:
        target_name = selector[selector.index('--test') + 1] if '--test' in selector else 'tdns_resolver'
        prefix = ['cargo', '+1.99.1', 'test', '--release', '--locked', '--offline', *selector]
        build_command = [*prefix, '--no-run', '--message-format=json']
        build = subprocess.run(build_command, cwd=ROOT, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, check=True)
        binary = binary_from_build(build.stdout, target_name)
        command = [*prefix, *filters]
        result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, check=True)
        names, test_result = test_summary(result.stdout)
        if expected_count is not None and test_result['passed'] != expected_count:
            raise ValueError(f'{name} passed {test_result["passed"]} tests; expected {expected_count}')
        log_path = output_dir / f'{name}.log'
        log_path.write_text(result.stdout)
        records[name] = dict(
            build_command=build_command,
            build_log_sha256=sha256(build.stdout.encode()),
            command=command,
            test_result=test_result,
            test_names_sha256=sha256(json.dumps(sorted(names), separators=(',', ':')).encode()),
            test_binary_sha256=sha256(binary.read_bytes()),
            log_sha256=sha256(result.stdout.encode()),
        )
    report = dict(schema='technitiumdns-rs.forwarding-regression-capture.v1',
                  source_commit=source_commit, current_runtime_source_sha256=runtime_sha,
                  tests=records)
    (output_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    result = capture(args.output_dir.resolve())
    print(json.dumps(result, sort_keys=True))
