#!/usr/bin/env python3
"""Build the default workspace once and run two disjoint Cargo test selections."""

from concurrent.futures import ThreadPoolExecutor
import json
import shutil
import subprocess
import sys
from tempfile import TemporaryFile

from run_workspace_tests import ROOT, run, test_environment


# Keep the longer daemon schedules together. New test targets join the other
# group automatically. Cargo selects all packages sharing a target name.
LONG_TESTS = {'blocking', 'forwarding_config', 'q046_resource_comparison', 'resolver_failure'}


def selections(messages):
    names = set()
    kinds = set()
    for row in messages:
        if row['reason'] != 'compiler-artifact' or not row.get('executable') or not row['profile']['test']:
            continue
        target = row['target']
        if len(target['kind']) != 1:
            return None
        kind = target['kind'][0]
        if kind == 'test':
            names.add(target['name'])
        else:
            kinds.add(kind)
    if kinds != {'lib', 'bin'} or not names & LONG_TESTS:
        # An unfamiliar test harness must still run under Cargo's defaults.
        return None

    def tests(group):
        return [arg for name in sorted(group) for arg in ('--test', name)]

    return (['--workspace', *tests(names & LONG_TESTS)],
            ['--workspace', '--lib', '--bins', *tests(names - LONG_TESTS)])


def main():
    with test_environment() as env:
        build = subprocess.run(
            ['cargo', '+1.99.1', 'test', '--locked', '--offline', '--workspace',
             '--no-run', '--message-format=json-render-diagnostics'],
            cwd=ROOT, env=env, stdout=subprocess.PIPE)
    if build.returncode:
        return build.returncode if build.returncode > 0 else 128 - build.returncode
    groups = selections(map(json.loads, build.stdout.splitlines()))
    if groups is None:
        return run([])
    # Keep one group live and spool the other so daemon logs cannot split
    # another harness's result lines. Always publish both, including failures.
    with TemporaryFile() as output, ThreadPoolExecutor(max_workers=1) as pool:
        background = pool.submit(run, groups[1], output=output)
        first = run(groups[0])
        second = background.result()
        output.seek(0)
        shutil.copyfileobj(output, sys.stdout.buffer)
    # Explicit target selection omits the workspace's documentation tests.
    docs = run(['--workspace', '--doc'])
    return first or second or docs


if __name__ == '__main__':
    raise SystemExit(main())
