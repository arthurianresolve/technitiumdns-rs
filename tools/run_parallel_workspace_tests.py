#!/usr/bin/env python3
"""Build the default workspace once and run two disjoint Cargo test selections."""

from concurrent.futures import ThreadPoolExecutor
import json
import subprocess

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
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(run, groups)
    # Explicit target selection omits the workspace's documentation tests.
    docs = run(['--workspace', '--doc'])
    return first or second or docs


if __name__ == '__main__':
    raise SystemExit(main())
