#!/usr/bin/env python3
"""Replay registered checks independently and keep input freshness separate from results."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from evidence_freshness import REGISTRY, ROOT, assess, git, revision


HISTORY = 'q042-shared-host-performance-history'
DEPLOYMENT = 'q042-target-host-qualification'
PERFORMANCE = 'tools/perf/verify_performance_campaign.py'
# These command-line entry points perform additional work beyond verify().
COMMANDS = {
    's05-followups': 'tools/reference/verify_s05_followups.py',
    's03-udp-wire-limits': 'tools/reference/verify_udp_fuzz_run.py',
    's05-adaptive-health-regressions': 'tools/reference/verify_adaptive_health_regressions.py',
    HISTORY: PERFORMANCE,
    DEPLOYMENT: PERFORMANCE,
}


def command(row):
    """Use each checker's strict default, including archive pins and current source checks."""
    name, path = row['id'], row['checker']
    if name in COMMANDS:
        if path != COMMANDS[name]:
            raise ValueError(f'{name} has an unexpected checker')
        return [sys.executable, '-B', path]
    if not re.fullmatch(r'tools/reference/[a-z][a-z0-9_]*\.py', path):
        raise ValueError(f'invalid checker path for {name}')
    # Some CLIs allow a single unpinned report. The integrated verifier calls
    # their zero-argument verify() instead. Use a fresh interpreter per check.
    return [sys.executable, '-B', '-c',
            "import importlib, sys; sys.path.insert(0, 'tools/reference'); "
            "print(importlib.import_module(sys.argv[1]).verify())", Path(path).stem]


def replay(rows, run=subprocess.run):
    """Continue after rejection. A valid plan documenting missing inputs cannot pass deployment."""
    results = []
    performance = None
    for row in rows:
        name = row['id']
        args = command(row)
        if name in (HISTORY, DEPLOYMENT) and performance is not None:
            result = performance
        else:
            result = run(args, cwd=ROOT, capture_output=True, text=True)
            if name in (HISTORY, DEPLOYMENT):
                performance = result
        status = 'failed' if result.returncode else 'passed'
        if status == 'passed' and name == DEPLOYMENT:
            plan = json.loads(result.stdout)
            if plan['target_host_campaign'] != 'qualified' or plan['target_qualification_credit'] != 1:
                status = 'unqualified'
        if row['missing_inputs']:
            status = 'missing_inputs'
        results.append(dict(id=name, inputs=row['status'], result=status))
        print(f'{name} {status}', file=sys.stderr, flush=True)
        if status != 'passed':
            print(result.stdout, result.stderr, file=sys.stderr)
    return results


def clean_revision():
    if (git(ROOT, 'status', '--porcelain', '--untracked-files=all')
            or git(ROOT, 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo')):
        raise ValueError('replay requires a clean checkout, including Cargo configuration')
    return revision(ROOT, 'HEAD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--only', action='append', metavar='ID', help='repeat to select individual campaigns')
    args = parser.parse_args()
    try:
        candidate = clean_revision()
        report = assess(ROOT, json.loads(REGISTRY.read_bytes()), candidate, working_tree=False)
        rows = report['campaigns']
        selected = set(args.only or [row['id'] for row in rows])
        if not selected or selected - {row['id'] for row in rows}:
            raise ValueError('empty selection or unknown campaign ID')
        results = replay([row for row in rows if row['id'] in selected])
        if clean_revision() != candidate:
            raise ValueError('candidate changed during replay')
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'Cannot replay campaigns: {error}\n')
    print(json.dumps(dict(schema=1, candidate=candidate, campaigns=results), indent=2))
    return int(any(row['result'] != 'passed' for row in results))


if __name__ == '__main__':
    sys.exit(main())
