#!/usr/bin/env python3
"""Record or replay a paired scanner-versus-hybrid ECS cache trial."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys

import ecs_prefix_profile as profile

ROOT = profile.ROOT
BASELINE_COMMIT = '10f2e50cd96cf6c200478852f1ad4c6db86b8b09'
BASELINE_SOURCE = 'crates/tdns-cache/src/lib.rs'
HARNESS = 'tools/perf/ecs_hybrid_profile.py'
FOLDER = ROOT / 'evidence/s05/ecs-hybrid-trial'


def library(role: str) -> str:
    if role == 'scan':
        source = subprocess.check_output(
            ['git', 'show', f'{BASELINE_COMMIT}:{BASELINE_SOURCE}'],
            cwd=ROOT,
            text=True,
        )
    elif role == 'index':
        source = (ROOT / BASELINE_SOURCE).read_text()
    else:
        raise ValueError(f'unknown MI-028 trial role: {role}')
    return source + profile.MEASURE_VECTOR


@contextmanager
def configured_profile():
    original_library = profile.library
    original_inputs = profile.INPUTS
    profile.library = library
    profile.INPUTS = (*original_inputs, HARNESS)
    try:
        yield
    finally:
        profile.library = original_library
        profile.INPUTS = original_inputs


def record(folder: Path) -> None:
    with configured_profile():
        profile.record(folder)
    report_path = folder / 'report.json'
    report = json.loads(report_path.read_bytes())
    baseline = subprocess.check_output(
        ['git', 'show', f'{BASELINE_COMMIT}:{BASELINE_SOURCE}'],
        cwd=ROOT,
    )
    report['comparison_baseline_commit'] = BASELINE_COMMIT
    report['comparison_baseline_source_sha256'] = profile.sha256(baseline)
    report['candidate'] = 'hybrid_sorted_prefix_threshold_16'
    report_path.write_text(json.dumps(report, indent=2) + '\n')


def verify(folder: Path = FOLDER) -> dict:
    with configured_profile():
        summary = profile.verify(folder)
    report = json.loads((folder / 'report.json').read_bytes())
    require(report.get('comparison_baseline_commit') == BASELINE_COMMIT,
            'MI-028 comparison baseline differs')
    baseline = subprocess.check_output(
        ['git', 'show', f'{BASELINE_COMMIT}:{BASELINE_SOURCE}'],
        cwd=ROOT,
    )
    require(report.get('comparison_baseline_source_sha256') == profile.sha256(baseline),
            'MI-028 comparison baseline source differs')
    require(report.get('candidate') == 'hybrid_sorted_prefix_threshold_16',
            'MI-028 hybrid candidate identity differs')
    if subprocess.run(
        ['git', 'merge-base', '--is-ancestor', BASELINE_COMMIT, report['source_commit']],
        cwd=ROOT,
        check=False,
    ).returncode:
        raise ValueError('MI-028 comparison baseline is not an ancestor of the candidate')
    return {**summary, 'candidate': report['candidate'], 'threshold': 16}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='capture into a new directory')
    parser.add_argument('--folder', type=Path, default=FOLDER)
    args = parser.parse_args()
    try:
        folder = args.folder.resolve()
        if args.record:
            record(folder)
        print(json.dumps(verify(folder), indent=2))
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'MI-028 hybrid trial rejected: {error}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
