#!/usr/bin/env python3
"""Capture/replay MSRV safe-API witnesses and compiler privacy rejections."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
import s03_ecs_construction as proof


def command(args, folder, label, environment, replay):
    path = folder / (label + '.json')
    if not replay:
        result = subprocess.run(args, cwd=ROOT, env=environment, capture_output=True, timeout=300)
        path.write_text(json.dumps(dict(command=[str(arg) for arg in args], exit=result.returncode,
                                       stdout=result.stdout.decode(), stderr=result.stderr.decode())))
    row = json.loads(path.read_bytes())
    proof.require(row['command'] == [str(arg) for arg in args], 'retained command changed')
    return row


def messages(row):
    return [json.loads(line) for line in row['stdout'].splitlines() if line.strip()]


def collect(folder, target, replay):
    if not replay:
        folder.mkdir(parents=True, mode=0o700)
    environment = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS='2', LC_ALL='C')
    identity = proof.inputs(ROOT)
    proof.lock_check(ROOT)
    manifest = str(ROOT / proof.PROBE / 'Cargo.toml')
    cargo = ['cargo', '+1.99.1']
    common = ['--manifest-path', manifest, '--locked', '--offline']
    checks = {}
    commands = {
        'locked_build': cargo + ['build', '--release', '--bin', 'tdns-ecs-construction-probe', *common,
                                 '--message-format', 'json'],
        'format': cargo + ['fmt', '--manifest-path', manifest, '--', '--check'],
        'strict_clippy': cargo + ['clippy', '--release', '--bin', 'tdns-ecs-construction-probe',
                                  *common, '--', '-D', 'warnings'],
    }
    for label, args in commands.items():
        result = command(args, folder, label, environment, replay)
        proof.require(result['exit'] == 0, label + ' failed: ' + result['stderr'])
        checks[label] = True
    binary = target / 'release/tdns-ecs-construction-probe'
    builds = [row for row in messages(json.loads((folder / 'locked_build.json').read_bytes()))
              if row.get('reason') == 'compiler-artifact' and row.get('executable') == str(binary)]
    proof.require(len(builds) == 1, 'positive build did not identify primary executable')
    toolchain = {}
    for tool in ('rustc', 'cargo'):
        version = command([tool, '+1.99.1', '--version'], folder, tool + '-version', environment, replay)
        location = command(['rustup', 'which', '--toolchain', '1.99.1', tool], folder,
                           tool + '-location', environment, replay)
        proof.require(version['exit'] == location['exit'] == 0 and not version['stderr']
                      and not location['stderr'], 'toolchain identity unavailable')
        toolchain[tool] = version['stdout'].strip()
        toolchain[tool + '_sha256'] = proof.digest(Path(location['stdout'].strip()))
    source = json.loads((ROOT / 'evidence/s03/current/source-syntax.json').read_bytes())
    report = dict(schema='technitiumdns-rs.s03-ecs-construction.v1', inputs=identity,
                  review_status=proof.STATUS, scope_status=proof.SCOPE, proposed_invariant=proof.CLAIM,
                  assumptions=proof.ASSUMPTIONS, remaining_gaps=proof.GAPS, accepted_infeasibility=False,
                  daemon_pair_credit=[], release_denominator=None, release_coverage_percent=None,
                  source_commit=source['source_commit'], daemon_binary_sha256=source['binary_sha256'],
                  source_review=proof.source_review(ROOT, source), lock=proof.lock_check(ROOT),
                  toolchain=toolchain, probe_binary_sha256=proof.digest(binary), checks=checks,
                  trials=[], privacy_controls={})
    for trial in range(2):
        observations = {}
        for case in proof.CASES:
            row = command([str(binary), case], folder, case.replace('/', '-') + '-' + str(trial), environment, replay)
            observations[case] = dict(exit=row['exit'], stderr=row['stderr'], observation=json.loads(row['stdout']))
        report['trials'].append(observations)
    for label in proof.CONTROLS:
        row = command(cargo + ['check', '--bin', label, '--features', 'private-access-controls',
                               *common, '--message-format', 'json'], folder, label, environment, replay)
        report['privacy_controls'][label] = proof.diagnostic_control(messages(row), label, row['exit'])
    proof.require(identity == proof.inputs(ROOT), 'capture inputs changed during collection')
    proof.validate(ROOT, source, report)
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    output = folder / 'ecs-construction.json'
    if replay:
        proof.require(output.read_text() == encoded, 'raw replay differs')
    else:
        output.write_text(encoded)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--target', type=Path, default=ROOT / '.reference/ecs-construction-target')
    parser.add_argument('--replay', action='store_true')
    arguments = parser.parse_args()
    result = collect(arguments.directory.resolve(), arguments.target.resolve(), arguments.replay)
    print(proof.validate(ROOT, json.loads((ROOT / 'evidence/s03/current/source-syntax.json').read_bytes()), result))
