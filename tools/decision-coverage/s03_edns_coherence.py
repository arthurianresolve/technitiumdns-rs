#!/usr/bin/env python3
"""Capture/replay the separate MSRV EDNS key-coherence witnesses."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
import s03_edns_coherence as proof

spec = spec_from_file_location('ecs_construction_capture', ROOT / 'tools/decision-coverage/s03_ecs_construction.py')
capture = module_from_spec(spec)
spec.loader.exec_module(capture)


def collect(folder, target, replay):
    if proof.construction.digest(Path(__file__)) != proof.construction.digest(ROOT / 'tools/decision-coverage/s03_edns_coherence.py'):
        raise ValueError('EDNS executing collector differs from its pinned source')
    if not replay:
        folder.mkdir(parents=True, mode=0o700)
    identity = proof.inputs(ROOT)
    manifest = str(ROOT / proof.PROBE / 'Cargo.toml')
    environment = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS='2', LC_ALL='C')
    proof.locks(ROOT)
    command = lambda args, label: capture.command(args, folder, label, environment, replay)
    cargo = ['cargo', '+1.99.1']
    common = ['--manifest-path', manifest, '--locked', '--offline']
    checks = {}
    for label, args in {
        'locked_build': cargo + ['build', '--release', '--bin', proof.NAME, *common, '--message-format', 'json'],
        'format': cargo + ['fmt', '--manifest-path', manifest, '--', '--check'],
        'strict_clippy': cargo + ['clippy', '--release', '--bin', proof.NAME, *common, '--', '-D', 'warnings'],
    }.items():
        row = command(args, label)
        proof.require(row['exit'] == 0, label + ' failed: ' + row['stderr'])
        checks[label] = True
    binary = target / 'release' / proof.NAME
    artifacts = capture.messages(json.loads((folder / 'locked_build.json').read_bytes()))
    proof.require(len([row for row in artifacts if row.get('reason') == 'compiler-artifact'
                       and row.get('executable') == str(binary)]) == 1, 'positive executable artifact missing')
    features = {row['target']['name']: row['features'] for row in artifacts if row.get('reason') == 'compiler-artifact'
                and row['target']['name'] in ('hickory_proto', 'tdns_wire')}
    toolchain = {}
    for tool in ('rustc', 'cargo'):
        version = command([tool, '+1.99.1', '--version'], tool + '-version')
        location = command(['rustup', 'which', '--toolchain', '1.99.1', tool], tool + '-location')
        proof.require(version['exit'] == location['exit'] == 0 and not version['stderr'] and not location['stderr'],
                      'toolchain identity unavailable')
        toolchain[tool] = version['stdout'].strip()
        toolchain[tool + '_sha256'] = proof.construction.digest(Path(location['stdout'].strip()))
    read = lambda name: json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())
    source, shared, crosswalk = (read(name) for name in ('source-syntax', 'shared-inventory', 'source-crosswalk'))
    report = dict(schema='technitiumdns-rs.s03-edns-coherence.v1', inputs=identity, review_status=proof.STATUS,
                  scope_status=proof.SCOPE, claim=proof.CLAIM, assumptions=proof.ASSUMPTIONS, proposals=proof.PROPOSALS,
                  accepted_infeasibility=False, daemon_pair_credit=[], release_denominator=None,
                  release_coverage_percent=None, source_commit=source['source_commit'], daemon_binary_sha256=source['binary_sha256'],
                  source_review=proof.source_review(ROOT, source, shared, crosswalk), lock=proof.locks(ROOT),
                  toolchain=toolchain, probe_binary_sha256=proof.construction.digest(binary), build_features=features,
                  checks=checks, trials=[])
    for trial in range(2):
        observations = {}
        for case in proof.CASES:
            row = command([str(binary), case], case.replace('/', '-') + '-' + str(trial))
            observations[case] = dict(exit=row['exit'], stderr=row['stderr'], observation=json.loads(row['stdout']))
        report['trials'].append(observations)
    proof.require(identity == proof.inputs(ROOT), 'capture inputs changed during collection')
    proof.validate(ROOT, source, shared, crosswalk, report)
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    output = folder / 'edns-coherence.json'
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
    args = parser.parse_args()
    result = collect(args.directory.resolve(), args.target.resolve(), args.replay)
    print(proof.validate(ROOT, json.loads((ROOT / 'evidence/s03/current/source-syntax.json').read_bytes()),
                         json.loads((ROOT / 'evidence/s03/current/shared-inventory.json').read_bytes()),
                         json.loads((ROOT / 'evidence/s03/current/source-crosswalk.json').read_bytes()), result))
