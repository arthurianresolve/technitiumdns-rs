"""Current-build signed ECS regression. Historical binary acceptance is separate."""
import json
from pathlib import Path
import subprocess

from compare_native_validation_ecs import (
    INPUT, REFERENCE, REVIEWED_REFERENCE, SCENARIOS, cryptography, difference_rows,
    read_run, require, sha, source_provenance, trial,
)


def main():
    require(sha(REFERENCE) == REVIEWED_REFERENCE, 'signed ECS original changed')
    require(cryptography.__version__ == '43.0.0', 'wrong independent signature verifier')
    inputs = json.loads(INPUT.read_bytes())
    original = json.loads(REFERENCE.read_bytes())
    folder = REFERENCE.parent
    baseline = json.loads((folder / 'resolver-validation-ecs-native-candidate-a.json').read_bytes())
    comparison = json.loads((folder / 'resolver-validation-ecs-native-comparison.json').read_bytes())
    paths = sorted(Path('.reference/q043-native-signed-runs').glob('run-*'))
    require(len(paths) == 2, 'expected two fresh runs')
    ids = set()
    binaries = []
    for path in paths:
        raw = read_run(path)
        manifest = raw['manifest']
        source_provenance(manifest)
        require(manifest['source_commit'] == subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], text=True).strip(), 'wrong source')
        require(manifest['rustc'].startswith('rustc 1.99.1 '), 'wrong compiler')
        hashes = {}
        for role in ('daemon', 'test', 'peer'):
            hashes[role] = sha(Path(manifest[role + '_binary']))
            require(hashes[role] == manifest[role + '_binary_sha256'], 'binary changed')
        binaries.append(hashes)
        ids.add(manifest['test_process'])
        for scenario in SCENARIOS:
            proc = raw['trials'][scenario]['process']
            ids.update([proc['daemon'], proc['peer']])
        typed = [trial(raw, name, inputs, original) for name in SCENARIOS]
        require(typed == baseline['trials'], 'client or peer behavior changed')
        differences = difference_rows(dict(trials=typed), original)
        require(differences == comparison['original_differences'], 'signed ECS differences changed')
    require(len(ids) == 10 and binaries[0] == binaries[1], 'process reuse or changed binary')
    print('signed ECS matched twice, 10 processes, 25 retained differences', binaries[0])


if __name__ == '__main__':
    main()
