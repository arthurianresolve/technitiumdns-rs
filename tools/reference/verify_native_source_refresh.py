"""Verify the versioned native refresh with its original, current-source comparators."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from compare_resolver_negative_candidate import validate_report


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s05/native-source-c2d4fbab'
MANIFEST_SHA256 = 'd8bd89132cdfcf7777eec77c05859ae0ba4fbf4b11cd2c3629116fd039a61195'


def compare(script, first, second):
    result = subprocess.run(
        [sys.executable, '-B', str(ROOT / 'tools/reference' / script),
         '--compare', first.relative_to(ROOT).as_posix(), second.relative_to(ROOT).as_posix()],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    require(result.returncode == 0, f'{script} rejected the refresh:\n{result.stderr}')
    return json.loads(result.stdout)


def verify(folder=FOLDER):
    data = (folder / 'manifest.json').read_bytes()
    require(hashlib.sha256(data).hexdigest() == MANIFEST_SHA256,
            'native refresh manifest changed')
    manifest = json.loads(data)
    require({path.name for path in folder.glob('*.json')}
            == {'manifest.json', *manifest['files']},
            'native refresh publication inventory differs')
    for name, digest in manifest['files'].items():
        require(hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest,
                f'native refresh publication digest differs: {name}')

    for row in manifest['native_schedules']:
        prefix = row['prefix']
        result = compare(
            f"replay_native_{row['name']}.py",
            folder / f'resolver-{prefix}-a.json',
            folder / f'resolver-{prefix}-b.json',
        )
        if row['pair'] != 'none':
            retained = json.loads((folder / f"resolver-{row['pair']}.json").read_bytes())
            for key, part in (('first_report', 'a'), ('second_report', 'b')):
                if key in result and result[key] != retained[key]:
                    name = f'resolver-{prefix}-{part}.json'
                    require(result[key] == (folder / name).relative_to(ROOT).as_posix()
                            and retained[key] == f'evidence/s05/{name}',
                            f"native refresh report relocation differs: {row['name']}")
                    result[key] = retained[key]
            if 'reports' in result:
                names = [f'resolver-{prefix}-{part}.json' for part in 'ab']
                require(result['reports'] == [(folder / name).relative_to(ROOT).as_posix()
                                              for name in names]
                        and retained['reports'] == [f'evidence/s05/{name}' for name in names],
                        f"native refresh report relocation differs: {row['name']}")
                result['reports'] = retained['reports']
            require(result == retained,
                    f"native refresh paired summary differs: {row['name']}")
        print(f"Native refresh verified: {row['name']}")

    compare('check_iterative_ecs_candidate.py',
            folder / 'resolver-iterative-unsolicited-ecs-candidate-a.json',
            folder / 'resolver-iterative-unsolicited-ecs-candidate-b.json')
    report = json.loads((folder / 'resolver-negative-daemon-candidate-c2d4fbab.json').read_bytes())
    validate_report(report)
    print('Native refresh verified: 19 native schedules, unsolicited ECS and signed-negative validation.')


if __name__ == '__main__':
    verify()
