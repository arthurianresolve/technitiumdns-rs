#!/usr/bin/env python3
"""Run the frozen signed ECS schedules and retain both fresh build identities."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch

import replay_signed_ecs_overlap as replay
from native_stock_build import project_artifacts


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capture(work, target):
    if work.exists() or target.resolve() == replay.ROOT / 'target':
        raise ValueError('use a new capture directory and an explicit reference target')
    work.mkdir(parents=True)
    environment = os.environ | dict(CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0',
                                    CARGO_PROFILE_DEV_DEBUG='0', CARGO_BUILD_JOBS='2')
    original = subprocess.check_output
    builds = []

    def retained(command, **kwargs):
        if command[:3] != ['cargo', '+1.99.1', 'build'] or '--message-format=json' not in command:
            return original(command, **kwargs)
        source = Path(kwargs['cwd']).resolve()
        folder = work / f'build-{len(builds)}'
        folder.mkdir()
        metadata = json.loads(original(['cargo', '+1.99.1', 'metadata', '--locked', '--offline',
                                        '--format-version=1'], cwd=source, env=environment))
        packages = sorted({f'{row["name"]}@{row["version"]}' for row in metadata['packages']
                           if row['source'] is None and
                           Path(row['manifest_path']).resolve().is_relative_to(source)})
        with (folder / 'clean.log').open('w') as log:
            subprocess.run(['cargo', '+1.99.1', 'clean',
                            *[arg for package in packages for arg in ('-p', package)]],
                           cwd=source, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)
        with (folder / 'build.log').open('w') as log:
            output = original(command, **(kwargs | {'env': environment, 'stderr': log}))
        (folder / 'artifacts.jsonl').write_text(output)
        messages = [json.loads(line) for line in output.splitlines()]
        artifacts = project_artifacts(messages, source)
        binaries = [Path(row['executable']) for row in messages
                    if row.get('executable') and row['target']['name'] == 'tdnsd']
        if len(binaries) != 1:
            raise ValueError('ambiguous signed ECS daemon')
        shutil.copy2(binaries[0], folder / 'tdnsd')
        (folder / 'pool.rs').write_bytes((source / replay.POOL).read_bytes())
        builds.append(dict(binary_sha256=sha(folder / 'tdnsd'),
                           compiler_messages_sha256=sha(folder / 'artifacts.jsonl'),
                           build_log_sha256=sha(folder / 'build.log'),
                           clean_log_sha256=sha(folder / 'clean.log'),
                           pool_sha256=sha(folder / 'pool.rs'), project_artifacts=artifacts,
                           profile='dev', features=['tdns-resolver/fixture-roots']))
        return output

    with patch.dict(os.environ, environment), patch.object(subprocess, 'check_output', retained):
        records = replay.capture([(transport, schedule) for transport in ('dot', 'doh')
                                  for schedule in replay.SCHEDULES])
    if len(builds) != 2 or builds[0]['binary_sha256'] == builds[1]['binary_sha256']:
        raise ValueError('stock and observer builds must have separate executable identities')
    for record in records:
        for role, build in zip(('stock', 'observer'), builds):
            if record[role]['daemon_sha256'] != build['binary_sha256']:
                raise ValueError('captured daemon differs from retained executable')
        (work / f'ecs-{record["transport"]}-{record["schedule"]}.json').write_text(
            json.dumps(record, indent=2) + '\n')
    (work / 'builds.json').write_text(json.dumps(builds, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    capture(args.work.resolve(), args.target.resolve())
