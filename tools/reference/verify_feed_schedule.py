"""Verify recorded feed timing evidence without binaries or a new timer run."""

import json
from pathlib import Path
import subprocess

from compare_feed_schedule import compare, phase_controls, sha
from compare_policy_lists import require
from runtime_source import same_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s04/feed-schedule'
PINS = {
    'manifest.json': 'a226a8dde8e9182f98cc146fd770933ac21bf33abc78247e811cf8c713373f23',
    'report.json': '3670b697800dc2ae1f59ac5947ba57869a9fc4b821358e2d359be13f5c5a108a',
}
PRODUCERS = {
    'original-hour': '24721e78cb98f70bd11035c3278d3e3a3fa8a731',
    'original-warm': '94f01b3ea720f09bd5234e98993d6ed380f4002a',
    'rust-hour': '6b3716d94ba0182a13ecf3c303b96a818709e6aa',
    'rust-phase-control': '0daf5ba8b0d55e1d5ccad3bc29eb0a7435c9bfbc',
}
RUNTIME_SOURCE = '4320912140415d6e3301211c1f724cf86d815970'
PREFIXES = {'original-hour': 'elapsed-hour', 'original-warm': 'warm-restart',
            'rust-hour': 'rust-elapsed-hour', 'rust-phase-control': 'phase-control'}


def read(path):
    return json.loads(path.read_bytes())


def assembly_control(control):
    require(control['exit_code'] == -6 and control['assembly_control_rejected'] is True
            and control['stdout_sha256'] == sha(b'')
            and control['expected_message'] == 'Reference assembly digest mismatch: DnsServerCore',
            'feed schedule assembly-substitution control differs')


def verify(folder=FOLDER):
    for name, digest in PINS.items():
        require(sha((folder / name).read_bytes()) == digest, 'feed schedule publication digest differs')
    manifest = read(folder / 'manifest.json')
    require(type(manifest['schema']) is int and manifest['schema'] == 1
            and manifest['case'] == 'S04-LISTS-001/feed-schedule'
            and set(manifest['groups']) == set(PRODUCERS), 'feed schedule producer groups differ')
    build_path = folder / 'rust-build.json'
    require(sha(build_path.read_bytes()) == manifest['rust_build_sha256'],
            'feed schedule Rust build digest differs')
    build = read(build_path)
    require(build['source_commit'] == RUNTIME_SOURCE and build['role'] == 'stock'
            and build['exit_code'] == 0 and build['rustc'].startswith('rustc 1.99.1 ')
            and build['features'] == ['tdns-resolver/fixture-roots'],
            'feed schedule runtime build identity differs')
    validate_runtime_source(build['runtime_source'], ROOT, RUNTIME_SOURCE, require_current=False)
    runs, changed, pids, runners = {}, {}, set(), set()
    for key, group in manifest['groups'].items():
        source = group['source_commit']
        require(source == PRODUCERS[key] and group['entry'] in group['source_sha256'],
                'feed schedule capture source identity differs')
        changed[key] = []
        for path, digest in group['source_sha256'].items():
            raw = subprocess.check_output(['git', 'show', source + ':' + path], cwd=ROOT)
            require(sha(raw) == digest, 'feed schedule committed capture input differs')
            if not (ROOT / path).is_file() or sha((ROOT / path).read_bytes()) != digest:
                changed[key].append(path)
        execution = group['execution']
        require(execution.get('producer_source_commit', execution.get('source_commit')) == source,
                'feed schedule execution producer differs')
        require(len(execution['executions']) == 2, 'feed schedule execution repeats differ')
        rows = sorted(execution['executions'], key=lambda row: row['repeat'])
        require([row['repeat'] for row in rows] == [1, 2], 'feed schedule execution repeat identity differs')
        runs[key] = []
        for repeat, row in enumerate(rows, 1):
            name = f'{PREFIXES[key]}-{repeat}.json'
            path = folder / key / name
            require(row['output'] == name and row['exit_code'] == 0 and sha(path.read_bytes()) == row['sha256'],
                    'feed schedule observation or execution differs')
            run = read(path)
            if key.startswith('original'):
                runners.add(execution['runner_sha256'])
            else:
                require(run['daemon_sha256'] == execution['daemon_sha256'] == build['binary_sha256']
                        and execution['daemon_source_commit'] == RUNTIME_SOURCE,
                        'feed schedule daemon provenance differs')
            for process in run['processes']:
                pid = process['pid'] if key.startswith('original') else process
                require(pid not in pids, 'feed schedule process reused across evidence groups')
                pids.add(pid)
            runs[key].append(run)
        if key == 'rust-phase-control':
            for row in rows:
                command = row['command']
                require(command[-2:] == ['--interval-seconds', '5'],
                        'feed schedule short control command differs')
        else:
            frozen = group['frozen']
            require(frozen['source_commit'] == source
                    and frozen['observation_sha256'] == {row['output']: row['sha256'] for row in rows}
                    and frozen['reference_processes' if key.startswith('original') else 'rust_processes'] == 4,
                    'feed schedule frozen observations differ')
        if key.startswith('original'):
            require(group['sdk'] == '10.0.405' and group['runtime'] == '10.0.16',
                    'feed schedule SDK/runtime differs')
            assembly_control(group['assembly_control'])
    require(len(pids) == 16 and len(runners) == 1, 'feed schedule distinct processes or reference runner differ')
    for path in ('tools/reference/FeedPeriodic/Program.cs', 'tools/reference/FeedPeriodic/FeedPeriodic.csproj'):
        require(manifest['groups']['original-hour']['source_sha256'][path]
                == manifest['groups']['original-warm']['source_sha256'][path],
                'feed schedule unchanged original host differs')
    result = dict(**compare(runs['original-hour'], runs['original-warm'], runs['rust-hour']),
                  observer_controls=phase_controls(runs['rust-phase-control']))
    require(result == read(folder / 'report.json'), 'feed schedule independent comparison differs')
    return dict(result=result, current_changed_capture_inputs=changed,
                rust_full_runtime_matches_current=same_runtime_source(ROOT, RUNTIME_SOURCE, 'HEAD'),
                applicability='Recorded producer evidence; changed inputs and broader current integration require requalification')


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
