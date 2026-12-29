"""Audit six isolated Rust route captures and export only their normalized reports."""

import argparse
import gzip
import hashlib
import io
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys

from capture_process import collect_profiles
from compare_resolver_validation import same_record
from ecs_capture_slot import ecs_slot, wait_for_memory
from ecs_route_reports import POSITIONS
from replay_resolver_service import require


CAMPAIGNS = (
    'short_source_ecs', 'expired_short_source', 'expired_inside', 'short_source_views',
    'absent_peer_ecs_views', 'source_zero_routes', 'broad_expiry_routes', 'special_source_cap',
    'exact_overlap', 'broad_first', 'overlap_views', 'source_zero_views',
)
WITNESS_CAMPAIGNS = {'broad_first', 'overlap_views', 'source_zero_views'}


def validate_export_fields(report, campaign, role):
    fields = {'schema', 'case', 'schedule', 'role', 'position', 'source_commit', 'source_sha256',
              'tools', 'results', 'runtime_source', 'daemon_sha256', 'build'}
    if role == 'observer':
        fields.add('overlay_sha256')
    if campaign == 'source_zero_views':
        fields.add('capture_execution')
    require(set(report) == fields, 'unexpected ECS capture fields')
    trial_fields = {'transport', 'family', 'validating', 'kind', 'repeat', 'process', 'authority',
                    'replies', 'queries', 'retained', 'snapshots', 'route_controls', 'fallback_queries',
                    'fallback_connections', 'fallback_exchanges', 'fallback_snapshots', 'connections',
                    'encrypted_exchanges', 'fixture_chain_verified', 'anchor_sha256', 'certificate_sha256',
                    'namespace', 'outer_namespace', 'interfaces', 'raw_capture_sha256', 'loaded_assemblies',
                    'runtime', 'framework'}
    require(all(set(row) == trial_fields for row in report['results']), 'unexpected ECS trial fields')


@ecs_slot()
def audit_records(campaign, raw_root, executables):
    require(campaign in CAMPAIGNS, 'unknown ECS route campaign')
    require(set(executables) == {'stock', 'observer'}, 'expected stock and observer executables')
    from audit_short_source_ecs import audit_capture

    verifier = import_module('verify_' + campaign)
    audit = import_module('audit_' + campaign)
    reports, witnesses, ids, sources = {}, [], set(), set()
    for role in ('stock', 'observer'):
        binary = executables[role]
        with binary.open('rb') as stream:
            binary_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        build = None
        for position in POSITIONS:
            key = f'{role}-{position}'
            path = raw_root / f'{campaign}-{key}'
            report = json.loads((path / 'report.json').read_bytes())
            validate_export_fields(report, campaign, role)
            found = verifier.validate(report, role, position)
            require(ids.isdisjoint(found), 'ECS route capture reused a process')
            ids.update(found)
            require(report['source_commit'] == report['build']['source_commit'], 'ECS build producer differs')
            sources.add(report['source_commit'])
            require(binary_digest == report['daemon_sha256'], 'ECS route executable differs')
            if build is None:
                build = report['build']
            require(same_record(build, report['build']), 'ECS route build changed between positions')

            def check_trial(row, folder, trial_role, trial_position):
                require(same_record(row, json.loads((folder / 'report.json').read_bytes())),
                        'ECS trial differs from capture report')
                witness = audit.audit_trial(row, folder, trial_role, trial_position)
                require((witness is not None) == (campaign in WITNESS_CAMPAIGNS),
                        'ECS trial witness missing or unexpected')
                if witness is not None:
                    witnesses.append(dict(role=trial_role, position=trial_position,
                                          source_commit=report['source_commit'], witness=witness))

            audit_capture(report, path, check_trial)
            reports[key] = report
    require(len(sources) == 1, 'ECS route capture mixed producer commits')
    require(reports['stock-default']['daemon_sha256'] != reports['observer-default']['daemon_sha256'],
            'ECS route observer substituted for stock')
    return reports, witnesses


def checked_json(data):
    """Scan complete JSON values so private markers cannot straddle chunks."""
    encoded = json.dumps(data, separators=(',', ':')).encode()
    require(not any(marker in encoded for marker in (b'/home/', b'/tmp/', b'/dev/shm/', b'PRIVATE KEY',
                                                     b'password', b'Authorization:')),
            'unexpected local path or private data in ECS replay')
    return encoded


def export(path, data):
    """Compress one role and position at a time before creating the destination."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as archive:
        reports = isinstance(data, dict)
        require(reports or isinstance(data, list), 'expected ECS reports or witnesses')
        archive.write(b'{' if reports else b'[')
        for index, item in enumerate(data):
            if index:
                archive.write(b',')
            if reports:
                # Keep JSON's escaping for the position key and drop the outer braces.
                archive.write(memoryview(checked_json({item: data[item]}))[1:-1])
            else:
                archive.write(checked_json(item))
        archive.write(b'}\n' if reports else b']\n')
    compressed = buffer.getvalue()
    with path.open('xb') as stream:
        stream.write(compressed)
    print(hashlib.sha256(compressed).hexdigest(), path.name)


@ecs_slot(capture=True)
def capture_routes(campaign, raw_root, executables, observer_source, *, parallel_roles=False):
    """Finish both isolated roles at each position before starting the next one."""
    require(type(parallel_roles) is bool, 'parallel role selection must be boolean')
    require(campaign in CAMPAIGNS, 'unknown ECS route campaign')
    collector = Path(__file__).with_name(f'capture_{campaign}.py')
    require(collector.is_file() and observer_source.is_dir(), 'ECS collector or observer source missing')
    require(set(executables) == {'stock', 'observer'}, 'expected stock and observer executables')
    for binary in executables.values():
        require(binary.is_file() and binary.with_name('build.json').is_file(),
                'ECS daemon or adjacent build record missing')
    require(not executables['stock'].samefile(executables['observer']), 'ECS observer substituted for stock')
    if parallel_roles and campaign.endswith('_views'):
        print('Running ECS view captures serially to preserve trial deadlines.', file=sys.stderr)
        parallel_roles = False
    raw_root.mkdir(mode=0o700, parents=True)

    def collect(job):
        position, role = job
        binary = executables[role].absolute()
        output = raw_root / f'{campaign}-{role}-{position}'
        command = [sys.executable, '-B', str(collector), 'capture', '--role', role,
                   '--position', position, '--output', str(output.absolute()), '--daemon', str(binary),
                   '--build-info', str(binary.with_name('build.json'))]
        if role == 'observer':
            command.extend(['--observer-source', str(observer_source.absolute())])
        with output.with_suffix('.log').open('xb') as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)

    # Each collector keeps its own namespace, build, log and declared profile
    # workers. The position barrier also stops the series after a failed pair.
    for position in POSITIONS:
        jobs = [(position, role) for role in ('stock', 'observer')]
        if parallel_roles:
            wait_for_memory()
            collect_profiles(jobs, collect, workers=2)
        else:
            for job in jobs:
                wait_for_memory()
                collect(job)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('campaign', choices=CAMPAIGNS)
    parser.add_argument('raw_root', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--stock', type=Path, required=True)
    parser.add_argument('--observer', type=Path, required=True)
    parser.add_argument('--capture', type=Path, metavar='OBSERVER_SOURCE',
                        help='collect six isolated runs into a new private raw root before auditing')
    parser.add_argument('--parallel-roles', action='store_true',
                        help='pair stock and observer at each position except on view schedules (default: serial)')
    args = parser.parse_args()
    if args.parallel_roles and args.capture is None:
        parser.error('--parallel-roles requires --capture')
    executables = dict(stock=args.stock, observer=args.observer)
    if args.capture is not None:
        require(not args.output.exists(), 'ECS export destination already exists')
        capture_routes(args.campaign, args.raw_root, executables, args.capture,
                       parallel_roles=args.parallel_roles)
    reports, witnesses = audit_records(args.campaign, args.raw_root, executables)
    revision = reports['stock-default']['source_commit'][:8]
    count = sum(len(report['results']) for report in reports.values())
    require(len(witnesses) == (count if args.campaign in WITNESS_CAMPAIGNS else 0),
            'ECS replay includes only partial trial witnesses')
    args.output.mkdir()
    export(args.output / f'rust-{revision}.json.gz', reports)
    if witnesses:
        export(args.output / f'witnesses-{revision}.json.gz', witnesses)
    print(count, 'Rust route trials passed raw audit')


if __name__ == '__main__':
    main()
