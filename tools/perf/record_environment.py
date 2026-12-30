#!/usr/bin/env python3
"""Write a privacy-conscious, content-addressed performance build environment."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = 'technitiumdns-rs.performance-environment.v1'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return None


def run(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, stderr=subprocess.STDOUT, text=True).strip()


def digest_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def cpu_model():
    text = read('/proc/cpuinfo') or ''
    for line in text.splitlines():
        if line.lower().startswith(('model name', 'hardware', 'processor name')):
            return line.split(':', 1)[-1].strip()
    return platform.processor() or None


def cpu_policies():
    policies = []
    for path in sorted(Path('/sys/devices/system/cpu/cpufreq').glob('policy*')):
        policies.append({
            'policy': path.name,
            'governor': read(path / 'scaling_governor'),
            'minimum_khz': read(path / 'scaling_min_freq'),
            'maximum_khz': read(path / 'scaling_max_freq'),
        })
    return policies


def cgroup_limits():
    return {
        'cpu_max': read('/sys/fs/cgroup/cpu.max'),
        'cpuset_cpus_effective': read('/sys/fs/cgroup/cpuset.cpus.effective'),
        'memory_max_bytes': read('/sys/fs/cgroup/memory.max'),
    }


def dirty_identity(root):
    output = subprocess.check_output(
        ['git', 'status', '--porcelain=v1', '-z', '--untracked-files=all'], cwd=root)
    paths = [part for part in output.split(b'\0') if part]
    return {'clean': not paths, 'path_count': len(paths), 'path_list_sha256': sha256(output)}


def artifact_identity(label, path, root):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', label):
        raise ValueError(f'invalid artifact label: {label}')
    path = Path(path).resolve()
    if not path.is_file():
        raise ValueError(f'artifact is not a file: {label}')
    try:
        location = path.relative_to(root).as_posix()
    except ValueError:
        # Runner-temporary executables are identified by their digest and role,
        # never by an absolute path that can expose a host-specific directory.
        location = None
    return {'repository_path': location, 'filename': path.name,
            'size_bytes': path.stat().st_size, 'sha256': digest_file(path)}


def parse_artifact(value):
    label, separator, path = value.partition('=')
    if not separator or not label or not path:
        raise ValueError('artifacts must use LABEL=PATH')
    return label, path


def host_environment():
    """Capture identical host fields for the Rust build and the pinned .NET reference."""
    try:
        affinity = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        affinity = None
    try:
        load_average = list(os.getloadavg())
    except (AttributeError, OSError):
        load_average = None

    return {
        'os': platform.system(),
        'os_release': platform.release(),
        'architecture': platform.machine(),
        'cpu_model': cpu_model(),
        'logical_cpu_count': os.cpu_count(),
        'process_affinity': affinity,
        'cpu_policies': cpu_policies(),
        'cgroup_limits': cgroup_limits(),
        'load_average_at_capture': load_average,
        'python': platform.python_version(),
        'github_actions_runner': os.environ.get('GITHUB_ACTIONS') == 'true',
    }


def collect(artifacts, *, root=ROOT, scope, profile, build_commands, rustflags=''):
    root = Path(root).resolve()
    if not build_commands or any(not command or '\n' in command or '\r' in command
                                 for command in build_commands):
        raise ValueError('build commands must be nonempty single-line strings')
    if '\n' in rustflags or '\r' in rustflags:
        raise ValueError('rustflags must be a single-line string')
    source_commit = run('git', 'rev-parse', '--verify', 'HEAD^{commit}', cwd=root)
    environment = host_environment()
    record = {
        'schema': SCHEMA,
        'scope': scope,
        'captured_at_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'source': {
            'commit': source_commit,
            'branch': run('git', 'branch', '--show-current', cwd=root) or None,
            'crates_tree': run('git', 'rev-parse', 'HEAD:crates', cwd=root),
            'vendor_tree': run('git', 'rev-parse', 'HEAD:vendor', cwd=root),
            'dirty': dirty_identity(root),
        },
        'build': {
            'profile': profile,
            'commands': list(build_commands),
            'rustflags': rustflags,
            'cargo_build_jobs': os.environ.get('CARGO_BUILD_JOBS'),
            'toolchain': run('rustc', '+1.99.1', '-vV', cwd=root),
            'cargo': run('cargo', '+1.99.1', '--version', cwd=root),
            'cargo_lock_sha256': digest_file(root / 'Cargo.lock'),
            'artifacts': {label: artifact_identity(label, path, root)
                          for label, path in artifacts},
        },
        'environment': environment,
        'privacy': 'No hostname, network address, environment variables, or absolute artifact path is recorded.',
    }
    canonical = json.dumps(record, sort_keys=True, separators=(',', ':')).encode()
    record['environment_id'] = sha256(canonical)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', action='append', required=True, metavar='LABEL=PATH')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--scope', choices=('shared-host-loopback-diagnostic', 'comparative-benchmark',
                                             'reference-platform', 'target-host-qualification'),
                        required=True)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--build-command', action='append', required=True)
    parser.add_argument('--rustflags', default='')
    args = parser.parse_args()
    try:
        artifacts = [parse_artifact(item) for item in args.artifact]
        if len({label for label, _ in artifacts}) != len(artifacts):
            raise ValueError('artifact labels must be unique')
        output = args.output.resolve()
        if output.exists():
            raise ValueError('preserving existing environment record')
        record = collect(artifacts, scope=args.scope, profile=args.profile,
                         build_commands=args.build_command, rustflags=args.rustflags)
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('x', encoding='utf-8') as destination:
            destination.write(json.dumps(record, indent=2) + '\n')
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(2, f'Cannot record performance environment: {error}\n')
    print(json.dumps({'environment_id': record['environment_id'],
                      'source_commit': record['source']['commit'],
                      'artifact_sha256': {name: item['sha256']
                                          for name, item in record['build']['artifacts'].items()}},
                     sort_keys=True))


if __name__ == '__main__':
    main()
