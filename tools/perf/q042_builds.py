"""Named tdnsd build recipes shared by the MI-074 diagnostic and Q042 preflight."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import record_environment as recorder


ROOT = recorder.ROOT
# Each recipe names a Cargo profile and at most one allocator feature.
RECIPES = {
    'stock': ('release', None),
    'mimalloc': ('release', 'mimalloc'),
    'no-thp': ('release', 'mimalloc-no-thp'),
    'lto': ('release-optimized', None),
    'mimalloc-lto': ('release-optimized', 'mimalloc'),
    'no-thp-lto': ('release-optimized', 'mimalloc-no-thp'),
}


def command(name):
    profile, feature = RECIPES[name]
    args = ['cargo', '+1.99.1', 'build', '--locked', '--offline', '-p', 'tdnsd', '--bin', 'tdnsd']
    args.extend(['--release'] if profile == 'release' else ['--profile', profile])
    if feature:
        args.extend(['--features', feature])
    return args


def runtime_inputs():
    """Bind the actual working sources, including uncommitted candidate changes."""
    paths = subprocess.check_output(
        ['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--',
         'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'crates', 'vendor'], cwd=ROOT)
    digest = hashlib.sha256()
    for path in sorted(filter(None, paths.split(b'\0'))):
        digest.update(path + b'\0' + bytes.fromhex(recorder.digest_file(ROOT / os.fsdecode(path))))
    return dict(commit=recorder.run('git', 'rev-parse', 'HEAD'), runtime_sha256=digest.hexdigest(),
                lock_sha256=recorder.digest_file(ROOT / 'Cargo.lock'))


def build(folder):
    if any(key.startswith(('CARGO_PROFILE_', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTFLAGS',
                           'CARGO_BUILD_RUSTFLAGS', 'CARGO_BUILD_TARGET', 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS'))
           for key in os.environ):
        raise ValueError('remove custom Cargo profiles, target and Rust flags')
    folder.mkdir(parents=True, mode=0o700)
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), CARGO_INCREMENTAL='0')
    source = runtime_inputs()
    record = dict(source=source, dirty=recorder.dirty_identity(ROOT), builder=recorder.digest_file(Path(__file__)),
                  rustc=recorder.run('rustc', '+1.99.1', '-Vv'), cargo=recorder.run('cargo', '+1.99.1', '-V'),
                  incremental=False, jobs=env.get('CARGO_BUILD_JOBS'), builds={})
    for name, (profile, _) in RECIPES.items():
        cmd = command(name)
        print(' '.join(cmd), flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT, env=env)
        binary = folder / name
        shutil.copy2(folder / 'target' / profile / 'tdnsd', binary)
        record['builds'][name] = dict(command=cmd, sha256=recorder.digest_file(binary),
                                      size_bytes=binary.stat().st_size)
    if source != runtime_inputs() or len({b['sha256'] for b in record['builds'].values()}) != len(RECIPES):
        raise ValueError('sources changed or two recipes produced the same executable')
    (folder / 'builds.json').write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    build(parser.parse_args().folder.resolve())
