"""Bind replay evidence to the complete committed Rust runtime, including vendors."""

from pathlib import Path
import subprocess

from compare_policy_lists import require


SOURCE_PATHS = (
    'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    '.cargo', 'tools/reference/runtime_source.py',
)


def objects(root, commit):
    entries = subprocess.check_output(
        ['git', 'ls-tree', '-z', commit, '--', *SOURCE_PATHS], cwd=root)
    result = dict.fromkeys(SOURCE_PATHS)
    for entry in filter(None, entries.split(b'\0')):
        metadata, path = entry.split(b'\t', 1)
        result[path.decode()] = metadata.split()[2].decode()
    require(all(value is not None for path, value in result.items() if path != '.cargo'),
            'runtime source snapshot is incomplete')
    return result


def validate_runtime_source(snapshot, root, commit, *, require_current=True):
    # Older, hash-pinned reports remain historical evidence only.
    if snapshot is None and not require_current:
        return
    require(type(snapshot) is dict and snapshot.get('schema') == 1,
            'runtime source snapshot missing or unsupported')
    require(snapshot == {'schema': 1, 'objects': objects(root, commit)},
            'runtime source snapshot differs from its commit')
    if require_current:
        require(snapshot['objects'] == objects(root, 'HEAD'),
                'runtime source differs from current committed source')
        dirty = subprocess.check_output(
            ['git', 'status', '--porcelain', '--untracked-files=all', '--',
             *SOURCE_PATHS], cwd=root, text=True).strip()
        ignored_config = subprocess.check_output(
            ['git', 'ls-files', '--others', '--ignored', '--exclude-standard',
             '--', '.cargo'], cwd=root, text=True).strip()
        require(not dirty and not ignored_config,
                'runtime source is dirty or has untracked source')


def capture_runtime_source(root: Path, commit: str):
    snapshot = {'schema': 1, 'objects': objects(root, commit)}
    validate_runtime_source(snapshot, root, commit)
    return snapshot
