"""Bind replay evidence to the complete committed Rust runtime, including vendors."""

from pathlib import Path
import subprocess

from compare_policy_lists import require


SOURCE_PATHS = (
    'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    '.cargo', 'tools/reference/runtime_source.py',
)
NON_RUNTIME_TARGET_DIRS = frozenset({'tests', 'benches', 'examples'})


def _objects(root, commit):
    entries = subprocess.check_output(
        ['git', 'ls-tree', '-z', commit, '--', *SOURCE_PATHS], cwd=root)
    result = dict.fromkeys(SOURCE_PATHS)
    for entry in filter(None, entries.split(b'\0')):
        metadata, path = entry.split(b'\t', 1)
        result[path.decode()] = metadata.split()[2].decode()
    require(all(value is not None for path, value in result.items() if path != '.cargo'),
            'runtime source snapshot is incomplete')
    return result


def objects(root, commit):
    """Return the immutable tree snapshot stored in historical evidence."""
    return _objects(root, commit)


def is_runtime_input(path):
    """Return whether a tracked source path can affect the daemon build."""
    if path == 'tools/reference/runtime_source.py':
        return False
    parts = path.split('/')
    return not (len(parts) >= 4 and parts[0] in ('crates', 'vendor')
                and parts[2] in NON_RUNTIME_TARGET_DIRS)


def runtime_objects(root, commit):
    """Hash build inputs while excluding standalone Cargo targets and this checker."""
    entries = subprocess.check_output(
        ['git', 'ls-tree', '-r', '-z', commit, '--', *SOURCE_PATHS], cwd=root)
    raw = _objects(root, commit)
    result = {'.cargo': raw['.cargo']}
    for entry in filter(None, entries.split(b'\0')):
        metadata, raw_path = entry.split(b'\t', 1)
        path = raw_path.decode()
        if not is_runtime_input(path):
            continue
        mode, _, object_id = metadata.split()
        result[path] = f'{mode.decode()} {object_id.decode()}'
    return result


def same_runtime_source(root, left, right):
    """Compare daemon build inputs, not test, example, benchmark or checker files."""
    return runtime_objects(root, left) == runtime_objects(root, right)


def runtime_changes(root, before, after):
    """List production-input paths changed between two committed revisions."""
    changed = subprocess.check_output(
        ['git', '--literal-pathspecs', 'diff', '--name-only', '--no-renames', '-z',
         before, after, '--', *SOURCE_PATHS], cwd=root)
    return sorted(path.decode(errors='surrogateescape') for path in changed.split(b'\0')
                  if path and is_runtime_input(path.decode(errors='surrogateescape')))


def dirty_runtime_inputs(root):
    """List changed production inputs in the index, worktree and untracked files."""
    changed = subprocess.check_output(
        ['git', '--literal-pathspecs', 'diff', '--name-only', '--no-renames', '-z',
         'HEAD', '--', *SOURCE_PATHS], cwd=root)
    untracked = subprocess.check_output(
        ['git', '--literal-pathspecs', 'ls-files', '--others', '--exclude-standard', '-z',
         '--', *SOURCE_PATHS], cwd=root)
    paths = {path.decode(errors='surrogateescape') for output in (changed, untracked)
             for path in output.split(b'\0') if path}
    return sorted(path for path in paths if is_runtime_input(path))


def validate_runtime_source(snapshot, root, commit, *, require_current=True):
    # Older, hash-pinned reports remain historical evidence only.
    if snapshot is None and not require_current:
        return
    require(type(snapshot) is dict and snapshot.get('schema') == 1,
            'runtime source snapshot missing or unsupported')
    require(snapshot == {'schema': 1, 'objects': objects(root, commit)},
            'runtime source snapshot differs from its commit')
    if require_current:
        current = objects(root, 'HEAD')
        if snapshot['objects'] != current:
            # Keep tests that substitute the source reader from silently
            # weakening this guard; the exception applies only to real Git
            # changes that leave production build inputs unchanged.
            require(current == _objects(root, 'HEAD')
                    and same_runtime_source(root, commit, 'HEAD'),
                    'runtime source differs from current committed source')
        dirty = dirty_runtime_inputs(root)
        ignored_config = subprocess.check_output(
            ['git', 'ls-files', '--others', '--ignored', '--exclude-standard',
             '--', '.cargo'], cwd=root, text=True).strip()
        require(not dirty and not ignored_config,
                'runtime source is dirty or has untracked source')


def capture_runtime_source(root: Path, commit: str):
    snapshot = {'schema': 1, 'objects': objects(root, commit)}
    validate_runtime_source(snapshot, root, commit)
    return snapshot
