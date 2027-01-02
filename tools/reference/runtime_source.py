"""Bind replay evidence to committed daemon inputs, excluding offline artifacts."""

from pathlib import Path
import subprocess

from compare_policy_lists import require


SOURCE_PATHS = (
    'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
    '.cargo', 'tools/reference/runtime_source.py',
)
LEGACY_SCHEMA = 1
PREVIOUS_SCHEMA = 2
SCHEMA = 3
SUPPORTED_SCHEMAS = (LEGACY_SCHEMA, PREVIOUS_SCHEMA, SCHEMA)
# Keep the qualification policy committed and clean, but do not require new
# daemon observations when this offline checker changes.
VERIFICATION_PATHS = ('tools/reference/runtime_source.py',)
# Cargo compiles these standalone targets only when selected. Inline test
# blocks remain in scope because they share production files.
NON_RUNTIME_TARGET_DIRS = frozenset({'tests', 'benches', 'examples'})
NON_RUNTIME_TEST_MODULES = frozenset({
    'crates/tdns-cache/src/tests/sieve.rs',
    'crates/tdns-dnscrypt/src/tests.rs',
    'crates/tdns-resolver/src/native/do_tests.rs',
    'crates/tdns-resolver/src/native/ecs_tests.rs',
    'crates/tdns-resolver/src/pool/tests.rs',
    'crates/tdns-resolver/src/pool/tests/background.rs',
    'crates/tdns-transport/src/admission/tests.rs',
    'crates/tdns-transport/src/connection_pool/tests.rs',
    'crates/tdns-transport/src/feed/tests.rs',
    'vendor/hickory-net/src/client/tests.rs',
    'vendor/hickory-net/src/dnssec/handle_tests.rs',
    'vendor/hickory-net/src/quic/tests.rs',
    'vendor/hickory-net/src/tcp/tests.rs',
    'vendor/hickory-net/src/udp/tests.rs',
    'vendor/hickory-proto/src/serialize/binary/bin_tests.rs',
    'vendor/hickory-resolver/src/recursor/tests.rs',
    'vendor/hickory-resolver/src/recursor/tests/ghost_domain.rs',
    'vendor/hickory-resolver/src/tests.rs',
})
INLINE_TEST_SOURCE = 'crates/tdnsd/src/main.rs'
KNOWN_S01_TEST_ADDITIONS = (
    '    fn s01_admin_cli_default_is_private_ipv4_loopback() {',
    '        let config = arguments(std::iter::empty::<String>())',
    '            .expect("default daemon arguments should be valid")',
    '            .expect("no CLI control flag was supplied");',
    '',
    '        assert_eq!(config.admin.admin_addr(), "127.0.0.1:8053".parse().unwrap());',
    '        assert!(config.admin.admin_addr().ip().is_loopback());',
    '    }',
    '',
    '    #[test]',
)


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
    return _is_runtime_input(path, exclude_test_modules=True)


def _is_runtime_input(path, *, exclude_test_modules):
    if path in VERIFICATION_PATHS:
        return False
    parts = path.split('/')
    # Cargo and LLVM leave ignored build outputs under vendored crates and
    # beside crate source. Nested lockfiles are not read by this workspace.
    if path.endswith('.profraw'):
        return False
    if path != 'Cargo.lock' and path.endswith('/Cargo.lock'):
        return False
    if len(parts) >= 3 and parts[0] in ('crates', 'vendor') and parts[2] == 'target':
        return False
    if exclude_test_modules and path in NON_RUNTIME_TEST_MODULES:
        return False
    return not (len(parts) >= 4 and parts[0] in ('crates', 'vendor')
                and parts[2] in NON_RUNTIME_TARGET_DIRS)


def _runtime_objects(root, commit, *, exclude_test_modules):
    entries = subprocess.check_output(
        ['git', 'ls-tree', '-r', '-z', commit, '--', *SOURCE_PATHS], cwd=root)
    raw = _objects(root, commit)
    result = {'.cargo': raw['.cargo']}
    for entry in filter(None, entries.split(b'\0')):
        metadata, raw_path = entry.split(b'\t', 1)
        path = raw_path.decode()
        if not _is_runtime_input(path, exclude_test_modules=exclude_test_modules):
            continue
        mode, _, object_id = metadata.split()
        result[path] = f'{mode.decode()} {object_id.decode()}'
    return result


def runtime_objects_v2(root, commit):
    """Return schema-2 inputs, preserving its original source projection."""
    return _runtime_objects(root, commit, exclude_test_modules=False)


def runtime_objects(root, commit):
    """Hash daemon inputs, excluding standalone Cargo targets and test modules."""
    return _runtime_objects(root, commit, exclude_test_modules=True)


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


def known_inline_test_delta(diff):
    """Recognize only the reviewed S01 test insertion inside the test module."""
    lines = diff.decode('utf-8').splitlines()
    hunks = [line for line in lines if line.startswith('@@ ')]
    additions = [line[1:] for line in lines
                 if line.startswith('+') and not line.startswith('+++')]
    removals = [line for line in lines
                if line.startswith('-') and not line.startswith('---')]
    return (len(hunks) == 1 and 'mod tests {' in hunks[0] and not removals
            and tuple(additions) == KNOWN_S01_TEST_ADDITIONS)


def runtime_changes_without_known_inline_test(root, before, after):
    """Exclude only the pinned cfg(test) insertion from release-source deltas."""
    changed = runtime_changes(root, before, after)
    if INLINE_TEST_SOURCE not in changed:
        return changed
    before_first = subprocess.run(
        ['git', 'merge-base', '--is-ancestor', before, after], cwd=root,
    ).returncode == 0
    after_first = subprocess.run(
        ['git', 'merge-base', '--is-ancestor', after, before], cwd=root,
    ).returncode == 0
    if before_first:
        older, newer = before, after
    elif after_first:
        older, newer = after, before
    else:
        return changed
    diff = subprocess.check_output(
        ['git', 'diff', '--no-ext-diff', '--no-color', '--unified=0',
         f'{older}..{newer}', '--', INLINE_TEST_SOURCE], cwd=root,
    )
    if known_inline_test_delta(diff):
        changed.remove(INLINE_TEST_SOURCE)
    return changed


def same_release_runtime_source(root, left, right):
    """Compare release inputs while retaining strict test-only exception bounds."""
    return not runtime_changes_without_known_inline_test(root, left, right)


def _untracked_paths(root, paths, *, ignored=False):
    args = ['git', '--literal-pathspecs', 'ls-files', '--others']
    if ignored:
        args.append('--ignored')
    args.extend(['--exclude-standard', '-z', '--', *paths])
    output = subprocess.check_output(args, cwd=root)
    return {path.decode(errors='surrogateescape') for path in output.split(b'\0') if path}


def dirty_runtime_inputs(root):
    """List changed production inputs in the index, worktree and untracked files."""
    changed = subprocess.check_output(
        ['git', '--literal-pathspecs', 'diff', '--name-only', '--no-renames', '-z',
         'HEAD', '--', *SOURCE_PATHS], cwd=root)
    paths = {path.decode(errors='surrogateescape') for path in changed.split(b'\0') if path}
    paths.update(_untracked_paths(root, SOURCE_PATHS))
    # Test and replay tools write ignored captures below crate roots. Exempt
    # only ignored artifacts; an unignored file there may still be source.
    paths.update(path for path in _untracked_paths(root, SOURCE_PATHS, ignored=True)
                 if not _is_local_reference_artifact(path))
    return sorted(path for path in paths if is_runtime_input(path))


def _is_local_reference_artifact(path):
    parts = path.split('/')
    return len(parts) >= 4 and parts[0] in ('crates', 'vendor') and parts[2] == '.reference'


def dirty_verification_inputs(root):
    """List uncommitted changes to the helper that decides source freshness."""
    changed = subprocess.check_output(
        ['git', '--literal-pathspecs', 'diff', '--name-only', '--no-renames', '-z',
         'HEAD', '--', *VERIFICATION_PATHS], cwd=root)
    paths = {path.decode(errors='surrogateescape') for path in changed.split(b'\0')
             if path}
    paths.update(_untracked_paths(root, VERIFICATION_PATHS))
    paths.update(_untracked_paths(root, VERIFICATION_PATHS, ignored=True))
    return sorted(paths)


def validate_runtime_source(snapshot, root, commit, *, require_current=True):
    # Older, hash-pinned reports remain historical evidence only.
    if snapshot is None and not require_current:
        return
    require(type(snapshot) is dict and type(snapshot.get('schema')) is int
            and snapshot['schema'] in SUPPORTED_SCHEMAS,
            'runtime source snapshot missing or unsupported')
    if snapshot['schema'] == LEGACY_SCHEMA:
        expected = {'schema': LEGACY_SCHEMA, 'objects': objects(root, commit)}
    elif snapshot['schema'] == PREVIOUS_SCHEMA:
        expected = {'schema': PREVIOUS_SCHEMA, 'objects': runtime_objects_v2(root, commit)}
    else:
        expected = {'schema': SCHEMA, 'objects': runtime_objects(root, commit)}
    require(snapshot == expected,
            'runtime source snapshot differs from its commit')
    if require_current:
        require(same_release_runtime_source(root, commit, 'HEAD'),
                'runtime source differs from current committed source')
        dirty = dirty_runtime_inputs(root)
        dirty_verification = dirty_verification_inputs(root)
        ignored_config = subprocess.check_output(
            ['git', 'ls-files', '--others', '--ignored', '--exclude-standard',
             '--', '.cargo'], cwd=root, text=True).strip()
        require(not dirty_verification,
                'runtime source verification policy is dirty or untracked')
        require(not dirty and not ignored_config,
                'runtime source is dirty or has untracked source')


def capture_runtime_source(root: Path, commit: str):
    """Capture the path-level manifest of daemon build inputs at ``commit``."""
    # Bind production inputs while leaving standalone Cargo and unit-test
    # modules outside the manifest. Historical schema 1 and 2 snapshots keep
    # their original meaning in validate_runtime_source.
    snapshot = {'schema': SCHEMA, 'objects': runtime_objects(root, commit)}
    validate_runtime_source(snapshot, root, commit)
    return snapshot
