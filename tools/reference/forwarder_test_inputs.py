"""Inventory forwarding test modules, helper scripts and literal include inputs."""

import posixpath
from pathlib import PurePosixPath
import re
import subprocess

from committed_sources import source_blobs
from compare_policy_lists import require
from rust_source_projection import normalize_rust, rust_symbols


TEST_PATHS = (
    'crates/tdnsd/tests/forwarding_config.rs',
    'crates/tdnsd/tests/forwarding_config',
    'crates/tdnsd/tests/support/udp_observation.rs',
)
INCLUDE = re.compile(r'\b(?P<macro>include(?:_str|_bytes)?)\s*!\s*$')
PATH_LITERAL = r'(?:"(?P<quoted>[^"\\\n]+)"|r(?P<hashes>#*)"(?P<raw>[^\n]*?)"(?P=hashes))'
LITERALS = {
    opening: re.compile(re.escape(opening) + r'\s*' + PATH_LITERAL + r'\s*,?\s*' + re.escape(closing))
    for opening, closing in zip('([{', ')]}', strict=True)
}


def included_inputs(path, source):
    """Reject dynamic or escaped paths instead of omitting a compiled fixture."""
    normalized = normalize_rust(path, source)
    for offset, symbol in rust_symbols(path, normalized):
        macro = INCLUDE.search(normalized[max(0, offset - 80):offset])
        if symbol not in LITERALS or macro is None:
            continue
        literal = LITERALS[symbol].match(normalized, offset)
        require(literal is not None, f'forwarding include input needs a literal path: {path}')
        value = literal['quoted'] if literal['quoted'] is not None else literal['raw']
        relative = posixpath.normpath(str(PurePosixPath(path).parent / value))
        require(not relative.startswith(('/', '../')) and relative != '..',
                f'forwarding include input escapes the repository: {path}')
        yield relative, macro['macro'] == 'include'


def included_paths(path, source):
    return (relative for relative, _ in included_inputs(path, source))


def forwarding_test_inputs(root, commit):
    """Read the producer's Git tree independently of its submitted hash map."""
    output = subprocess.check_output(
        ['git', 'ls-tree', '-r', '-z', '--name-only', commit, '--', *TEST_PATHS], cwd=root)
    paths = {path.decode() for path in output.split(b'\0') if path}
    require(TEST_PATHS[0] in paths, 'forwarding main test source is missing')
    pending = {path for path in paths if path.endswith('.rs')}
    scanned = set()
    while pending:
        additions = []
        for path, blob in source_blobs(root, commit, sorted(pending)):
            additions.extend(included_inputs(path, blob.decode()))
        scanned.update(pending)
        pending = {path for path, rust in additions if rust and path not in scanned}
        paths.update(path for path, _ in additions)
    # An include must name a tracked blob, including non-Rust fixture inputs.
    for _ in source_blobs(root, commit, sorted(paths)):
        pass
    return paths
