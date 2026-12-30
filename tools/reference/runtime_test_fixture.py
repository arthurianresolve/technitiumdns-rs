"""Run strict checker tests against the Git trees that contain their captures.

These fixtures are only for unit tests. Campaign entry points must always run
against the candidate checkout. Never derive a fixture revision from a report.
"""

import atexit
from contextlib import ExitStack, contextmanager
from functools import cache
from importlib import import_module
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

import runtime_source


ROOT = Path(__file__).resolve().parents[2]
CACHE = 'ecdd85ab665591a5f6dde11c049cabe6dc05d614'
REPLAY_FIXTURE = 'd6b581e9e24ffe58761fd4a8fd45a772eaea8cc4'
FORWARDER_FIXTURE = '2dfab60dac1ec60adf485483d6709d8831569e09'
TRANSPORT_FIXTURE = 'fd9474d590909100226b5e48fca2fc061e4870db'


@cache
def checkout(commit):
    """Share one test checkout per revision and discard partial checkouts immediately."""
    folder = ROOT / '.reference'
    folder.mkdir(exist_ok=True)
    with ExitStack() as cleanup:
        parent = cleanup.enter_context(tempfile.TemporaryDirectory(prefix='runtime-tests-', dir=folder))
        root = Path(parent) / 'source'
        subprocess.run(['git', 'worktree', 'add', '--quiet', '--detach', '--no-checkout', str(root), commit],
                       cwd=ROOT, check=True, capture_output=True)
        # A failed reset can leave untracked files in this private, disposable tree.
        cleanup.callback(subprocess.run, ['git', 'worktree', 'remove', '--force', str(root)], cwd=ROOT)
        _populate(root, commit)
        atexit.register(cleanup.pop_all().close)
    return root


def _populate(root, commit):
    if commit == CACHE:
        # Feed decision tests also need their compiled inventory and historical reports.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/decision-coverage', 'evidence/s04/feed-status',
                        'evidence/s03/current-refresh-68dc24e0'], cwd=root, check=True, capture_output=True)
    elif commit == TRANSPORT_FIXTURE:
        # The transport checks replay both current profiles and earlier harnesses.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/decision-coverage', 'tools/transport', 'evidence/s03'],
                       cwd=root, check=True, capture_output=True)
    elif commit == FORWARDER_FIXTURE:
        # Keep the forwarding captures together without duplicating unrelated campaigns.
        folders = subprocess.check_output(
            ['git', 'ls-tree', '-d', '--name-only', commit, 'evidence/s05/'], cwd=root, text=True)
        forwarding = [path for path in folders.splitlines() if Path(path).name.startswith(
            ('integrated-forwarder-', 'integrated-denial-', 'forwarder-trials-'))]
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/resolver-spike', 'tools/perf', 'evidence/s05/cache-state',
                        'evidence/s05/encrypted-options', *forwarding], cwd=root, check=True, capture_output=True)
    elif commit != REPLAY_FIXTURE:
        # Historical expiry tests read committed fixtures through Git.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference'], cwd=root, check=True, capture_output=True)
    subprocess.run(['git', 'reset', '--quiet', '--hard', commit], cwd=root, check=True, capture_output=True)
    if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != commit:
        raise ValueError('test checkout differs from the pinned revision')


@contextmanager
def recorded_runtime(commit, *modules):
    """Use today's checker code with the pinned sources and evidence paths."""
    root = checkout(commit)
    # Import before patching so imports cannot retain another module's temporary paths.
    checkers = [import_module(name) for name in dict.fromkeys(modules)]
    # Collectors loaded by filename prepend their own tools/reference directory.
    # Neither the import path nor lazily loaded archive modules may escape this test.
    with ExitStack() as stack:
        stack.enter_context(patch.object(sys, 'path', sys.path.copy()))
        loaded = set(sys.modules)

        def discard_archive_imports():
            for name in sys.modules.keys() - loaded:
                file = getattr(sys.modules[name], '__file__', None)
                if file and Path(file).is_relative_to(root):
                    del sys.modules[name]

        stack.callback(discard_archive_imports)
        for module in checkers:
            paths = {key: root / path.relative_to(ROOT) for key, path in vars(module).items()
                     if isinstance(path, Path) and path.is_relative_to(ROOT)}
            stack.enter_context(patch.multiple(module, **paths))
        yield root


def verify_routes(verify):
    # Shared validators check the source, stock build and observer overlay in
    # their own modules. Pass the folder explicitly as defaults bind at import.
    modules = (verify.__module__, 'verify_short_source_ecs', 'verify_zero_coexistence',
               'verify_encrypted_zero_denial', 'native_stock_build')
    with recorded_runtime(REPLAY_FIXTURE, *modules):
        return verify(import_module(verify.__module__).FOLDER)


def check_replay(test, verify, record):
    """Check the same pinned report in archive mode and against the real candidate."""
    result = verify(require_current=False)
    if runtime_source.same_runtime_source(ROOT, record['source_commit'], 'HEAD'):
        test.assertEqual(verify(), result)
    else:
        with test.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
            verify()
    return result
