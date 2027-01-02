"""Run strict checker tests against the Git trees that contain their captures.

These fixtures are only for unit tests. Campaign entry points must always run
against the candidate checkout. Never derive a fixture revision from a report.
"""

import atexit
from contextlib import ExitStack, contextmanager
from functools import cache
from importlib import import_module
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

import runtime_source


ROOT = Path(__file__).resolve().parents[2]
CACHE = 'ecdd85ab665591a5f6dde11c049cabe6dc05d614'
REPLAY_FIXTURE = 'de162a205507e4ef7831d9bea08c4b2fa227363e'
INDEXED_CACHE_FIXTURE = 'de46f69ef187ecfa7e3bd1107e4f2c58d246b399'
REQUALIFIED_EVIDENCE_FIXTURE = 'a668dfba91c8dda5f47dc69ad4215e4973161ecc'
SIGNED_EVIDENCE_FIXTURE = '8475bd9efe10c773a0aaae8e72f3b03ef7057293'
S03_COHORT_FIXTURE = '58b5e869d08be0cbd04a8d03e620b0e3192ced41'
S05_FORWARDER_FIXTURE = '4e8cfc5057f68801129fef313baab7bddb28d4f9'
CURRENT_S05_EVIDENCE_FIXTURE = '72b2ad105c48faf73a24567872c77e587c8e57b4'
ROUTE_FIXTURE = '6dcc2eaa99fc09acbcb934dbdfaf8ecc9cea0bd9'
ZERO_COEXISTENCE_FIXTURE = ROUTE_FIXTURE
SOURCE_ZERO_FIXTURE = ROUTE_FIXTURE
ROUTE_FIXTURES = {
    'verify_zero_coexistence': ZERO_COEXISTENCE_FIXTURE,
    'verify_original_zero_coexistence': ZERO_COEXISTENCE_FIXTURE,
    'verify_source_zero_routes': SOURCE_ZERO_FIXTURE,
}


def checkout(commit, profile=None):
    """Share one test checkout per revision and discard partial checkouts immediately."""
    # Normalize omitted and explicit None before entering the cached function.
    # functools.cache otherwise treats checkout(commit) and checkout(commit,
    # None) as different keys, even though both select the default profile.
    return _checkout(commit, profile)


@cache
def _checkout(commit, profile):
    folder = ROOT / '.reference'
    folder.mkdir(exist_ok=True)
    with ExitStack() as cleanup:
        parent = cleanup.enter_context(tempfile.TemporaryDirectory(prefix='runtime-tests-', dir=folder))
        root = Path(parent) / 'source'
        subprocess.run(['git', 'worktree', 'add', '--quiet', '--detach', '--no-checkout', str(root), commit],
                       cwd=ROOT, check=True, capture_output=True)
        # A failed reset can leave untracked files in this private, disposable tree.
        cleanup.callback(subprocess.run, ['git', 'worktree', 'remove', '--force', str(root)], cwd=ROOT)
        _populate(root, commit, profile)
        atexit.register(cleanup.pop_all().close)
    return root


def _populate(root, commit, profile=None):
    if profile == 'signed_zero_denial':
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates/tdns-resolver/src',
                        'tools/reference', 'evidence/s05/signed-zero-denial',
                        'evidence/s00/review-2026-12-15', 'evidence/s04/core-wire-reference.json'],
                       cwd=root, check=True, capture_output=True)
    elif profile is not None:
        raise ValueError(f'unknown runtime fixture profile: {profile}')
    elif commit == CACHE:
        # Feed decision tests also need their compiled inventory and historical reports.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/decision-coverage', 'evidence/s04/feed-status',
                        'evidence/s03/current-refresh-68dc24e0'], cwd=root, check=True, capture_output=True)
    elif commit in (INDEXED_CACHE_FIXTURE, REQUALIFIED_EVIDENCE_FIXTURE,
                    SIGNED_EVIDENCE_FIXTURE, S03_COHORT_FIXTURE, S05_FORWARDER_FIXTURE):
        # Share the transport and resolver builds without checking out unrelated S05 captures.
        folders = subprocess.check_output(
            ['git', 'ls-tree', '-d', '--name-only', commit, 'evidence/s05/'], cwd=root, text=True)
        prefixes = ('integrated-forwarder-', 'integrated-denial-', 'denial-current-',
                    'forwarder-trials-', 'do-signature',
                    'forwarding-index-', 'waiter-deadlines', 'admission-cache-', 'cache-state',
                    'native-route-pairs-', 'doh-fin-comparison-')
        captures = [path for path in folders.splitlines() if Path(path).name.startswith(prefixes)]
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/decision-coverage', 'tools/transport', 'tools/resolver-spike',
                        'tools/perf', 'evidence/s00', 'evidence/s03', 'evidence/s04', 'evidence/s06',
                        'evidence/material-improvements', 'evidence/s05/encrypted-options', *captures],
                       cwd=root, check=True, capture_output=True)
    elif commit == CURRENT_S05_EVIDENCE_FIXTURE:
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'evidence/s05/cache-default-72b2ad10',
                        'evidence/s05/encrypted-padding', 'evidence/s05/cache-state',
                        'evidence/s05/forwarder-trials-056dcffc', 'evidence/s05/plain-retry-cache'],
                       cwd=root, check=True, capture_output=True)
    elif commit == ROUTE_FIXTURE:
        # Route replay checkers use Git objects for historical Rust sources.
        # Keep the evidence they open in this sparse checkout as well.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates/tdns-resolver/src',
                        'tools/reference', 'evidence/s05/native-zero-coexistence',
                        'evidence/s05/source-zero-routes', 'evidence/s05/source-zero-routes-58463a79',
                        'evidence/s05/short-source-routes'],
                       cwd=root, check=True, capture_output=True)
    elif commit != REPLAY_FIXTURE:
        # Historical expiry tests read committed fixtures through Git.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference'], cwd=root, check=True, capture_output=True)
    subprocess.run(['git', 'reset', '--quiet', '--hard', commit], cwd=root, check=True, capture_output=True)
    if commit == CURRENT_S05_EVIDENCE_FIXTURE:
        for relative in ('evidence/s05/cache-default-72b2ad10', 'evidence/s05/encrypted-padding',
                         'evidence/s05/plain-retry-cache'):
            shutil.copytree(ROOT / relative, root / relative, dirs_exist_ok=True)
    if commit == S03_COHORT_FIXTURE:
        shutil.copytree(ROOT / 'evidence/s03/current-refresh-281598fe',
                        root / 'evidence/s03/current-refresh-281598fe', dirs_exist_ok=True)
    if commit == S05_FORWARDER_FIXTURE:
        for relative in ('evidence/s05/denial-current-fde05d41',
                         'evidence/s05/integrated-forwarder-current-397c3926',
                         'evidence/s05/forwarder-regressions-4e8cfc50'):
            shutil.copytree(ROOT / relative, root / relative, dirs_exist_ok=True)
        shutil.copy2(ROOT / 'evidence/material-improvements/q046-native-quiescence-integrated.json',
                     root / 'evidence/material-improvements/q046-native-quiescence-integrated.json')
    if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != commit:
        raise ValueError('test checkout differs from the pinned revision')


@contextmanager
def recorded_runtime(commit, *modules, profile=None):
    """Use today's checker code with the pinned sources and evidence paths."""
    root = checkout(commit, profile)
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
               'verify_encrypted_zero_denial', 'native_stock_build', 'zero_coexist_case',
               'short_source_ecs_case', 'source_zero_routes_case', 'signed_zero_denial_case')
    fixture = ROUTE_FIXTURES.get(verify.__module__, REPLAY_FIXTURE)
    profile = 'signed_zero_denial' if verify.__module__ == 'verify_signed_zero_denial' else None
    with recorded_runtime(fixture, *modules, profile=profile):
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
