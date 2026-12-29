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
ROUTES = '6bf8a8a16d814c8c8b534766896b02b980fb26b2'
CACHE = 'ecdd85ab665591a5f6dde11c049cabe6dc05d614'
NATIVE_REPLAYS = '5f3a685827cbdf920d92c6775e59e66f1cf35123'
COMPANIONS = NATIVE_REPLAYS
TRANSPORT_HARNESSES = 'fcd4ce2a2c575a79a6cbd82a7760e79331246bd3'
# Archived controls still use the descriptor-reporting tree.
DESCRIPTOR_REPORTING = 'e4764c1dc8ce09f4b5cdc273d2bea84e1a466c85'
REQUALIFIED = DESCRIPTOR_REPORTING
FORWARDER = 'b0ce91659149dfeeaf3c4d3f6747db31902b83fe'
NATIVE_CACHE = 'cf6e1b20e340f8126976d01993e2af291a6bba5c'
NATIVE_ROUTE_PAIRS = 'f5bc706abbd864ca46218b0adc5ef5ae46c3d2d8'
TRANSPORT_INVENTORY = '398bdab2aaa67b65019465ad140234ccdb42ce6a'
INTEGRATED_FORWARDER = '3fc47e266b3cc19cd61186d400adba88aadef071'
VM108 = 'afa2681b17646d770bd7d8e7b238f5c61a5973b4'
DOH_FIN = '0c5799784213884976d64f0d94b0dd44dc920277'


@cache
def checkout(commit):
    folder = ROOT / '.reference'
    folder.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='runtime-tests-', dir=folder))
    subprocess.run(['git', 'worktree', 'add', '--quiet', '--detach', '--no-checkout', str(root), commit],
                   cwd=ROOT, check=True, capture_output=True)
    atexit.register(subprocess.run, ['git', 'worktree', 'remove', str(root)], cwd=ROOT)
    if commit == CACHE:
        # Feed decision tests also need their compiled inventory and historical reports.
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'tools/decision-coverage', 'evidence/s04/feed-status',
                        'evidence/s03/current-refresh-68dc24e0'], cwd=root, check=True, capture_output=True)
    elif commit == VM108:
        subprocess.run(['git', 'sparse-checkout', 'set', '--no-cone', '/*', '!/evidence/*/',
                        '/evidence/s05/cache-state/', '/evidence/s05/integrated-forwarder-*/',
                        '/evidence/s15/doq-cache-qualification/', '/evidence/s15/vm108-cache-*/'],
                       cwd=root, check=True, capture_output=True)
    elif commit == DOH_FIN:
        subprocess.run(['git', 'sparse-checkout', 'set', '--cone', 'crates', 'vendor', '.cargo',
                        'tools/reference', 'evidence/s00/review-2026-12-15', 'evidence/s04/feed-status',
                        'evidence/s05/doh-fin-comparison-4d5426ec', 'evidence/s05/doh-fin-comparison-ca372bd6',
                        'evidence/s05/doh-fin-comparison-6e772bdb'],
                       cwd=root, check=True, capture_output=True)
    elif commit != ROUTES:
        # Only the broad ECS tests need the large route and view matrices.
        patterns = ['!/evidence/s05/*-views/', '!/evidence/s05/*-routes/']
        if commit == TRANSPORT_INVENTORY:
            patterns.extend(['!/evidence/s05/', '!/evidence/s15/'])
        if commit in (NATIVE_REPLAYS, NATIVE_CACHE, NATIVE_ROUTE_PAIRS, TRANSPORT_HARNESSES):
            # Limit each fixture to inputs for the paired transport, cache and routing checks.
            patterns.extend(['!/evidence/s15/', '!/evidence/s03/*/', '!/evidence/s05/*/',
                             '/evidence/s03/*-harness-*/', '/evidence/s03/listener-tls-current-*/',
                             '/evidence/s05/native-route-pairs-*/', '/evidence/s05/admission-cache-*/',
                             '/evidence/s05/cache-state-*/', '/evidence/s05/forwarding-index-*/',
                             '/evidence/s05/waiter-deadlines-*/', '/evidence/s05/doh-fin-comparison-*/'])
        subprocess.run(['git', 'sparse-checkout', 'set', '--no-cone', '/*', *patterns],
                       cwd=root, check=True, capture_output=True)
    subprocess.run(['git', 'reset', '--quiet', '--hard', commit], cwd=root, check=True, capture_output=True)
    if subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip() != commit:
        raise ValueError('test checkout differs from the pinned revision')
    return root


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
    refreshed = {'verify_pinned_pq_positive', 'verify_zero_coexistence',
                 'verify_original_zero_coexistence', 'verify_signed_zero_denial'}
    with recorded_runtime(FORWARDER if verify.__module__ in refreshed else ROUTES, *modules):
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
