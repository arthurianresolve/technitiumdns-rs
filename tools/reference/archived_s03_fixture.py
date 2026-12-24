"""Frozen source for mutation tests of the historical S03 evidence cohort.

These tests exercise archived source proofs, rather than qualifying the live
checkout. Keep the candidate's default evidence guards separate and enabled.
"""

import atexit
from functools import cache
from pathlib import Path
import subprocess
import tempfile


LIVE_ROOT = Path(__file__).resolve().parents[2]
COMMIT = '28f672adbb2509879a6e9a3d871919f08fb17f18'


@cache
def archived_root():
    folder = LIVE_ROOT / '.reference'
    folder.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='s03-archive-tests-', dir=folder))
    subprocess.run(['git', 'worktree', 'add', '--quiet', '--detach', str(root), COMMIT],
                   cwd=LIVE_ROOT, check=True, capture_output=True)

    def cleanup():
        # A dirty fixture is retained for diagnosis instead of being forced away.
        subprocess.run(['git', 'worktree', 'remove', str(root)], cwd=LIVE_ROOT,
                       check=False, capture_output=True)

    atexit.register(cleanup)
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'],
                                    cwd=root, text=True).strip()
    if actual != COMMIT or dirty:
        raise ValueError('archived S03 test fixture differs from its pinned source')
    return root
