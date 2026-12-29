"""Replay frozen UDP adapter diagnostics without assigning current build credit."""

from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
DESTINATION = 'crates/tdns-transport/src/udp_destination.rs'
TRIAL_COMMIT = '39ddadbd27c96326bb82df999b38ff0f1a0adaab'
TRIAL_SHA256 = '5b1c4999e89847f0d8b01a4b447bcf079abecb93cd021ca4f9f602839d890b35'
DOCUMENTED_SHA256 = '8abecbca3aaa33572028d62a5db53fa8d3b527b67133f588bc6ac26e753bb84c'
CHECKERS = ('check_udp_reply_evidence.py', 'verify_udp_queue.py', 'verify_udp_adaptive.py',
            'verify_udp_waitone.py', 'verify_udp_shards.py')


def check_transition(original, current):
    """Allow only the reviewed documentation change in 1029825c.

    The historical trials hashed the entire Rust file. Keep their strict
    capture checks, and fail on any subsequent change until it is reviewed.
    """
    if sha256(original).hexdigest() != TRIAL_SHA256:
        raise ValueError('UDP trial source differs from the frozen build')
    if sha256(current).hexdigest() != DOCUMENTED_SHA256:
        raise ValueError('UDP destination changed since the documentation review')


@contextmanager
def archive():
    """Stage the source that the adapter hashed alongside the current checkers."""
    original = subprocess.check_output(['git', 'show', f'{TRIAL_COMMIT}:{DESTINATION}'], cwd=ROOT)
    check_transition(original, (ROOT / DESTINATION).read_bytes())
    with tempfile.TemporaryDirectory(prefix='tdns-udp-history-') as directory:
        root = Path(directory)
        target = root / DESTINATION
        target.parent.mkdir(parents=True)
        target.write_bytes(original)
        (root / 'evidence').symlink_to(ROOT / 'evidence', target_is_directory=True)
        tools = root / 'tools/transport'
        shutil.copytree(ROOT / 'tools/transport', tools,
                        ignore=shutil.ignore_patterns('target', '__pycache__', '.reference'))
        yield root


def verify():
    """Run today's checkers and evidence against the exact adapter input."""
    with archive() as root:
        tools = root / 'tools/transport'
        for checker in CHECKERS:
            subprocess.run([sys.executable, '-B', str(tools / checker)], cwd=root, check=True)
    print('Historical UDP adapter checks passed. No current build or target-host credit.')


if __name__ == '__main__':
    verify()
