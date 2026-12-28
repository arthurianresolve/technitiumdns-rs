"""Keep concurrent ECS jobs from consuming a timed trial's resource budget."""

from contextlib import contextmanager
from pathlib import Path
import sys
import time


@contextmanager
def ecs_slot(*, capture=False):
    """Serialize Linux captures across checkouts while allowing concurrent replay."""
    if sys.platform != 'linux':
        # The live collectors require Linux network namespaces.
        yield
        return
    import fcntl

    # A per-user file works across Git worktrees and private capture TMPDIRs.
    # Leave the inode in place so waiters always contend on the same lock.
    directory = Path.home() / '.cache' / 'technitiumdns-rs'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / 'ecs-capture.lock').open('a') as lock:
        mode = fcntl.LOCK_EX if capture else fcntl.LOCK_SH
        try:
            fcntl.flock(lock, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Waiting for other ECS jobs to finish before starting.', file=sys.stderr, flush=True)
            fcntl.flock(lock, mode)
        yield


def memory_stalled():
    """Detect recent system-wide memory stalls where Linux exports PSI."""
    try:
        lines = Path('/proc/pressure/memory').read_text().splitlines()
    except OSError:
        return False
    for line in lines:
        if line.startswith('full '):
            fields = dict(item.split('=', 1) for item in line.split()[1:])
            # At least 1% of the recent window with every runnable task stalled.
            return float(fields['avg10']) >= 1.0
    return False


def wait_for_memory():
    """Defer launch under sustained pressure without extending any live trial."""
    if not memory_stalled():
        return
    print('Deferring ECS capture while memory pressure is high.', file=sys.stderr, flush=True)
    deadline = time.monotonic() + 60
    while True:
        time.sleep(1)
        if not memory_stalled():
            return
        if time.monotonic() >= deadline:
            raise RuntimeError('memory pressure persisted for 60s before ECS capture')
