"""Bound isolated capture jobs and retain input order when collecting profiles."""

from concurrent.futures import ThreadPoolExecutor
import os
import signal
import subprocess
import time


def run_trial(command, *, cwd, log, timeout=25):
    with log.open('wb') as stream, subprocess.Popen(
        command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
    ) as process:
        try:
            deadline = time.monotonic() + timeout
            # Observe exit without reaping: the owned leader keeps its group ID
            # reserved until descendants have been stopped, even on a failed exit.
            while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                time.sleep(min(.01, remaining))
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            status = process.wait()
    if status:
        raise subprocess.CalledProcessError(status, command)
    return process.pid


def collect_profiles(profiles, capture, workers=1):
    if type(workers) is not int or not 1 <= workers <= 8:
        raise ValueError('capture workers must be an integer from 1 through 8')
    if workers == 1:
        return [capture(profile) for profile in profiles]
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        return list(executor.map(capture, profiles))
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
