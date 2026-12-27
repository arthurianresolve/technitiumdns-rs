"""Bound isolated capture jobs and retain input order when collecting profiles."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import os
import signal
import subprocess
import time


async def wait_for_listener(process, log, *, timeout=3):
    """Check readiness once more at the deadline, including after a delayed poll."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        if process.returncode is not None:
            raise RuntimeError(f'native daemon exited before readiness with status {process.returncode}')
        if 'DNS listening on ' in log.read_text():
            return
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError('native daemon readiness timed out')
        await asyncio.sleep(min(.01, remaining))


@asynccontextmanager
async def native_daemon(command, folder, log, env, *, shutdown_timeout=4):
    """Keep the loopback peers running until the daemon has exited."""
    with log.open('wb') as stream:
        process = await asyncio.create_subprocess_exec(
            *command, cwd=folder, env=env, stdout=stream, stderr=subprocess.STDOUT,
        )
    try:
        yield process
        if process.returncode is not None:
            raise RuntimeError(f'native daemon exited before shutdown with status {process.returncode}')
        process.terminate()
        try:
            status = await asyncio.wait_for(process.wait(), shutdown_timeout)
        except asyncio.TimeoutError as error:
            raise TimeoutError(f'native daemon did not exit within {shutdown_timeout}s of SIGTERM') from error
        if status:
            raise subprocess.CalledProcessError(status, command)
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()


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
