"""Manage the native daemon without blocking the ECS capture peers."""

import asyncio
from contextlib import asynccontextmanager
import subprocess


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
