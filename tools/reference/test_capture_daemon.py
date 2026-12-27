"""The daemon must shut down cleanly while its in-process peers can still run."""

import asyncio
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from ecs_capture_daemon import native_daemon, wait_for_listener


# A separate process cannot observe an asyncio.Event in the collector.
# The files let the SIGTERM handler wait for the collector's peer callback.
CHILD = """
from pathlib import Path
import signal
import sys
import time

def stop(*args):
    Path('stopping').touch()
    deadline = time.monotonic() + 2
    while not Path('ack').exists():
        if time.monotonic() >= deadline:
            sys.exit(41)
        time.sleep(.005)
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
Path('ready').touch()
while True:
    signal.pause()
"""


@unittest.skipUnless(os.name == 'posix', 'native signal handling')
class NativeDaemonTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)

    def daemon(self, script=CHILD, **options):
        return native_daemon([sys.executable, '-c', script], self.folder, self.folder / 'daemon.log',
                             os.environ, **options)

    async def marker(self, name):
        async def wait():
            while not (self.folder / name).exists():
                await asyncio.sleep(.005)
        await asyncio.wait_for(wait(), 5)

    async def test_peer_can_finish_during_shutdown(self):
        async def respond():
            await self.marker('stopping')
            (self.folder / 'ack').touch()

        async with self.daemon() as process:
            await self.marker('ready')
            peer = asyncio.create_task(respond())
        await peer
        self.assertEqual(process.returncode, 0)

    async def test_shutdown_timeout_kills_and_reaps_the_child(self):
        with self.assertRaisesRegex(TimeoutError, 'SIGTERM'):
            async with self.daemon(shutdown_timeout=.1) as process:
                await self.marker('ready')
        self.assertEqual(process.returncode, -signal.SIGKILL)

    async def test_failure_does_not_mask_the_original_error(self):
        with self.assertRaisesRegex(ValueError, 'peer failed'):
            async with self.daemon() as process:
                await self.marker('ready')
                raise ValueError('peer failed')
        self.assertIsNotNone(process.returncode)

    async def test_early_clean_exit_is_not_a_successful_shutdown(self):
        with self.assertRaisesRegex(RuntimeError, 'before shutdown'):
            async with self.daemon('print("early")') as process:
                await process.wait()
        self.assertEqual((self.folder / 'daemon.log').read_text().strip(), 'early')

    async def test_nonzero_shutdown_keeps_the_exit_code(self):
        with self.assertRaises(subprocess.CalledProcessError) as error:
            async with self.daemon(CHILD.replace('sys.exit(0)', 'sys.exit(7)')):
                await self.marker('ready')
                (self.folder / 'ack').touch()
        self.assertEqual(error.exception.returncode, 7)

    async def test_cancelled_trial_reaps_the_daemon(self):
        with self.assertRaises(asyncio.CancelledError):
            async with self.daemon() as process:
                await self.marker('ready')
                raise asyncio.CancelledError
        self.assertIsNotNone(process.returncode)

    async def test_readiness_checks_the_last_poll_and_rejects_an_early_exit(self):
        log = self.folder / 'daemon.log'
        async with self.daemon() as process:
            await self.marker('ready')
            with self.assertRaisesRegex(TimeoutError, 'readiness'):
                await wait_for_listener(process, log, timeout=.01)
            log.write_text('DNS listening on 127.0.0.1:53')
            await wait_for_listener(process, log, timeout=0)
            (self.folder / 'ack').touch()
        with self.assertRaisesRegex(RuntimeError, 'before readiness'):
            await wait_for_listener(process, log)
