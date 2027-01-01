"""Reject wrong resource schemas and exercise delayed signal readiness."""

import signal
import subprocess
import sys
import unittest

from capture_validation_lifetimes import BASELINE_SCHEMA, CURRENT_SCHEMA, await_signal_handlers, decode_snapshot


VALUES = dict(cache_entry_limit=1, cache_entries=0, cache_reserved_bytes=0,
              validation_reuse_entries=0, validation_reuse_reserved_bytes=0,
              failure_entries=0, validation_reuse_entry_limit=1, validation_reuse_byte_limit=65536)
FAILURE_VALUES = dict(failure_byte_limit=1048576, failure_reserved_bytes=0, failure_fifo_evictions=0)


def sample(schema, **changes):
    fields = dict(version=schema, quiescent='true') | VALUES | changes
    if schema == 7:
        fields |= dict(cache_byte_limit=16777216, failure_expiry_records=0)
    return ('native_resource_budget ' + ' '.join(f'{k}={v}' for k, v in fields.items()) + '\n').encode()


class LifetimeSnapshotTests(unittest.TestCase):
    def test_explicit_before_and_after_schemas(self):
        self.assertEqual((BASELINE_SCHEMA, CURRENT_SCHEMA), (3, 7))
        for schema in (3, 4, 6):
            self.assertEqual(decode_snapshot(sample(schema), schema), VALUES)
        self.assertEqual(decode_snapshot(sample(7, **FAILURE_VALUES), 7), VALUES | FAILURE_VALUES)
        with self.assertRaisesRegex(ValueError, 'schema differs'):
            decode_snapshot(sample(3), 4)
        for previous in (3, 4, 5, 6):
            with self.subTest(previous=previous), self.assertRaisesRegex(ValueError, 'schema differs'):
                decode_snapshot(sample(previous), CURRENT_SCHEMA)
        with self.assertRaisesRegex(ValueError, 'duplicate native resource field'):
            decode_snapshot(sample(7, **FAILURE_VALUES).replace(
                b'version=7', b'version=4 version=7'), CURRENT_SCHEMA)

    def test_missing_duplicate_unavailable_or_negative_values(self):
        for raw in (b'', sample(4) * 2, sample(4, quiescent='false'),
                    sample(4, cache_entries='unavailable'), sample(4, cache_entries=-1),
                    sample(4).replace(b'cache_reserved_bytes=0 ', b'')):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_snapshot(raw, 4)

    def test_native_v7_failure_cache_fields_are_measured_and_consistent(self):
        for changes in (
            {'failure_byte_limit': 1024},
            {'failure_reserved_bytes': 1},
            {'failure_fifo_evictions': 1},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                ValueError, 'native failure-cache accounting differs'
            ):
                decode_snapshot(sample(7, **(FAILURE_VALUES | changes)), 7)

    def test_listener_message_is_not_signal_readiness(self):
        child = '''import signal,sys,time
print('listener', flush=True)
time.sleep(.15)
signal.signal(signal.SIGUSR1, lambda *_: None)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
print('handlers', flush=True)
while True: signal.pause()
'''
        process = subprocess.Popen([sys.executable, '-u', '-c', child],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(), 'listener')
            await_signal_handlers(process)
            self.assertEqual(process.stdout.readline().strip(), 'handlers')
            process.send_signal(signal.SIGTERM)
            process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_exited_process_cannot_supply_a_resource_sample(self):
        process = subprocess.Popen([sys.executable, '-c', 'pass'])
        process.wait(timeout=3)
        with self.assertRaisesRegex(ValueError, 'exited before resource signal readiness'):
            await_signal_handlers(process)


if __name__ == '__main__':
    unittest.main()
