"""Acceptance controls that preserve the final DNS result while dropping other observations."""
import csv
import unittest

import compare_decode as decode
import verify_encrypted as encrypted


class DecoderControls(unittest.TestCase):
    def test_record_boundary(self):
        rows = decode.verify()
        rows[-1]['rrs'][2]['offset'] += 1
        with self.assertRaisesRegex(ValueError, 'record'):
            decode.validate(rows)

    def test_missing_layout(self):
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            decode.validate(decode.verify()[:-1])

    def test_lost_empty_record(self):
        rows = decode.verify()
        del rows[-1]['rrs'][1]
        with self.assertRaisesRegex(ValueError, 'record'):
            decode.validate(rows)

    def test_allocation_retained(self):
        rows = list(csv.DictReader(decode.ALLOCATION.read_text().splitlines()))
        rows[-1]['retained'] = '1'
        with self.assertRaisesRegex(ValueError, 'allocation budget'):
            decode.check_allocations(rows)


class EncryptedControls(unittest.TestCase):
    def reject(self, index, field, altered):
        rows = encrypted.FROZEN.read_text().splitlines()
        self.assertIn(field, rows[index].split())
        rows[index] = rows[index].replace(field, altered)
        with self.assertRaises(ValueError):
            encrypted.check(rows)

    def test_missing_offer(self):
        self.reject(2, 'offered=true', 'offered=false')

    def test_no_observer(self):
        self.reject(12, 'before_followup=0', '')

    def test_early_dispatch(self):
        self.reject(17, 'before_followup=0', 'before_followup=1')

    def test_missing_release(self):
        self.reject(20, 'released=24', 'released=23')

    def test_missing_stream(self):
        self.reject(46, 'drained=768', 'drained=767')

    def test_late_reset(self):
        row = encrypted.FROZEN.read_text().splitlines()[47]
        field = next(s for s in row.split() if s.startswith('max_reset_lag_us='))
        self.reject(47, field, 'max_reset_lag_us=75001')

    def test_live_task_at_end(self):
        self.reject(45, 'remaining_tasks=0', 'remaining_tasks=1')
