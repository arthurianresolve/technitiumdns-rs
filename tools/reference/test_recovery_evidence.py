import copy
import json
from pathlib import Path
import unittest

from reviewed_evidence import ARCHIVED_S05_RUNTIME
from replay_stale_referral_recovery import verify_recovery


BASE = Path(__file__).resolve().parents[2] / 'evidence/s05'


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((BASE / f'resolver-stale-referral-recovery-{ARCHIVED_S05_RUNTIME[:7]}.json').read_bytes())
        self.publication = json.loads((BASE / f'resolver-stale-referral-cache-{ARCHIVED_S05_RUNTIME[:7]}.json').read_bytes())
        stock = json.loads((BASE / self.publication['reports'][2]['path']).read_bytes())
        self.stock_sha = stock['provenance']['daemon_executable_sha256']

    def rejects(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            verify_recovery(self.record, self.publication, self.stock_sha)

    def test_missing_client_phases(self):
        self.record['observer'][0]['phases'].clear()
        self.rejects('schedule differs')

    def test_wrong_retry_interval(self):
        self.record['stock'][1]['retry_secs'] = 0
        self.rejects('schedule differs')

    def test_deadlines_require_integer_seconds(self):
        for field in ('stale_secs', 'retry_secs'):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.record)
                trial = changed['stock'][0]
                trial[field] = float(trial[field])
                with self.assertRaisesRegex(ValueError, 'integer deadline'):
                    verify_recovery(changed, self.publication, self.stock_sha)

    def test_stale_warm_reply(self):
        self.record['stock'][0]['phases'][-1]['reply']['address'] = '192.0.2.1'
        self.rejects('warm recovery reply differs')

    def test_recovery_after_both_deadlines(self):
        for trial, reason in zip(self.record['observer'], ('retry expiry', 'stale expiry'), strict=True):
            with self.subTest(stale_secs=trial['stale_secs']):
                for phase in trial['phases'][3:]:
                    phase['start_ns'] += 30_000_000_000
                    phase['finish_ns'] += 30_000_000_000
                self.rejects(reason)
                for phase in trial['phases'][3:]:
                    phase['start_ns'] -= 30_000_000_000
                    phase['finish_ns'] -= 30_000_000_000

    def test_active_retry_after_replacement(self):
        self.record['publications'][-1]['entries'][0]['retry_active'] = True
        self.rejects('replacement retained stale retry state')

    def test_boolean_recovery_failure_count_cannot_read_as_zero(self):
        self.record['publications'][-1]['failure_count'] = False
        self.rejects('noninteger publication field')

    def test_replacement_retains_unscoped_signature_capable_key(self):
        for field, value in [('ecs', '192.0.2.0/24'), ('need_signatures', False),
                             ('signatures_requested', False), ('validating', True),
                             ('validating', 0), ('signatures_requested', 1),
                             ('stale_allowed', False)]:
            with self.subTest(field=field):
                changed = copy.deepcopy(self.record)
                changed['publications'][2]['entries'][0][field] = value
                with self.assertRaisesRegex(ValueError, 'replacement cache entry differs'):
                    verify_recovery(changed, self.publication, self.stock_sha)

    def test_changed_observer_accounting_across_all_recovery_phases(self):
        for row in self.record['publications']:
            row['entries'][0]['charge'] += 1
            row['bytes'] += 1
        self.rejects('recovery differs from the publication observer')

    def test_referral_refresh_started_before_prime_expired(self):
        prime, referral = self.record['stock'][0]['phases'][:2]
        referral['start_ns'] = prime['finish_ns']
        self.rejects('referral lookup preceded prime expiry')

    def test_stock_executable_in_both_roles(self):
        self.publication['instrumented_daemon_sha256'] = self.stock_sha
        for trial in self.record['observer']:
            trial['daemon_sha256'] = self.stock_sha
        self.rejects('stock executable identified as recovery observer')

    def test_observer_binary_substitution(self):
        self.record['observer'][0]['daemon_sha256'] = self.stock_sha
        self.rejects('executable differs')
