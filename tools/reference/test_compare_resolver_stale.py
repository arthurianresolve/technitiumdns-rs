import copy
import json
import unittest

from compare import ROOT
from compare_resolver_stale import validate_candidate


class StaleCandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s05'
        cls.inputs = json.loads((evidence / 'resolver-stale-inputs.json').read_text())
        cls.reference = json.loads((evidence / 'resolver-stale-reference.json').read_text())['trials']
        cls.trials = json.loads((evidence / 'resolver-spike-stale.json').read_text())

    def test_pinned_trials(self):
        validate_candidate(self.trials, self.reference, self.inputs)

    def test_cache_changes_with_intact_wire_replies(self):
        for scenario, section, field, value in (
            ('late_positive', 'published', 'generation', 1),
            ('late_positive', 'published', 'address', '192.0.2.1'),
            ('late_positive', 'published', 'expires_at', 0),
            ('past_stale_limit', 'published', 'stale_until', 42),
            ('early_servfail', 'published', 'retry_at', 0),
            ('no_cache_entry', 'published', 'generation', True),
            ('early_nxdomain_replacement', 'published', 'negative', {}),
            ('late_nodata', 'first', 'generation', 2),
            ('late_nxdomain', 'next', 'source', 'upstream'),
            ('early_servfail', 'next', 'refresh', None),
        ):
            for backend in ('hickory', 'mock'):
                with self.subTest(backend=backend, scenario=scenario, section=section, field=field):
                    changed = copy.deepcopy(self.trials)
                    row = next(r for r in changed if r['backend'] == backend and r['scenario'] == scenario)
                    row[section][field] = value
                    with self.assertRaisesRegex(ValueError, f'{backend}/{scenario}: {section}'):
                        validate_candidate(changed, self.reference, self.inputs)

    def test_peer_trace(self):
        for backend in ('hickory', 'mock'):
            for fault in ('missing', 'empty', 'lost attempt', 'extra attempt', 'peer', 'source', 'question', 'record_type'):
                with self.subTest(backend=backend, fault=fault):
                    changed = copy.deepcopy(self.trials)
                    row = next(r for r in changed if r['backend'] == backend and r['scenario'] == 'late_positive')
                    peers = row['peer_queries']
                    if fault == 'missing':
                        del row['peer_queries']
                    elif fault == 'empty':
                        peers.clear()
                    elif fault == 'lost attempt':
                        peers.pop()
                    elif fault == 'extra attempt':
                        peers.append(peers[-1])
                    else:
                        peers[0][fault] = 'wrong'
                    with self.assertRaisesRegex(ValueError, f'{backend}/late_positive: peer'):
                        validate_candidate(changed, self.reference, self.inputs)

    def test_warm_count_and_worker_retention(self):
        for field, value in (('next_peer_queries', False), ('next_peer_queries', 1),
                             ('worker_retained_after_stale', False)):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.trials)
                changed[0][field] = value
                with self.assertRaisesRegex(ValueError, 'background work or warm peer count'):
                    validate_candidate(changed, self.reference, self.inputs)
