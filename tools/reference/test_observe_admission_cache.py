"""Reject incorrect cache evidence without promoting test inputs to observations."""

import copy
import unittest

from observe_admission_cache import (
    ANCHORS, POOL, PROBE, ROOT, SUITES, expected_diagnostics, overlay, verify_snapshots,
)


class AdmissionCacheTests(unittest.TestCase):
    def inputs(self, suite):
        fixture = SUITES[suite].fixture()
        spec = fixture[0]
        rows = []
        charges = 0
        for index, scenario in enumerate(spec['scenarios']):
            rejected = scenario['id'] == 'S05-NEG-UNRELATED-SOA'
            if not rejected:
                charges += 1000
            for event in ('publish', 'failure-hit' if rejected else 'warm'):
                entries = [] if rejected else [dict(
                    ttl=30 if suite == 'positive' else 20,
                    positive=suite == 'positive', negative_with_soa=suite == 'negative',
                    fresh=True, eligible=True, stale_allowed=True, validating=False,
                    need_signatures=True, signatures_requested=True, ecs=None, client_source=None,
                    retry_set=False, charge=1000,
                    diagnostics_hex=expected_diagnostics(spec, fixture[1], index)
                        if suite == 'positive' else [],
                    selected_entry_matches=True if event == 'warm' else None)]
                rows.append(dict(
                    pid=123, event=event, name=scenario['name'] + '.', route=0,
                    generation=0, unchecked=False, entries=entries,
                    failure=dict(reason='Upstream', remaining_secs=10) if rejected else None,
                    flights=0, scopes=0, global_entries=charges // 1000,
                    global_failures=int(suite == 'negative' and index > 0), global_flights=0,
                    order=charges // 1000, bytes=charges, cached=True if event == 'warm' else None))
        return rows

    def test_sanitized_answers_and_rejected_soa_have_different_cache_states(self):
        for suite in SUITES:
            rows = self.inputs(suite)
            verify_snapshots(suite, rows, 123)
        negative = self.inputs('negative')
        for mutate in (
            lambda rows: rows[4]['entries'][0].update(ttl=30),
            lambda rows: rows[2].update(entries=[copy.deepcopy(rows[0]['entries'][0])]),
            lambda rows: rows[3]['failure'].update(reason='Bogus'),
            lambda rows: rows[3]['failure'].update(remaining_secs=True),
            lambda rows: rows[3]['failure'].update(remaining_secs=0),
        ):
            with self.subTest(mutation=mutate):
                changed = copy.deepcopy(negative)
                mutate(changed)
                with self.assertRaises(ValueError):
                    verify_snapshots('negative', changed, 123)

    def test_cached_reads_reject_malformed_diagnostics_and_wrong_generation(self):
        positive = self.inputs('positive')
        for mutate in (
            lambda rows: rows[4]['entries'][0].update(diagnostics_hex=['ff']),
            lambda rows: rows[2]['entries'][0].update(diagnostics_hex=[]),
            lambda rows: rows[5]['entries'][0].update(selected_entry_matches=False),
            lambda rows: rows[5].update(generation=1),
            lambda rows: rows[5].update(global_flights=1),
            lambda rows: rows[5].update(bytes=True),
            lambda rows: rows.pop(),
        ):
            with self.subTest(mutation=mutate):
                changed = copy.deepcopy(positive)
                mutate(changed)
                with self.assertRaises(ValueError):
                    verify_snapshots('positive', changed, 123)

    def test_overlay_requires_one_publication_read_and_failure_selection_site(self):
        stock, probe = (ROOT / POOL).read_text(), (ROOT / PROBE).read_text()
        overlay(stock, probe)
        for label, anchor in ANCHORS.items():
            for changed in (stock.replace(anchor, '', 1), stock + '\n' + anchor):
                with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'anchor changed'):
                    overlay(changed, probe)


if __name__ == '__main__':
    unittest.main()
