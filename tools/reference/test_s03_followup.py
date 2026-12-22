import copy
import json
from pathlib import Path
import unittest

from verify_s03_followup import (validate_counter_records, validate_decisions,
                                 validate_release_mapping, validate_site_map,
                                 validate_status, verify)


ROOT = Path(__file__).resolve().parents[2]


def record(name):
    return json.loads((ROOT / 'evidence/s03' / name).read_bytes())


class S03FollowupEvidence(unittest.TestCase):
    def setUp(self):
        self.reference = record('q045/source-25cdaf3-reference.json')
        self.candidate = record('q045/source-25cdaf3-rust.json')
        self.handler = record('q045/handler-counters-25cdaf3.json')
        self.recursion = record('recursion-counter-replay-25cdaf3.json')
        self.udp = record('udp-counter-replay-25cdaf3.json')
        self.destination = record('udp-destination-decisions-25cdaf3.json')
        self.site_map = record('udp-destination-site-map-25cdaf3.json')
        self.release = record('release-instrumentation-a7dd593.json')
        self.status = record('critical-coverage-status.json')

    def test_current_evidence(self):
        verify(ROOT)

    def test_reject_wrong_reference_and_rust_counters(self):
        reference = copy.deepcopy(self.reference)
        reference['cases'][0]['destination_counts'][0]['count'] = 0
        with self.assertRaisesRegex(ValueError, 'reference internal destination counts'):
            validate_counter_records(reference, self.candidate, self.handler, self.handler['crate_tree'])

        handler = copy.deepcopy(self.handler)
        handler['runs'][1]['wildcard4']['127.0.0.2'] = 0
        with self.assertRaisesRegex(ValueError, 'Rust and reference handler counts'):
            validate_counter_records(self.reference, self.candidate, handler, self.handler['crate_tree'])

    def test_reject_wrong_decision_and_pair(self):
        destination = copy.deepcopy(self.destination)
        destination['observations'][0]['sites']['Destination::new']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'singleton attribution'):
            validate_decisions(self.recursion, self.udp, destination)

        destination = copy.deepcopy(self.destination)
        destination['pairs'][0]['compiled_occurrence'] = 'wrong'
        with self.assertRaisesRegex(ValueError, 'pair does not match compiled site'):
            validate_decisions(self.recursion, self.udp, destination)

    def test_reject_full_coverage_claim_without_denominator(self):
        status = copy.deepcopy(self.status)
        status['status'] = 'covered'
        status['release_coverage_percent'] = 100
        with self.assertRaisesRegex(ValueError, 'full critical coverage was claimed'):
            validate_status(ROOT, status, self.recursion, self.udp,
                            self.destination, self.handler['crate_tree'])

    def test_reject_wrong_compiled_site_map(self):
        site_map = copy.deepcopy(self.site_map)
        site_map['sites'][3]['case_counts'][0][1] = 0
        with self.assertRaisesRegex(ValueError, 'compiled site map differs'):
            validate_site_map(site_map, self.destination)

        site_map = copy.deepcopy(self.site_map)
        site_map['sites'][9]['compiled_occurrence'] = 'wrong'
        with self.assertRaisesRegex(ValueError, 'wrong owning functions'):
            validate_site_map(site_map, self.destination)

    def test_reject_release_mapping_as_full_coverage(self):
        release = copy.deepcopy(self.release)
        release['release_critical_denominator'] = 2090
        with self.assertRaisesRegex(ValueError, 'unmeasured denominator differs'):
            validate_release_mapping(ROOT, release, self.handler['crate_tree'], self.site_map)


if __name__ == '__main__':
    unittest.main()
