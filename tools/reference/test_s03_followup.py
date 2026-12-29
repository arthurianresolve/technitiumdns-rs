import copy
import json
import unittest

from verify_s03_matrix import ledger, validate_reconciliation
from verify_s03_followup import (validate_counter_records, validate_decisions,
                                 validate_daemon_destination_pairs,
                                 validate_daemon_recursion_pair,
                                 validate_release_occurrences,
                                 validate_recursion_start_pairs,
                                 validate_udp_d01_callsite,
                                 validate_egress_source_pairs, validate_listener_tls_pairs,
                                 validate_release_mapping,
                                 validate_release_pairs,
                                 validate_receive_pair, validate_scope_candidates, validate_site_map,
                                 validate_status, verify)
from verify_s03_daemon_egress import validate as validate_daemon_egress_sources
from verify_s03_recursion_availability import validate as validate_recursion_availability
from verify_s03_loopback_policy import validate as validate_loopback_policy
from verify_s03_any_udp import validate as validate_any_udp
from verify_s03_dot_policy import validate as validate_dot_policy


from archived_s03_fixture import archived_root


ROOT = archived_root()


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
        self.release_pairs = record('release-profile-pairs-64944a7.json')
        self.scope_candidates = record('release-scope-candidates-a7dd593.json')
        self.receive_pair = record('udp-destination-harness-pairs-2ea9ffb.json')
        self.listener_tls = record('listener-tls-pairs-7ece6e7.json')
        self.egress_source = record('egress-source-pairs-e6cfebf.json')
        self.daemon_destination = record('udp-destination-daemon-pairs-804d233.json')
        self.daemon_recursion = record('daemon-recursion-pair-e3ab05b.json')
        self.release_occurrences = record('release-occurrences-8c8778e.json')
        self.recursion_start_pairs = record('recursion-start-pairs-d43ed0b.json')
        self.udp_d01_callsite = record('udp-d01-callsite-pair-d43ed0b.json')
        self.daemon_egress_source = record('egress-source-daemon-pairs-72b75e2.json')
        self.recursion_availability = record('recursion-availability-pairs-bee5a1e.json')
        self.loopback_policy = record('recursion-loopback-daemon-pair-ed0664f.json')
        self.any_udp = record('udp-any-daemon-pairs-eba08a9.json')
        self.dot_policy = record('dot-policy-daemon-pairs-6398c15.json')
        self.branch_ledger = record('daemon-branch-ledger.json')
        self.status = record('critical-coverage-status.json')

    def test_archived_evidence(self):
        verify(ROOT)

    def test_handler_tree_must_match_the_measured_checkout(self):
        with self.assertRaisesRegex(ValueError, 'handler or runtime source identity'):
            validate_counter_records(self.reference, self.candidate, self.handler, '0' * 40)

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
                            self.destination, self.release_pairs, self.receive_pair,
                            self.listener_tls, self.egress_source, self.daemon_destination,
                            self.daemon_recursion, self.release_occurrences,
                            self.recursion_start_pairs, self.udp_d01_callsite,
                            self.daemon_egress_source, self.recursion_availability,
                            self.loopback_policy, self.any_udp, self.dot_policy, self.branch_ledger,
                            self.handler['crate_tree'])

        status = copy.deepcopy(self.status)
        status['critical_scopes']['S03-UDP-DEST']['eligible_test_build_pairs'] += 1
        with self.assertRaisesRegex(ValueError, 'full critical coverage was claimed'):
            validate_status(ROOT, status, self.recursion, self.udp,
                            self.destination, self.release_pairs, self.receive_pair,
                            self.listener_tls, self.egress_source, self.daemon_destination,
                            self.daemon_recursion, self.release_occurrences,
                            self.recursion_start_pairs, self.udp_d01_callsite,
                            self.daemon_egress_source, self.recursion_availability,
                            self.loopback_policy, self.any_udp, self.dot_policy, self.branch_ledger,
                            self.handler['crate_tree'])

        status = copy.deepcopy(self.status)
        status['critical_scopes']['S03-UDP-DEST']['eligible_daemon_release_pairs'] = 3
        with self.assertRaisesRegex(ValueError, 'full critical coverage was claimed'):
            validate_status(ROOT, status, self.recursion, self.udp,
                            self.destination, self.release_pairs, self.receive_pair,
                            self.listener_tls, self.egress_source, self.daemon_destination,
                            self.daemon_recursion, self.release_occurrences,
                            self.recursion_start_pairs, self.udp_d01_callsite,
                            self.daemon_egress_source, self.recursion_availability,
                            self.loopback_policy, self.any_udp, self.dot_policy, self.branch_ledger,
                            self.handler['crate_tree'])

    def test_reject_spurious_folded_attribution(self):
        for mutation in ('missing', 'counted', 'active', 'duplicate'):
            report = record('release-reconciliation.json')
            row = report['folded'][0]
            if mutation == 'missing':
                report['folded'].pop()
            elif mutation == 'counted':
                row['file_branch'][4] = 1
            elif mutation == 'active':
                row['folded_symbol'] = self.release_occurrences['sites'][0]['occurrences'][0]['compiled_occurrence']
            else:
                report['folded'][1] = row
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_reconciliation(ROOT, report, self.release_occurrences)

    def test_reject_matrix_miscredit(self):
        for mutation in ('duplicate', 'upstream', 'non-target', 'repeat', 'missing', 'mixed'):
            matrix = record('daemon-matrix.json')
            trial = matrix['trials'][1]
            if mutation == 'duplicate':
                trial['plain']['profile_sha256'] = matrix['trials'][0]['plain']['profile_sha256']
            elif mutation == 'upstream':
                trial['cut-good']['outcome'][3] = 1
            elif mutation == 'non-target':
                trial['cut-any']['counts']['6.1'][:2] = [1, 0]
            elif mutation == 'repeat':
                trial['link']['counts']['141.0'][:2] = [2, 0]
            elif mutation == 'missing':
                del trial['cut-deny']['counts']['5.1']
            else:
                trial['wild']['counts']['137.0'][:2] = [2, 1]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ledger(ROOT, self.release_occurrences, matrix, record('daemon-streams.json'),
                       record('daemon-admission.json'), record('daemon-upstreams.json'),
                       record('daemon-listeners.json'))

    def test_reject_stream_miscredit(self):
        matrix = record('daemon-matrix.json')
        for mutation in ('symbol', 'skipped', 'response', 'reused', 'first', 'write', 'repeat'):
            streams = record('daemon-streams.json')
            trial = streams['trials'][1]
            row = trial['native/doq/length']
            if mutation == 'symbol':
                row['counts'] = trial['configured/doq/length']['counts']
            elif mutation == 'skipped':
                row['counts']['52.0'][:2] = [0, 1]
            elif mutation == 'response':
                trial['configured/h3/large']['outcome'][1] = 200
            elif mutation == 'reused':
                row['profile_sha256'] = matrix['trials'][0]['plain']['profile_sha256']
            elif mutation == 'write':
                trial['native/tcp/good']['counts']['122.3'][:2] = [1, 0]
            elif mutation == 'first':
                trial['native/doq/good']['counts']['47.0'][:2] = [1, 2]
            else:
                trial['native/h3/large']['counts']['35.0'][0] = 2
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                ledger(ROOT, self.release_occurrences, matrix, streams, record('daemon-admission.json'),
                       record('daemon-upstreams.json'), record('daemon-listeners.json'))

    def test_reject_ambiguous_admission(self):
        matrix = record('daemon-matrix.json')
        streams = record('daemon-streams.json')
        for case, key, counts in (
                ('native/tcp/one', '109.0', [1, 0]),
                ('native/tcp/two', '126.0', [2, 0]),
                ('native/udp/one', '124.0', [0, 2]),
                ('native/h3/post', '33.0', [2, 1]),
                ('start/hybrid/two', '177.0', [2, 1]),
                ('destination/udp/multicast', '142.0', [1, 0]),
                ('destination/udp/multicast', '144.0', [1, 2])):
            admission = record('daemon-admission.json')
            admission['trials'][0][case]['counts'][key][:2] = counts
            with self.subTest(case=case), self.assertRaises(ValueError):
                ledger(ROOT, self.release_occurrences, matrix, streams, admission, record('daemon-upstreams.json'),
                       record('daemon-listeners.json'))

    def test_reject_upstream_miscredit(self):
        matrix = record('daemon-matrix.json')
        streams = record('daemon-streams.json')
        admission = record('daemon-admission.json')
        for case, key, value in (
                ('tls/reuse', 'connections', 2),
                ('tcp/bound', 'source', '192.0.2.1'),
                ('https/default', 'alpn', 'http/1.1'),
                ('tls/closed', '60.0', [2, 0]),
                ('https/reuse', '43.0', [2, 0]),
                ('https/wrong', '20.1', [1, 0]),
                ('tcp/glue', '150.0', [2, 2]),
                ('tcp/no-glue', '149.0', [0, 4])):
            upstreams = record('daemon-upstreams.json')
            row = upstreams['trials'][1][case]
            if key in row['outcome']:
                row['outcome'][key] = value
            else:
                row['counts'][key][:2] = value
            with self.subTest(case=case), self.assertRaises(ValueError):
                ledger(ROOT, self.release_occurrences, matrix, streams, admission, upstreams,
                       record('daemon-listeners.json'))

    def test_reject_listener_miscredit(self):
        for case, index, counts in (
                ('native/doh2/blocked', 28, [0, 1]),
                ('native/doh2/reply', 25, [2, 1]),
                ('configured/proxy-tcp/untrusted', 113, [1, 0]),
                ('configured/tcp/fourth', 114, [3, 0]),
                ('native/dot/fourth', 115, [2, 2])):
            listeners = record('daemon-listeners.json')
            row = listeners['trials'][0][case]['counts']
            slot, = [key for key in row if key.startswith(f'{index}.')]
            row[slot][:2] = counts
            with self.subTest(case=case), self.assertRaises(ValueError):
                ledger(ROOT, self.release_occurrences, record('daemon-matrix.json'),
                       record('daemon-streams.json'), record('daemon-admission.json'),
                       record('daemon-upstreams.json'), listeners)

    def test_reject_recursion_availability_miscredit(self):
        report = copy.deepcopy(self.recursion_availability)
        report['trials'][1]['no_resolver']['upstream_request_count'] = 0
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_recursion_availability(ROOT, report, self.release,
                                            self.daemon_recursion)

        report = copy.deepcopy(self.recursion_availability)
        report['trials'][0]['no_resolver']['sites']['route_resolver']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_recursion_availability(ROOT, report, self.release,
                                            self.daemon_recursion)

    def test_reject_loopback_policy_miscredit(self):
        report = copy.deepcopy(self.loopback_policy)
        report['trials'][1][1]['upstream_request_count'] = 1
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_loopback_policy(ROOT, report, self.release)

        report = copy.deepcopy(self.loopback_policy)
        report['trials'][0][1]['sites']['peer_loopback']['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_loopback_policy(ROOT, report, self.release)

        report = copy.deepcopy(self.loopback_policy)
        report['trials'][0][1]['sites']['default_loopback']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_loopback_policy(ROOT, report, self.release)

    def test_reject_any_udp_miscredit(self):
        report = copy.deepcopy(self.any_udp)
        report['trials'][0][1]['upstream_request_count'] = 1
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_any_udp(ROOT, report, self.release)

        report = copy.deepcopy(self.any_udp)
        report['trials'][1][0]['sites']['kind_any']['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_any_udp(ROOT, report, self.release)

    def test_reject_dot_policy_miscredit(self):
        report = copy.deepcopy(self.dot_policy)
        report['trials'][0][1]['upstream_request_count'] = 1
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_dot_policy(ROOT, report, self.release)

        report = copy.deepcopy(self.dot_policy)
        report['trials'][1][2]['sites']['handshake']['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_dot_policy(ROOT, report, self.release)

    def test_reject_daemon_egress_source_miscredit(self):
        report = copy.deepcopy(self.daemon_egress_source)
        report['repetitions'][1][2]['sites']['180:57']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'repeat differs'):
            validate_daemon_egress_sources(ROOT, report, self.scope_candidates,
                                           self.release, self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_egress_source)
        report['pairs'][0]['compiled_occurrence'] += 'wrong'
        with self.assertRaisesRegex(ValueError, 'pair differs'):
            validate_daemon_egress_sources(ROOT, report, self.scope_candidates,
                                           self.release, self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_egress_source)
        report['repetitions'][0][1]['stderr'] = ''
        with self.assertRaisesRegex(ValueError, 'application or site differs'):
            validate_daemon_egress_sources(ROOT, report, self.scope_candidates,
                                           self.release, self.handler['crate_tree'])

    def test_reject_udp_d01_callsite_miscredit(self):
        report = copy.deepcopy(self.udp_d01_callsite)
        report['repetitions'][1][0]['calls'][1]['count'] = 0
        with self.assertRaisesRegex(ValueError, 'branch or application observation differs'):
            validate_udp_d01_callsite(ROOT, report, self.release,
                                      self.daemon_destination)

        report = copy.deepcopy(self.udp_d01_callsite)
        report['pair']['compiled_occurrence'] += 'wrong'
        with self.assertRaisesRegex(ValueError, 'pair differs'):
            validate_udp_d01_callsite(ROOT, report, self.release,
                                      self.daemon_destination)

    def test_reject_recursion_start_pair_miscredit(self):
        report = copy.deepcopy(self.recursion_start_pairs)
        report['pairs'][3]['repetitions'][1]['upstream_requests'][0] = 1
        with self.assertRaisesRegex(ValueError, 'application evidence differs'):
            validate_recursion_start_pairs(ROOT, report, self.release_occurrences,
                                           self.daemon_destination, self.daemon_recursion)

        report = copy.deepcopy(self.recursion_start_pairs)
        report['pairs'][5]['compiled_occurrence'] += 'wrong'
        with self.assertRaisesRegex(ValueError, 'compiled occurrence differs'):
            validate_recursion_start_pairs(ROOT, report, self.release_occurrences,
                                           self.daemon_destination, self.daemon_recursion)

    def test_reject_release_occurrence_miscredit(self):
        report = copy.deepcopy(self.release_occurrences)
        report['sites'][0]['occurrences'][0]['complementary_singleton_observed'] = False
        with self.assertRaisesRegex(ValueError, 'outcome counts differ'):
            validate_release_occurrences(ROOT, report, self.scope_candidates,
                                         self.release, self.daemon_destination,
                                         self.daemon_recursion)

        report = copy.deepcopy(self.release_occurrences)
        report['sites'][0]['source_classification'] = 'reviewed'
        with self.assertRaisesRegex(ValueError, 'mapping differs'):
            validate_release_occurrences(ROOT, report, self.scope_candidates,
                                         self.release, self.daemon_destination,
                                         self.daemon_recursion)

    def test_reject_daemon_recursion_miscredit(self):
        report = copy.deepcopy(self.daemon_recursion)
        report['repetitions'][0][1]['upstream_request_count'] = 1
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_daemon_recursion_pair(ROOT, report, self.release,
                                           self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_recursion)
        report['repetitions'][1][0]['sites']['rd']['true_count'] = 1
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_daemon_recursion_pair(ROOT, report, self.release,
                                           self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_recursion)
        report['pairs'][1]['compiled_occurrence'] += 'wrong'
        with self.assertRaisesRegex(ValueError, 'pairs differ'):
            validate_daemon_recursion_pair(ROOT, report, self.release,
                                           self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_recursion)
        report['repetitions'][0][3]['sites']['permission']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_daemon_recursion_pair(ROOT, report, self.release,
                                           self.handler['crate_tree'])

    def test_reject_daemon_pair_miscredit(self):
        report = copy.deepcopy(self.daemon_destination)
        report['repetitions'][1][0]['sites']['send']['false_count'] = 1
        with self.assertRaisesRegex(ValueError, 'compiled counts differ'):
            validate_daemon_destination_pairs(ROOT, report, self.release,
                                              self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_destination)
        report['pairs'][0]['verdict'] = 'eligible daemon release singleton pair'
        with self.assertRaisesRegex(ValueError, 'pair differs'):
            validate_daemon_destination_pairs(ROOT, report, self.release,
                                              self.handler['crate_tree'])

        report = copy.deepcopy(self.daemon_destination)
        report['repetitions'][0][1]['response_source_ip'] = '127.0.0.2'
        with self.assertRaisesRegex(ValueError, 'application observation differs'):
            validate_daemon_destination_pairs(ROOT, report, self.release,
                                              self.handler['crate_tree'])

    def test_reject_egress_source_pair_miscredit(self):
        report = copy.deepcopy(self.egress_source)
        for trial in report['repetitions']:
            trial[3]['site']['180:78']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'egress pair does not match the compiled site'):
            validate_egress_source_pairs(ROOT, report, self.scope_candidates,
                                         self.handler['crate_tree'])

        report = copy.deepcopy(self.egress_source)
        report['repetitions'][1][0]['site']['180:78']['true_count'] = 1
        report['repetitions'][1][0]['site']['180:78']['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'egress source repeats differ'):
            validate_egress_source_pairs(ROOT, report, self.scope_candidates,
                                         self.handler['crate_tree'])

    def test_reject_listener_tls_pair_miscredit(self):
        report = copy.deepcopy(self.listener_tls)
        report['repetitions'][0][1]['sites']['policy']['false_count'] = 1
        with self.assertRaisesRegex(ValueError, 'listener TLS operand counts differ'):
            validate_listener_tls_pairs(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.listener_tls)
        report['repetitions'][1][2]['peer_verdict'] = 'accepted TLSv1.2 dot'
        with self.assertRaisesRegex(ValueError, 'listener TLS application observations differ'):
            validate_listener_tls_pairs(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.listener_tls)
        report['repetitions'][0][3]['handshake_site']['false_count'] = 0
        with self.assertRaisesRegex(ValueError, 'listener handshake observation differs'):
            validate_listener_tls_pairs(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.listener_tls)
        report['repetitions'][1][3]['handshake_site']['compiled_occurrence'] += 'wrong'
        with self.assertRaisesRegex(ValueError, 'listener TLS repeat differs'):
            validate_listener_tls_pairs(ROOT, report, self.handler['crate_tree'])

    def test_reject_receive_pair_miscredit(self):
        report = copy.deepcopy(self.receive_pair)
        report['observations'][0]['site']['function_count'] = 2
        with self.assertRaisesRegex(ValueError, 'receive observation differs'):
            validate_receive_pair(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.receive_pair)
        report['repeated_observations'][0]['site']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'receive branch pair is not isolated'):
            validate_receive_pair(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.receive_pair)
        report['observations'][2]['truncation_site']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'truncation branch pair is not isolated'):
            validate_receive_pair(ROOT, report, self.handler['crate_tree'])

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

    def test_reject_release_profile_pair_miscredit(self):
        report = copy.deepcopy(self.release_pairs)
        report['observations'][3]['sites']['S03-TLS-POLICY.provider.C1']['true_count'] = 0
        with self.assertRaisesRegex(ValueError, 'not bound to isolated condition'):
            validate_release_pairs(ROOT, report, self.handler['crate_tree'])

    def test_reject_scope_candidate_as_full_denominator(self):
        candidate_map = copy.deepcopy(self.scope_candidates)
        candidate_map['denominator'] = 185
        candidate_map['coverage_percent'] = 100
        with self.assertRaisesRegex(ValueError, 'open denominator differs'):
            validate_scope_candidates(ROOT, candidate_map, self.release, self.site_map)

        candidate_map = copy.deepcopy(self.scope_candidates)
        candidate_map['scopes']['S03-EARLY']['sites'][0]['source_line'] = 'wrong'
        with self.assertRaisesRegex(ValueError, 'candidate location or expression differs'):
            validate_scope_candidates(ROOT, candidate_map, self.release, self.site_map)

        candidate_map = copy.deepcopy(self.scope_candidates)
        candidate_map['scopes']['S03-TLS-POLICY']['source_only_obligations'].pop()
        with self.assertRaisesRegex(ValueError, 'source-only obligation inventory differs'):
            validate_scope_candidates(ROOT, candidate_map, self.release, self.site_map)

        report = copy.deepcopy(self.release_pairs)
        report['repetition']['cases'][1]['site_counts']['S03-EGRESS.deadline.C1'] = [0, 0]
        with self.assertRaisesRegex(ValueError, 'repeated condition counts'):
            validate_release_pairs(ROOT, report, self.handler['crate_tree'])

        report = copy.deepcopy(self.release_pairs)
        report['observations'][3]['peer_observation'] = (
            'tls12 rejected incompatible handshake\nclassical13 accepted TLSv1.3 dot')
        with self.assertRaisesRegex(ValueError, 'application or peer observations'):
            validate_release_pairs(ROOT, report, self.handler['crate_tree'])


if __name__ == '__main__':
    unittest.main()
