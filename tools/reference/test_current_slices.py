"""Mutation checks below the digest pins for the archived S00–S04 evidence."""

from copy import deepcopy
import json
import unittest

from archived_s03_fixture import LIVE_ROOT, archived_root

from observe_feed_status import validate as validate_feed
from verify_current_transport import (
    GROUPS, check_views, derive, destination_pair, doq_pairs, extra_pairs, pressure_pairs, section_pairs,
    validate_map, validate_pair_observations, validate_reports,
)
from s03_linked_counters import FUNCTION, PROFILE, reconcile as reconcile_linked, validate_linked
from s03_scope_audit import PATHS, reconcile, selected_spans, validate_audit
from verify_s03_boundaries import (
    credit_pairs, deadline_pairs, edge_pairs, lease_pairs, pktinfo_pairs, public_pairs, socket_pairs, validate_counters, validate_ordinary,
)
from verify_feed_decisions import validate as validate_feed_decisions
from verify_foundation import verify_probe, verify_decisions, verify_config, verify_rebuild
from verify_policy_decisions import validate as validate_policy


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence' / (name + '.json')).read_bytes())


class FoundationTests(unittest.TestCase):
    def test_control_must_fail_before_output(self):
        report = read('s00/current/rebuild')
        report['assembly_control']['stdout_bytes'] = 1
        with self.assertRaisesRegex(ValueError, 'assembly control'):
            verify_rebuild(ROOT, report, read('s01/current/linux-package'), read('s04/feed-status/daemon'))

    def test_pattern_is_unmapped(self):
        report = read('s01/current/decision-probe')
        report['cases']['pattern-000']['verified_branch_path'] = 'F'
        with self.assertRaisesRegex(ValueError, 'probe paths'):
            verify_probe(ROOT, report)

    def test_s02_ttl_refresh_checks_live_source_and_guard_locations(self):
        report = json.loads((LIVE_ROOT / 'evidence/s02/decisions-856e2d6f.json').read_bytes())
        verify_decisions(LIVE_ROOT, report)
        with self.assertRaisesRegex(ValueError, 'measurement inputs changed'):
            verify_decisions(LIVE_ROOT, read('s02/current/decisions'))
        report['cases']['S02-TTL-015']['branches']['zero']['line'] = 85
        with self.assertRaisesRegex(ValueError, 'S02-TTL-015'):
            verify_decisions(LIVE_ROOT, report)

    def test_s02_counts_outputs_calls_and_identity(self):
        for mutation in ('false-zero', 'missing', 'wrong-input', 'reused', 'wrong-verdict', 'wrong-call'):
            with self.subTest(mutation=mutation):
                report = read('s02/current/decisions')
                row = report['cases']['S02-DZ-PROBE-04']
                if mutation == 'false-zero':
                    row['branches']['count_valid']['true'] = False
                elif mutation == 'missing':
                    del row['branches']['count_valid']
                elif mutation == 'wrong-input':
                    row['input'] = '445a04'
                elif mutation == 'reused':
                    row['profile_sha256'] = report['cases']['S02-DZ-PROBE-02']['profile_sha256']
                elif mutation == 'wrong-verdict':
                    row['ordinary'] = row['instrumented'] = 'v2'
                else:
                    row['branches']['count_valid']['function_calls'] = 0
                with self.assertRaises(ValueError):
                    verify_decisions(ROOT, report)

    def test_dc_upper_bound_is_skipped_when_zero(self):
        report = read('s02/config-header/decisions')
        report['cases']['S02-CONFIG-002']['counts'][2] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'DC branch'):
            verify_config(ROOT, report)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.base = read('s03/current/map')

    def test_stale_tree(self):
        self.base['crate_tree'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'Reopen'):
            validate_map(ROOT, self.base)

    def test_folded_must_be_named_and_inactive(self):
        site = next(s for s in self.base['sites'] if 'folded' in s)
        site['folded']['symbol'] = site['occurrences'][0]['compiled_occurrence']
        with self.assertRaisesRegex(ValueError, 'reconciliation'):
            validate_map(ROOT, self.base)

    def test_cross_suite_profile_reuse(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        reports[-1]['trials'][0]['default']['profile_sha256'] = reports[0]['trials'][1]['plain']['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profile reused'):
            validate_reports(ROOT, self.base, reports)

    def test_unpaired_counts_must_also_repeat(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        row = reports[GROUPS.index('matrix')]['trials'][1]['plain']
        row['counts']['4.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'matrix/plain repeated branch'):
            validate_reports(ROOT, self.base, reports)

    def test_unevaluated_is_distinct_from_missing_instrumentation(self):
        ledger = derive(ROOT)
        rows = {r['slot']: r for r in ledger['slots'] if r.get('matrix_gap') == 'not evaluated'}
        self.assertEqual(set(rows), {'4.0', '5.0', '6.0', '7.0', '128.0'})
        for row in rows.values():
            self.assertTrue(row['function_entered'])
            self.assertGreater(row['per_trial']['function_entries'], 0)
            self.assertEqual((row['per_trial']['true'], row['per_trial']['false']), (0, 0))
        missing = {r['slot']: r for r in ledger['slots'] if r.get('matrix_gap') == 'no profile counter'}
        self.assertEqual(len(missing), 54)
        self.assertIn('3.0', missing)
        self.assertEqual(missing['3.0']['other_measured_slots_at_span'], ['3.1'])
        self.assertEqual(missing['95.1']['other_measured_slots_at_span'], ['95.0', '95.2', '95.4'])
        for key, row in missing.items():
            alternatives = row['other_measured_slots_at_span']
            self.assertTrue(alternatives)
            self.assertFalse(missing.keys() & set(alternatives))
            self.assertTrue(all(k.split('.')[0] == key.split('.')[0] for k in alternatives))
            self.assertNotIn('pair', row)
            self.assertIsNone(row['per_trial'])
            self.assertNotIn('function_entered', row)
        self.assertEqual(ledger['by_rule'], {'unique-cause-compatible': 256, 'masking': 9})
        self.assertIsNone(ledger['release_denominator'])
        self.assertIsNone(ledger['release_coverage_percent'])

    def test_every_pair_must_resolve_to_distinct_cases_and_possible_vectors(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        original = next(row['pair'] for row in read('s03/current/ledger')['slots'] if row['slot'] == '123.0')
        for mutation in ('unknown', 'same', 'target', 'changed', 'decision', 'type', 'operand', 'proof', 'trace'):
            with self.subTest(mutation=mutation):
                pair = deepcopy(original)
                if mutation == 'unknown':
                    pair['cases'][0] = 'S03-NO-SUCH-CASE'
                elif mutation == 'same':
                    pair['cases'][0] = pair['cases'][1]
                elif mutation == 'target':
                    pair['traces'][1] = '--'
                elif mutation == 'changed':
                    pair['traces'][1] = 'FF'
                elif mutation == 'decision':
                    pair['decisions'][1] = True
                elif mutation == 'type':
                    pair['decisions'][1] = 0
                elif mutation == 'operand':
                    pair['operands'][1] = '3.0'
                elif mutation == 'proof':
                    pair['non_target_proof'] = ' '
                else:
                    pair['traces'].reverse()
                with self.assertRaises(ValueError):
                    validate_pair_observations({'123.0': pair}, reports)
        # A skipped peer check on the last invocation requires an entry
        # without an evaluation, even when 128 earlier calls evaluated it.
        reports[GROUPS.index('faults')]['trials'][1]['configured/udp/full']['counts']['124.0'] = [129, 0, 129]
        with self.assertRaisesRegex(ValueError, 'contradicts profile'):
            validate_pair_observations({'123.0': original}, reports)

    def test_scope_totals_and_open_review_queue_match_the_ledger(self):
        ledger = read('s03/current/ledger')
        register = (ROOT / 'technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv').read_text()
        rows = [line for line in register.splitlines() if line.startswith('S03-')]
        self.assertEqual(len(rows), len(ledger['paired']))
        for line in rows:
            scope = line.split('\t')[0]
            paired, opened = ledger['paired'][scope], ledger['unpaired'][scope]
            noun = 'slot' if opened == 1 else 'slots'
            self.assertIn(f'{paired} candidate pairs pending review and {opened} open {noun}.', line)
        self.assertEqual(ledger['review_needed'], {
            'instrumentation': 54, 'dispatcher or input invariant': 37, 'dependent operand': 12,
            'task or pool lifetime': 10, 'protocol or socket behavior': 12,
        })
        for row in ledger['slots']:
            self.assertEqual('review_needed' in row, 'matrix_gap' in row)

    def test_fresh_range_export_must_include_every_file_and_folded_copy(self):
        files = {path: [] for path in PATHS}
        for (path, *span), count in selected_spans(self.base).items():
            files[path].extend([[*span, 0, 0, 0, 0, 4]] * count)
        self.assertEqual(reconcile(self.base, files), {})
        path = 'crates/tdns-resolver/src/backend.rs'
        self.assertEqual(files.pop(path), [])
        with self.assertRaisesRegex(ValueError, 'file set'):
            reconcile(self.base, files)
        files[path] = []
        site = next(s for s in self.base['sites'] if 'folded' in s)
        files[site['path']].remove(site['folded']['branch'])
        with self.assertRaisesRegex(ValueError, 'spans differ'):
            reconcile(self.base, files)
        files[site['path']].append(site['folded']['branch'])
        files[path].append([488, 19, 488, 30, 0, 0, 0, 0, 4])
        with self.assertRaisesRegex(ValueError, 'spans differ'):
            reconcile(self.base, files)

    def test_scope_review_must_retain_source_only_and_outside_sites(self):
        for mutation in ('source', 'shared', 'outside', 'owner', 'overlap', 'multiplicity'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/scopes')
                path = 'crates/tdns-transport/src/quic.rs'
                if mutation == 'source':
                    report['source_review']['crates/tdns-resolver/src/backend.rs']['propagation'].clear()
                elif mutation == 'shared':
                    report['memberships']['S03-EARLY']['slots'] -= 2
                elif mutation == 'outside':
                    report['outside_ranges'].pop(path)
                elif mutation == 'owner':
                    report['proposed_transport_owners'][path] = 'S04-LISTS'
                elif mutation == 'overlap':
                    report['outside_ranges'][path] = [[105, 21, 105, 29, 1]]
                else:
                    report['outside_ranges'][path][0][-1] = True
                with self.assertRaises(ValueError):
                    validate_audit(ROOT, self.base, report)

    def test_private_replies_must_stop_at_the_first_public_check(self):
        for mutation in ('leak', 'extra-call', 'length', 'type'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/public')
                row = report['trials'][1]['aname']
                if mutation == 'extra-call':
                    row['counts']['158.0'] = [1, 1, 2]
                elif mutation == 'length':
                    row['counts']['105.1'] = [0, 1, 1]
                else:
                    for field in ('ordinary', 'outcome'):
                        if mutation == 'leak':
                            row[field]['client_replies'] = [row[field]['peer_reply']]
                        else:
                            row[field]['peer_reply'] = report['trials'][1]['public'][field]['peer_reply']
                with self.assertRaises(ValueError):
                    public_pairs(ROOT, self.base, report)

    def test_pktinfo_requires_one_delivered_packet_and_a_skipped_multicast_check(self):
        for mutation in ('control', 'packet', 'reply', 'target', 'skip', 'dispatch', 'ordinary'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/pktinfo')
                trial = report['trials'][1]
                row = trial['unspecified']
                if mutation == 'control':
                    trial['loopback']['counts']['142.0'] = [0, 2, 2]
                elif mutation == 'packet':
                    row['outcome']['packet_info'] *= 2
                elif mutation == 'reply':
                    row['outcome']['replies'] = trial['loopback']['outcome']['replies']
                elif mutation == 'target':
                    row['counts']['142.0'] = [0, 1, 2]
                elif mutation == 'skip':
                    row['counts']['143.0'] = [0, 1, 2]
                elif mutation == 'dispatch':
                    row['counts']['99.1'] = [0, 0, 1]
                else:
                    row['ordinary']['packet_info'] = []
                with self.assertRaises(ValueError):
                    pktinfo_pairs(ROOT, self.base, report)

    def test_linked_counters_must_agree_with_raw_profiles(self):
        census = read('s03/current/counters')
        for mutation in ('mapping', 'invented', 'missing', 'hash', 'unlinked', 'alias', 'size', 'bounds'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/linked')
                symbols = report['symbols']
                first, second, *_ = symbols.values()
                if mutation == 'mapping':
                    symbols.popitem()
                elif mutation == 'invented':
                    next(r for r in symbols.values() if not r['blocks'])['blocks'] = [[0, 1]]
                elif mutation == 'missing':
                    first['blocks'] = []
                elif mutation == 'hash':
                    first['cfg'] = '0x1234567890abcdef'
                elif mutation == 'unlinked':
                    next(r for r in symbols.values() if not r['blocks'])['cfg'] = '0x1234567890abcdef'
                elif mutation == 'alias':
                    second['blocks'] = first['blocks']
                elif mutation == 'size':
                    first['blocks'][0][1] += 1
                else:
                    first['blocks'][0][0] = report['counters']
                with self.assertRaises(ValueError):
                    validate_linked(self.base, census, report)

    def test_linked_record_parser_requires_a_complete_counter_partition(self):
        name = (1).to_bytes(8, 'little').hex()
        mapping = FUNCTION.pack(1, 1, 42, 0) + bytes(4)
        record = PROFILE.pack(1, 42, -16, 2)
        sections = [(0, mapping), (116, record), (100, bytes(16))]
        self.assertEqual(reconcile_linked({name: ['0.0']}, sections)['symbols'][name]['blocks'], [[0, 2]])
        for malformed in (mapping[:-4], mapping * 2):
            with self.assertRaises(ValueError):
                reconcile_linked({name: ['0.0']}, [(0, malformed), *sections[1:]])
        for malformed in (PROFILE.pack(1, 43, -16, 2), PROFILE.pack(1, 42, -8, 1),
                          PROFILE.pack(1, 42, -16, 1), record + PROFILE.pack(1, 42, -16-PROFILE.size, 2)):
            with self.assertRaises(ValueError):
                reconcile_linked({name: ['0.0']}, [sections[0], (116, malformed), sections[2]])

    def test_expired_retry_must_stop_before_a_second_question(self):
        for case in ('udp', 'tls', 'https', 'doq', 'tcp', 'handshake'):
            with self.subTest(proto=case):
                report = read('s03/current/deadlines')
                row = report['trials'][0][case + '/expired']
                for field in ('ordinary', 'outcome'):
                    row[field]['requests'].append(case + '/plain')
                with self.assertRaisesRegex(ValueError, 'application outcome'):
                    deadline_pairs(ROOT, self.base, report)

    def test_counter_inventory_is_bound_to_symbols_and_profiles(self):
        reports = [read('s03/current/' + name) for name in GROUPS]
        for mutation in ('invented', 'missing', 'duplicate', 'size', 'copies', 'hash', 'profiles', 'total'):
            with self.subTest(mutation=mutation):
                census = read('s03/current/counters')
                rows = census['records']
                if mutation == 'invented':
                    next(r for r in rows if r['counters'] is None)['counters'] = rows[0]['counters']
                elif mutation == 'missing':
                    rows.pop()
                elif mutation == 'duplicate':
                    rows[1]['slots'] = rows[0]['slots']
                elif mutation == 'size':
                    rows[0]['counters'][1] = True
                elif mutation == 'copies':
                    rows[0]['counters'][2] += 1
                elif mutation == 'hash':
                    rows[0]['counters'][0] = '0x123'
                elif mutation == 'profiles':
                    census['profiles_sha256'] = '0' * 64
                else:
                    census['profile_count'] = float(census['profile_count'])
                with self.assertRaises(ValueError):
                    validate_counters(ROOT, self.base, reports, census)
        reports[0]['trials'][0]['plain']['counts']['3.0'] = [0, 0, 1]
        with self.assertRaisesRegex(ValueError, 'counterless slot'):
            validate_counters(ROOT, self.base, reports, read('s03/current/counters'))

    def test_packaged_daemon_must_match_each_case_in_both_runs(self):
        reports = {name: read('s03/current/' + name) for name in GROUPS}
        for mutation in ('identity', 'group', 'trial', 'case', 'outcome'):
            with self.subTest(mutation=mutation):
                ordinary = read('s03/current/ordinary')
                groups = ordinary['groups']
                if mutation == 'identity':
                    ordinary['daemon'] = '0' * 64
                elif mutation == 'group':
                    groups.pop('leases')
                elif mutation == 'trial':
                    groups['edges'].pop()
                elif mutation == 'case':
                    groups['credit'][1].pop('native/h3/good')
                else:
                    groups['matrix'][1]['plain'] = groups['matrix'][1]['wild'] + ['extra']
                with self.assertRaises(ValueError):
                    validate_ordinary(ROOT, reports, ordinary)
        faults = reports['faults']
        faults['trials'][1]['configured/udp/short']['ordinary']['sends'] = False
        with self.assertRaisesRegex(ValueError, 'ordinary socket'):
            socket_pairs(ROOT, self.base, faults)

    def test_boundary_pairs_require_the_identified_invocation(self):
        for suite, check, case, key, wrong in (
                ('deadlines', deadline_pairs, 'udp/expired', '95.2', [0, 2, 2]),
                ('deadlines', deadline_pairs, 'tcp/expired', '95.4', [0, 1, 1]),
                ('deadlines', deadline_pairs, 'handshake/expired', '95.0', [0, 1, 1]),
                ('deadlines', deadline_pairs, 'tls/expired', '59.0', [0, 2, 2]),
                ('deadlines', deadline_pairs, 'https/expired', '38.1', [0, 2, 2]),
                ('deadlines', deadline_pairs, 'doq/expired', '191.0', [0, 2, 2]),
                ('faults', socket_pairs, 'native/tcp/release', '110.0', [1, 0, 1]),
                ('faults', socket_pairs, 'configured/udp/full', '124.0', [128, 1, 129]),
                ('faults', socket_pairs, 'configured/udp/short', '139.0', [0, 1, 1]),
                ('faults', socket_pairs, 'native/udp/blocked', '145.0', [0, 1, 1]),
                ('credit', credit_pairs, 'native/h3/empty', '34.0', [0, 1, 1]),
                ('credit', credit_pairs, 'configured/doq/blocked', '57.1', [0, 1, 1]),
                ('leases', lease_pairs, 'https/age', '41.1', [9, 0, 9]),
                ('leases', lease_pairs, 'tls/age', '63.0', [0, 9, 9]),
                ('leases', lease_pairs, 'https/evict', '42.0', [0, 17, 17]),
                ('leases', lease_pairs, 'tls/renew', '67.0', [1, 0, 1]),
                ('edges', edge_pairs, 'native/h2/full', '26.0', [1, 15, 1]),
                ('edges', edge_pairs, 'configured/udp/response', '105.1', [0, 1, 1]),
                ('edges', edge_pairs, 'tls/stale', '62.0', [2, 0, 3])):
            with self.subTest(case=case, slot=key):
                report = read('s03/current/' + suite)
                counts = report['trials'][1][case]['counts']
                self.assertNotEqual(counts[key], wrong)
                counts[key] = wrong
                with self.assertRaises(ValueError):
                    check(ROOT, self.base, report)

    def test_socket_case_and_kernel_result_are_independently_checked(self):
        for mutation in ('omitted', 'reassigned', 'send-count', 'injection'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/faults')
                trial = report['trials'][0]
                case = 'configured/udp/blocked'
                if mutation == 'omitted':
                    del trial[case]
                elif mutation == 'reassigned':
                    trial[case], trial['configured/udp/open'] = trial['configured/udp/open'], trial[case]
                else:
                    row = trial[case]
                    for outcome in (row['outcome'], row['ordinary']):
                        if mutation == 'send-count':
                            outcome['sends'] = 2
                        else:
                            outcome['injection'] = 'sendmsg:error=EIO:when=1'
                with self.assertRaises(ValueError):
                    socket_pairs(ROOT, self.base, report)

    def test_callsite_counts_cannot_be_merged(self):
        calls = read('s03/current/destination')
        for row, count in zip(calls['observations'][0]['calls'], (2, 0), strict=True):
            row['count'] = count
        with self.assertRaisesRegex(ValueError, 'attribution'):
            destination_pair(ROOT, self.base, read('s03/current/matrix'), calls)

    def test_authority_count_mismatch_must_skip_additionals(self):
        report = read('s03/current/sections')
        report['trials'][0]['authority']['counts']['150.0'] = [0, 7, 7]
        with self.assertRaisesRegex(ValueError, 'authority loss'):
            section_pairs(ROOT, self.base, report)

    def test_diagnostic_retry_must_recheck_size_and_preserve_fitting_answer(self):
        for mutation in ('skipped-retry', 'lost-answer'):
            with self.subTest(mutation=mutation):
                report = read('s03/current/sections')
                trial = report['trials'][1]
                if mutation == 'skipped-retry':
                    trial['diagnostic']['counts']['154.0'] = [1, 0, 2]
                else:
                    trial['diagnostic-only']['outcome']['reply'] = trial['diagnostic']['outcome']['reply']
                with self.assertRaises(ValueError):
                    section_pairs(ROOT, self.base, report)

    def test_doq_checkout_must_be_attributable(self):
        report = read('s03/current/doq')
        report['trials'][1]['pool/reopen']['counts']['196.0'] = [1, 0, 2]
        with self.assertRaisesRegex(ValueError, 'checkout attribution'):
            doq_pairs(self.base, report)

    def test_doq_capacity_requires_one_eviction(self):
        pressure = read('s03/current/pressure')
        pressure['trials'][1]['doq-capacity']['counts']['193.0'] = [0, 17, 17]
        with self.assertRaisesRegex(ValueError, 'capacity or expiry attribution'):
            pressure_pairs(ROOT, self.base, pressure, read('s03/current/cold'))

    def test_doq_cold_caller_must_evaluate_retry_guard(self):
        cold = read('s03/current/cold')
        cold['trials'][0]['stream-cold']['counts']['194.0'] = [0, 0, 1]
        with self.assertRaisesRegex(ValueError, 'stream retry attribution'):
            pressure_pairs(ROOT, self.base, read('s03/current/pressure'), cold)

    def test_doq_view_must_have_a_distinct_connection(self):
        report = read('s03/current/doq-views')
        report['runs'][1]['peer_connections_by_step'][2] = [0]
        with self.assertRaisesRegex(ValueError, 'view partition'):
            check_views(ROOT, self.base, report)

    def test_second_trial_must_reproduce_short_circuit(self):
        report = read('s03/current/extra')
        report['trials'][1]['ipv6-unspecified']['counts']['81.0'] = [0, 1, 1]
        with self.assertRaisesRegex(ValueError, 'trace differs'):
            extra_pairs(self.base, report)


class PolicyTests(unittest.TestCase):
    def test_refresh_rejects_lost_proofs_or_changed_observations(self):
        name = 'forwarding-decisions'
        baseline = read('s04/' + name)
        original = read('s04/current/' + name)
        for mutation in ('skip', 'different-symbol', 'decision', 'pair', 'control', 'dispatch', 'rule', 'binary'):
            with self.subTest(mutation=mutation):
                report = deepcopy(original)
                row = report['observations'][4]
                if mutation == 'skip':
                    row['branch_counts_true_false'][1] = [0, 1]
                elif mutation == 'different-symbol':
                    row['occurrence'] += 'x'
                elif mutation == 'decision':
                    row['outcome'] = 1
                elif mutation == 'pair':
                    report['pairs'][1]['fixed_by_rule_stimulus'] = []
                elif mutation == 'control':
                    report['controls_rejected'].pop()
                elif mutation == 'dispatch':
                    row['application']['rcode'] = 2
                elif mutation == 'rule':
                    row['rules']['condition_values'][0] = False
                else:
                    row['binary_sha256'] = '0' * 64
                with self.assertRaises(ValueError):
                    validate_policy(report, baseline)

    def test_zero_invocations_cannot_be_false(self):
        record = read('s04/current/report-mode-decisions')
        record['observations'][0]['ede_gate']['invocations'] = False
        with self.assertRaisesRegex(ValueError, 'invocation'):
            validate_policy(record, read('s04/report-mode-decisions'))

    def test_feed_validator_does_not_count_as_changed_content(self):
        report = read('s04/feed-status/decisions')
        report['trials'][0]['validator']['counts'][2] = [0, 1]
        with self.assertRaisesRegex(ValueError, 'refresh path'):
            validate_feed_decisions(ROOT, report)

    def test_reject_304_without_a_cache_claiming_publication(self):
        report = read('s04/feed-status/decisions')
        report['trials'][1]['cold-304']['outcome']['published'] = True
        with self.assertRaisesRegex(ValueError, 'publication'):
            validate_feed_decisions(ROOT, report)

    def test_feed_clocks_cannot_move_on_failure_or_restart(self):
        for position, field, value in [(2, 1, 123), (3, 3, '0' * 64), (4, 0, 0), (1, 0, -1)]:
            with self.subTest(position=position):
                report = read('s04/feed-status/daemon')
                report['runs'][1]['states']['b'][position][field] = value
                with self.assertRaises(ValueError):
                    validate_feed(report)
