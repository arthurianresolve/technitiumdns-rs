#!/usr/bin/env python3
"""Verify submitted synthetic observations offline; never writes expected evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if __name__ == '__main__' and not sys.argv[1:]:
    from evidence_runner import verify_in_phases
    raise SystemExit(verify_in_phases(Path(__file__)))
if __name__ == '__main__' and sys.argv[1:] != ['--comparisons-only']:
    raise SystemExit('usage: verify_evidence.py [--comparisons-only]')

from committed_sources import source_digests
from compare import compare, ROOT
from compare_policy_lists import require
from verify_foundation import verify_foundation
from verify_native_route_pairs import verify as verify_native_route_pairs
from verify_current_transport import verify_current_transport
from verify_feed_transitions import verify as verify_feed_transitions
from verify_feed_automatic import verify as verify_feed_automatic
from verify_feed_periodic_edits import verify as verify_feed_periodic_edits
from archived_s03_fixture import archived_root
from compare_resolver_pressure_reuse import verify_record as verify_pressure_reuse
from replay_capped_dot_ecs import verify_pair as verify_capped_dot_pair
from compare_resolver_ecs_unsolicited_doh2 import require_doh
from observe_cache import verify_pair as verify_cache_pair
from observe_private_cache import check as verify_private_cache
from observe_zero_cap_cache import check as verify_zero_cap_cache, controls as zero_cap_cache_controls
from observe_expired_stale_cache import check_record as verify_expired_stale_cache
from observe_plain_cache import verify_record as verify_plain_cache_record
from replay_stale_referral_recovery import verify_recovery
from signed_doh_ecs_record import verify as verify_signed_doh_ecs
from check_bind_ipv6_forwarding import verify as verify_bind_ipv6, verify_ecs_matrix
from check_bind_ksk import verify_record as verify_bind_ksk
from verify_cross_zone_dnssec import verify as verify_cross_zone
from observe_bind_ecs_views import verify as verify_bind_ecs_cache
from check_signed_ecs_overlap import SOURCES as SIGNED_ECS_SOURCES, verify as verify_signed_ecs_overlap
from check_original_signed_ecs import verify as verify_original_signed_ecs
from check_mtl_forks import verify as verify_mtl_forks
from check_mtl_dot import verify as verify_mtl_dot
from check_mtl_ksk import verify as verify_mtl_ksk
from check_powerdns_authority import verify as verify_powerdns_authority
from check_powerdns_recursor import verify as verify_powerdns_recursor
from mtl_dot_parent_change import verify as verify_parent_change
from check_mtl_rollover import verify as verify_rollover
from check_bind_parent_ds import check_trial as verify_bind_iterative_trial
from observe_signed_doh_cache import check_cache as verify_signed_doh_cache
from observe_stale_referral_cache import verify_record as verify_stale_referral_cache_record
from runtime_source import validate_runtime_source
from s03_cohort import ORDINARY as s03_ordinary
from verify_s03_refresh_inventory import verify as verify_s03_refresh_inventory
from check_iterative_nxdomain import (
    verify_pair as verify_iterative_negative_pair, controls as iterative_negative_controls,
    verify_before as verify_iterative_negative_before,
)
from compare_pq_policy import LATEST_PQ_REPLAY, verify_record as verify_pq_policy_record
from export_pq_dnssec_replays import verify_algorithm_record
from compare_authority import verify as verify_authority
from compare_decode import verify as verify_decode
from compare_native_admission import verify as verify_native_admission
from compare_native_routes import verify as verify_native_routes, verify_upstream_do
from compare_referral import verify as verify_referral
from compare_update_permission import verify as verify_update_permission
from compare_zone_transfer import check_report as verify_zone_transfer_report, controls as zone_transfer_controls
from verify_encrypted import verify as verify_encrypted
from compare_zones import verify as verify_zones
from reviewed_evidence import ARCHIVED_STALE_REFERRAL_REPLAY, ARCHIVED_S05_RUNTIME, ARCHIVED_SIGNED_DOH, verify_group, verify_s00, verify_s03, verify_s04_decisions, verify_s04_refresh, verify_s05_summaries
from compare_advanced_wire import validate_handoff, validate_report_modes, validate_wire as validate_advanced_wire
from compare_cname_policy import validate_cname
from compare_forwarding import validate_forwarding
from compare_resolver_iterative import verify_report as verify_iterative_report
from compare_resolver_iterative_ecs import validate_reference as validate_iterative_ecs_reference
from compare_resolver_ecs_reporting import validate_report as validate_resolver_ecs_reporting_report
from compare_resolver_ecs_private import validate_report as validate_resolver_ecs_private_report
from compare_resolver_ecs_benchmark_source import validate_reference as validate_ecs_benchmark_source_reference
from compare_resolver_ecs_benchmark_distinct import validate_reference as validate_ecs_benchmark_distinct_reference
from compare_resolver_ecs_explicit_zero_net import validate_reference as validate_ecs_explicit_zero_net_reference
from compare_resolver_ecs_cap_zero_no_client import validate_reference as validate_ecs_cap_zero_no_client_reference
from compare_resolver_ecs_cap_zero_explicit import validate_reference as validate_ecs_cap_zero_explicit_reference
from compare_resolver_cname_negative import validate_report as validate_cname_negative_reference
from compare_resolver_tc_incomplete import validate_report as validate_tc_incomplete_reference
from compare_resolver_negative_malformed import validate_report as validate_negative_malformed_reference
from compare_resolver_positive_ede import validate_report as validate_positive_ede_reference
from compare_resolver_source_settings import validate_report as validate_source_settings_reference
from compare_resolver_stale_broad_fallback import validate_report as validate_stale_broad_reference
from replay_native_negative_malformed import compare_independent as compare_native_negative_malformed
from replay_native_positive_ede import compare_independent as compare_native_positive_ede
from observe_admission_cache import verify as verify_admission_cache, controls as admission_cache_controls
from replay_native_timeout_fallback import compare_independent as compare_native_timeout_fallback
from replay_native_stale_broad_fallback import (
    compare_results as compare_native_stale_broad,
    validate_report as validate_native_stale_broad,
)
from replay_native_tc_incomplete import (
    compare_independent as compare_native_tc_incomplete,
    validate_report as validate_native_tc_incomplete_report,
)
from compare_resolver_udp_late import validate_report as validate_udp_late_reference
from replay_native_udp_late import (
    compare_independent as compare_native_udp_late,
    validate_report as validate_native_udp_late_report,
)
from replay_native_cname_negative import (
    compare_independent as compare_native_cname_negative,
    validate_report as validate_native_cname_negative_report,
)
from replay_native_ecs_private import (
    compare_independent as compare_native_ecs_private,
    validate_report as validate_native_ecs_private_report,
)
from replay_native_ecs_zero_boundaries import (
    compare_independent as compare_native_ecs_zero_boundaries,
    validate_report as validate_native_ecs_zero_boundaries_report,
)
from replay_native_ecs_cap_zero import compare_independent as compare_native_ecs_cap_zero
from replay_native_ecs_benchmark_source import (
    compare_independent as compare_native_ecs_benchmark_source,
    validate_report as validate_native_ecs_benchmark_source_report,
)
from replay_native_ecs_benchmark_distinct import compare_independent as compare_native_ecs_benchmark_distinct
from compare_resolver_stale_cname_scope import validate_report as validate_stale_cname_scope_reference
from replay_native_stale_cname_scope import (
    compare_independent as compare_native_stale_cname_scope,
)
from replay_native_stale_zero_ttl import compare_independent as compare_native_stale_zero_ttl
from replay_native_ecs_stale_zero_ttl import compare_independent as compare_native_ecs_stale_zero_ttl
from replay_native_stale_referral import compare_independent as compare_native_stale_referral
from replay_native_ecs_zero_denial import (
    inputs_and_reference as zero_denial_inputs,
    verify_export as verify_native_zero_denial_export,
)
from compare_resolver_negative_candidate import validate_report as validate_resolver_negative_candidate_report
from replay_native_view_atomic import (compare_independent as compare_native_view_independent,
                                       validate_report as validate_native_view_report)
from check_iterative_ecs_candidate import (compare_independent as compare_iterative_ecs_independent,
                                           validate as validate_iterative_ecs_candidate)
from compare_forwarded_validation import load_report as compare_forwarded_validation
from compare_resolver_admission import CONTROLS as RESOLVER_ADMISSION_CONTROLS, validate_trial as validate_resolver_admission
from compare_resolver_waiter_cap import validate_reference as validate_waiter_cap_reference
from replay_native_waiter_cap import compare_independent as compare_native_waiter_cap
from compare_resolver_disconnect import (CONTROLS as RESOLVER_DISCONNECT_CONTROLS,
                                         SHARED_CONTROLS, validate_trial as validate_resolver_disconnect)
from compare_resolver_ecs import (validate_provenance as verify_ecs_provenance,
                                  validate_reference as validate_resolver_ecs_reference)
from compare_resolver_ecs_zero_coexist import validate_reference as validate_resolver_ecs_zero_coexist_reference
from compare_resolver_ecs_zero_coexist_wire import validate_reference as validate_resolver_ecs_zero_coexist_wire_reference
from compare_resolver_ecs_chronological import validate_reference as validate_resolver_ecs_chronological_reference
from compare_resolver_ecs_overlap_live import validate_reference as validate_resolver_ecs_overlap_live_reference
from compare_resolver_ecs_covering_client import validate_reference as validate_resolver_ecs_covering_client_reference
from compare_resolver_ecs_covering_lower import validate_reference as validate_resolver_ecs_covering_lower_reference
from compare_resolver_ecs_v6_stale_covering import validate_reference as validate_ecs_v6_stale_covering_reference
from compare_resolver_ecs_overlap_reverse import validate_reference as validate_resolver_ecs_overlap_reverse_reference
from compare_resolver_ecs_overlap_concurrent import validate_reference as validate_resolver_ecs_overlap_concurrent_reference
from compare_resolver_cache_admission import validate_reference as validate_resolver_cache_admission_reference
from compare_resolver_cache_maintenance import validate_reference as validate_resolver_cache_maintenance_reference
from compare_resolver_stale_zero_ttl import validate_reference as validate_resolver_stale_zero_ttl_reference
from compare_resolver_ecs_stale_zero_ttl import validate_reference as validate_resolver_ecs_stale_zero_ttl_reference
from compare_resolver_ecs_overlap_expiry import validate_reference as validate_resolver_ecs_overlap_expiry_reference
from compare_resolver_ecs_overlap_narrow_expiry import validate_reference as validate_resolver_ecs_overlap_narrow_expiry_reference
from compare_resolver_ecs_special import validate_reference as validate_resolver_ecs_special_reference
from compare_resolver_ecs_special_wire import validate_reference as validate_resolver_ecs_special_wire_reference
from compare_resolver_ecs_cap_wire import validate_reference as validate_resolver_ecs_cap_wire_reference
from compare_resolver_ecs_v6_cap_wire import validate_reference as validate_resolver_ecs_v6_cap_wire_reference
from compare_resolver_ecs_zero_wire import validate_reference as validate_resolver_ecs_zero_wire_reference
from compare_resolver_ecs_refused import validate_reference as validate_resolver_ecs_refused_reference
from compare_resolver_ecs_unsolicited import validate_reference as validate_resolver_ecs_unsolicited_reference
from compare_resolver_ecs_unsolicited_multi import validate_reference as validate_resolver_ecs_unsolicited_multi_reference
from compare_resolver_ecs_mixed_io import validate_reference as validate_resolver_ecs_mixed_io_reference
from compare_resolver_ecs_expiry import validate_reference as validate_resolver_ecs_expiry_reference
from compare_resolver_ecs_expiry_wire import validate_reference as validate_resolver_ecs_expiry_wire_reference
from compare_resolver_ecs_views import validate_reference as validate_resolver_ecs_views_reference
from compare_resolver_ecs_joint import validate_reference as validate_resolver_ecs_joint_reference
from compare_resolver_ecs_wire import validate_reference as validate_resolver_ecs_wire_reference
from compare_resolver_sharing import (CONTROLS as RESOLVER_SHARING_CONTROLS,
                                      ALL_EXPIRED_CONTROLS, RECOVERY_CONTROLS,
                                      validate_trial as validate_resolver_sharing)
from compare_policy_check_time import validate_report as validate_check_time_report
from compare_policy_refresh import validate_reviewed_refresh
from compare_policy_report import validate_reports
from compare_policy_selector import validate_selectors
from compare_policy_wire import validate_packets
from compare_resolver_reply import CONTROLS as RESOLVER_REPLY_CONTROLS, packets_match as validate_resolver_replies
from compare_resolver_signed_stale import (
    CONTROLS as RESOLVER_SIGNED_STALE_CONTROLS, validate_candidate as validate_signed_stale_candidate,
    validate_trials as validate_signed_stale_trials,
)
from compare_resolver_signed_stale_expiry import (
    CONTROLS as SIGNED_EXPIRY_CONTROLS, validate_normalized as validate_signed_expiry,
)
from compare_resolver_stale import (
    CONTROLS as RESOLVER_STALE_CONTROLS, validate_candidate as validate_stale_candidate, validate_trials as validate_stale_trials,
)
from compare_resolver_stale_referral import validate_reference as validate_stale_referral_reference
from compare_resolver_stale_sharing import (CONTROLS as RESOLVER_STALE_SHARING_CONTROLS,
                                           INELIGIBLE_CONTROLS,
                                           validate_trial as validate_resolver_stale_sharing)
from compare_resolver_validation import (CONTROLS as RESOLVER_VALIDATION_CONTROLS,
                                         same_record, validate_trials as validate_resolver_trials)
from compare_resolver_validation_dual_signature import CONTROLS as DUAL_SIGNATURE_CONTROLS
from compare_resolver_validation_failure_expiry import (
    CONTROLS as FAILURE_EXPIRY_CONTROLS,
    validate_report as validate_failure_expiry_report,
)
from compare_resolver_failure import (
    CONTROLS as COLD_FAILURE_CONTROLS,
    validate_report as validate_cold_failure_report,
)
from compare_resolver_timeout import (
    CONTROLS as COLD_TIMEOUT_CONTROLS,
    validate_report as validate_cold_timeout_report,
)
from compare_resolver_timeout_fallback import (
    CONTROLS as TIMEOUT_FALLBACK_CONTROLS,
    validate_report as validate_timeout_fallback_report,
)
from compare_resolver_timeout_fallback_concurrent import (
    CONTROLS as TIMEOUT_FALLBACK_CONCURRENT_CONTROLS,
    validate_source as validate_timeout_fallback_concurrent_source,
)
from compare_resolver_views import validate_candidate as validate_view_candidate, validate_report as validate_view_report
from compare_resolver_view_admission import validate_report as validate_view_admission_report
from compare_resolver_multi_target import validate_report as validate_multi_target_report
from compare_resolver_multi_ede_bound import validate_report as validate_multi_ede_bound_reference
from replay_native_multi_ede_bound import (compare_independent as compare_native_multi_ede_bound,
                                           validate_report as validate_native_multi_ede_report)
from compare_resolver_multi_cap import validate_reference as validate_multi_cap_reference
from compare_resolver_multi_stale import validate_reference as validate_multi_stale_reference
from compare_resolver_multi_stale_failure import validate_reference as validate_multi_stale_failure_reference
from compare_resolver_multi_stale_negative import validate_reference as validate_multi_stale_negative_reference
from compare_resolver_multi_stale_views import validate_reference as validate_multi_stale_views_reference
from compare_resolver_multi_stale_disconnect import validate_reference as validate_multi_stale_disconnect_reference
from compare_resolver_multi_stale_joined_disconnect import validate_reference as validate_multi_stale_joined_disconnect_reference
from capture_forwarder_trials import validate_pair as validate_forwarder_trial_reference
from compare_resolver_multi_target_sharing import validate_report as validate_multi_target_sharing_report
from compare_resolver_multi_target_edns_sharing import validate_reference as validate_multi_target_edns_sharing_reference
from compare_resolver_multi_target_option_sharing import validate_reference as validate_multi_target_option_sharing_reference
from compare_resolver_doh_forwarding import validate_report as validate_doh_forwarding_report
from compare_resolver_doh_hostname import validate_report as validate_doh_hostname_report
from compare_resolver_dot_forwarding import validate_report as validate_dot_forwarding_report
from compare_resolver_dot_sni import validate_report as validate_dot_sni_report
from compat_deviations import check as check_compat_deviations, check_adjudication
from verify_s05_followups import verify as verify_s05_followups
from verify_native_waiter_lifecycle import verify as verify_native_waiter_lifecycle
from verify_waiter_deadlines import verify as verify_waiter_deadlines
from doq_views_evidence import verify as verify_doq_views_lifecycle
from cache_maintenance_evidence import verify as verify_cache_maintenance_lifecycle
from native_integration_evidence import verify as verify_native_integration_lifecycle
from verify_waiter_retry_deadlines import verify as verify_waiter_retry_deadlines
from verify_s03_client_admission_cli import verify as verify_s03_client_admission_cli
from verify_s03_listener_socket import verify as verify_s03_listener_socket
from verify_s03_http_physical import verify as verify_s03_http_physical
from verify_s03_release_harness import verify as verify_s03_release_harness
from verify_s03_receive_harness import verify as verify_s03_receive_harness
from verify_s03_listener_tls_harness import verify as verify_s03_listener_tls_harness
from s03_mapping_dispositions import verify as verify_s03_mapping_dispositions
from verify_quiescence_copies import verify as verify_quiescence_copies
from verify_forwarding_index import verify as verify_forwarding_index
from verify_admission_cache_refresh import verify as verify_admission_cache_refresh
from verify_cache_state_refresh import verify as verify_cache_state_refresh
from verify_integrated_forwarder import verify as verify_integrated_forwarder
from check_resolver_negative_semantic_reference import main as check_negative_semantic_reference
from replay_ecs_v6_covering import validate_report as validate_ecs_v6_daemon_replay
from replay_ecs_v6_stale_covering import validate_report as validate_ecs_v6_stale_daemon_replay
from replay_native_ecs_v6_cap import (
    compare_independent as compare_native_ecs_v6_cap,
    validate_report as validate_native_ecs_v6_cap_report,
)
from verify_q046_current import verify as verify_q046_current
from verify_q046_quiescence_record import verify as verify_q046_quiescence_record

# Reopen the integrated replay on any change to the measured runtime.
print(verify_q046_current(), 'current Q046 pair replayed from committed captures; independent review remains open.')
print(
    verify_q046_quiescence_record(),
    'retained Q046 compiled-map record checked; raw-profile replay and independent review remain open.',
)
subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/check_paired_interface_udp.py')], check=True)
print('Q045 two-interface pinned-original/Rust capture verified; independent review and acceptance remain open.')
print(verify_integrated_forwarder(), 'integrated forwarder replay verified. Independent review remains open.')
print(verify_s03_refresh_inventory(), 'current-source S03 inventory verified; no pair or denominator credit; independent review remains open.')
print(verify_s03_mapping_dispositions(), 'S03 mapping metadata reconciled; duplicate physical copies remain open; no accepted coverage credit.')
print(verify_s03_client_admission_cli(), 'current-source admission-option candidate pairs verified; no accepted coverage credit; independent review remains open.')
print(verify_s03_listener_socket(), 'listener socket candidate pairs verified. Independent review remains open.')
print(verify_quiescence_copies(), 'Quiescence idle path attribution verified; no accepted MC/DC pairs.')
print(verify_s03_http_physical(), 'HTTP physical candidates verified. POST upper bound and review remain open.')
print(verify_s03_release_harness(), 'Current-source egress/TLS harness candidates verified; independent review remains open.')
print(verify_s03_receive_harness(), 'Current-source UDP receive harness candidates verified; independent review remains open.')
print(verify_s03_listener_tls_harness(), 'Current-source DoT handshake replay sites mapped; independent review remains open.')
subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/verify_udp_history.py')], check=True)
udp_folder = ROOT/'evidence/s03/multi-interface-udp'
for report in (udp_folder/'report.json', udp_folder/'report-after-doq-lifecycle.json',
               udp_folder/'report-after-client-admission.json', s03_ordinary):
    subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/multi_interface_udp.py'),
                    'verify', str(report)], check=True)
print(verify_waiter_retry_deadlines(), 'current-source default-worker retry deadlines verified; independent review remains open.')
print(verify_native_waiter_lifecycle(), 'current-source native library waiter limits/cancellation and the frozen prior matrix verified.')
print(verify_waiter_deadlines(), 'current-source paired daemon deadlines and the frozen prior matrix verified.')
print(verify_doq_views_lifecycle(), 'current-source DoQ view replay verified; independent review remains open.')
print(verify_cache_maintenance_lifecycle(), 'current-source cache maintenance replay verified; independent review remains open.')
print(verify_native_integration_lifecycle(), 'current-source native routing/referral replay verified; independent review remains open.')
print(verify_forwarding_index(), 'current-source forwarding-index comparison verified; independent review remains open.')
print(verify_admission_cache_refresh(), 'current-source positive/negative cache-admission replay verified; independent review remains open.')
print(verify_cache_state_refresh(), 'current-source cache-state schedules verified; signed integration and independent review remain open.')

folder = ROOT / 'evidence/s00'

verify_s00(folder)
observations = json.loads((folder / 'observations.json').read_text())
seeds = ROOT / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl'
if [r['input'] for r in observations['cases']] != [json.loads(line) for line in seeds.read_text().splitlines()]:
    raise ValueError('case inputs differ')
with tempfile.TemporaryDirectory() as directory:
    paths = [Path(directory) / label for label in ('a', 'b')]
    for label, path in zip(('a', 'b'), paths):
        path.write_text(''.join(json.dumps(r[label], separators=(',', ':')) + '\n' for r in observations['cases']))
    result = compare(seeds, *paths)
    submitted = json.loads((folder / 'comparison.json').read_text())
    if result != submitted:
        raise ValueError('comparison report differs')
processes = [json.loads((folder / f'process-{label}.json').read_text()) for label in ('a', 'b')]
if processes[0]['process_id'] == processes[1]['process_id']:
    raise ValueError('same process ID')
build = json.loads((folder / 'build.json').read_text())
for process in processes:
    expected = {a['name']: a['sha256'] for a in build['assemblies']}
    if {a['name']: a['sha256'] for a in process['loaded']} != expected:
        raise ValueError('loaded digest mismatch')
    if process['ttl_binding']['sha256'] != expected['TechnitiumLibrary.Net']:
        raise ValueError('TTL binding mismatch')
print('24 exact matches; four controls rejected; evidence digests and recorded assembly identities agree.')
print('Offline validation checks submitted records, not independent process execution or review approval.')

verify_foundation(ROOT)
print('S01 probe and S02 reference fixtures, provenance and condition vectors agree.')

verify_s03(ROOT)
verify_current_transport(archived_root())
print('S03 archived summaries, Q045 counters and release slots agree with their measured source. '
      'Current inventory and profiles are checked separately. No historical pair credit transfers.')

s04 = ROOT / 'evidence/s04'
reproduction = json.loads((folder / 'review-2026-12-15/reproduction.json').read_text())
core = {name: reproduction['build_sha256'][name] for name in ('DnsServerCore', 'TechnitiumLibrary.Net')}
policy_reports = []
for inputs_name, report_name in (
    ('list-inputs.json', 'list-parser-reference.json'),
    ('list-refresh-inputs.json', 'list-refresh-reference.json'),
    ('core-wire-inputs.json', 'core-wire-reference.json'),
    ('core-report-inputs.json', 'core-report-reference.json'),
    ('core-report-mode-inputs.json', 'core-report-mode-reference.json'),
    ('advanced-select-inputs.json', 'advanced-select-reference.json'),
    ('advanced-select-ipv6-inputs.json', 'advanced-select-ipv6-reference.json'),
    ('advanced-wire-inputs.json', 'advanced-wire-reference.json'),
    ('advanced-regex-inputs.json', 'advanced-regex-reference.json'),
    ('advanced-report-inputs.json', 'advanced-report-reference.json'),
    ('advanced-report-mode-inputs.json', 'advanced-report-mode-reference.json'),
):
    inputs_bytes = (s04 / inputs_name).read_bytes()
    inputs = json.loads(inputs_bytes)
    report = json.loads((s04 / report_name).read_text())
    if hashlib.sha256(inputs_bytes).hexdigest() != report['input_sha256']:
        raise ValueError(f'S04 input digest mismatch: {inputs_name}')
    assemblies = report['provenance']['assemblies']
    by_name = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in assemblies}
    if len(assemblies) != 4 or len(by_name) != 4 or any(by_name.get(name) != sha for name, sha in core.items()):
        raise ValueError(f'S04 loaded assembly identity mismatch: {report_name}')
    policy_reports.append((inputs, report))

(
    (parse_inputs, parse_report),
    (refresh_inputs, refresh_report),
    (wire_inputs, wire_report),
    (report_inputs, core_reports),
    (core_report_mode_inputs, core_report_modes),
    (selector_inputs, selector_report),
    (selector_ipv6_inputs, selector_ipv6_report),
    (advanced_wire_inputs, advanced_wire_report),
    (advanced_regex_inputs, advanced_regex_report),
    (advanced_report_inputs, advanced_reports),
    (advanced_report_mode_inputs, advanced_report_modes),
) = policy_reports
if any(report['provenance'] != parse_report['provenance'] for _, report in policy_reports[1:]):
    raise ValueError('S04 capture provenance differs')
if [row['variant'] for row in parse_report['variants']] != list(parse_inputs['variants']):
    raise ValueError('S04 parser fixtures are incomplete')
for variant in parse_report['variants']:
    requested = parse_inputs['variants'][variant['variant']].encode()
    if variant['case_id'] != parse_inputs['case'] or variant['feed_sha256'] != hashlib.sha256(requested).hexdigest():
        raise ValueError('S04 parser fixture input differs')
    if [row['name'] for row in variant['observations']] != parse_inputs['queries']:
        raise ValueError('S04 parser fixture membership is incomplete')
validate_reviewed_refresh(refresh_report, refresh_inputs)
validate_check_time_report(json.loads((s04 / 'list-check-time-observations.json').read_text()),
                           refresh_inputs, refresh_report)
validate_packets(wire_report['packets'], wire_inputs)
validate_reports(core_reports['reports'], report_inputs)
validate_reports(core_report_modes['reports'], core_report_mode_inputs)
validate_selectors(selector_report['selections'], selector_inputs)
validate_selectors(selector_ipv6_report['selections'], selector_ipv6_inputs)
validate_advanced_wire(advanced_wire_report['packets'], advanced_wire_inputs)
validate_advanced_wire(advanced_regex_report['packets'], advanced_regex_inputs)
validate_advanced_wire(advanced_reports['packets'], advanced_report_inputs)
validate_handoff(advanced_reports['packets'], advanced_report_inputs)
validate_advanced_wire(advanced_report_modes['packets'], advanced_report_mode_inputs)
validate_report_modes(advanced_report_modes['packets'], advanced_report_mode_inputs)
print('S04 input digests, pinned assembly identities, parser cases, refresh states, core and Advanced Blocking packets, reports and selectors agree.')
print('S04 per-feed HTTP timing windows agree with the frozen refresh baseline; internal per-feed check clocks remain unverified.')

forwarding_input = (s04 / 'forwarding-inputs.json').read_bytes()
forwarding_report = json.loads((s04 / 'forwarding-reference.json').read_text())
if hashlib.sha256(forwarding_input).hexdigest() != forwarding_report['input_sha256']:
    raise ValueError('S04 forwarding input digest mismatch')
original = forwarding_report['provenance']['assemblies']
forwarding_assemblies = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in original}
blocking_assemblies = {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in parse_report['provenance']['assemblies']
}
expected = {
    **core,
    'DnsServerCore.ApplicationCommon': blocking_assemblies['DnsServerCore.ApplicationCommon'],
    'AdvancedForwardingApp': 'bbceb861a835a54d0257ec27345e9eba6e155fba9c3814d551512ef5c6523806',
}
if len(original) != 4 or forwarding_assemblies != expected:
    raise ValueError('S04 forwarding assembly identity mismatch')
if validate_forwarding(forwarding_report['observations'], json.loads(forwarding_input)) != forwarding_report['impact']:
    raise ValueError('S04 forwarding impact differs')
print('S04 original forwarding selection and route-only impact match the locked inputs.')

for variant in ('single-label', 'adguard', 'adguard-schemes', 'rule-edges',
                'config-startup', 'config-domains', 'route-decisions', 'multi-pattern'):
    inputs = (s04 / f'forwarding-{variant}-inputs.json').read_bytes()
    report = json.loads((s04 / f'forwarding-{variant}-reference.json').read_text())
    if hashlib.sha256(inputs).hexdigest() != report['input_sha256']:
        raise ValueError(f'S04 forwarding input digest mismatch: {variant}')
    if report['provenance'] != forwarding_report['provenance']:
        raise ValueError(f'S04 forwarding provenance differs: {variant}')
    if validate_forwarding(report['observations'], json.loads(inputs)) != report['impact']:
        raise ValueError(f'S04 forwarding impact differs: {variant}')
print('S04 original forwarding order, rule edges, multi-pattern entries, startup and AdGuard reload observations match the locked inputs.')

for case, expected in (
    ('cname', core),
    ('cname-advanced', {**core, **blocking_assemblies}),
):
    cname_input = (s04 / f'{case}-inputs.json').read_bytes()
    cname_report = json.loads((s04 / f'{case}-reference.json').read_text())
    if hashlib.sha256(cname_input).hexdigest() != cname_report['input_sha256']:
        raise ValueError(f'S04 CNAME policy input digest mismatch: {case}')
    cname_provenance = cname_report['provenance']
    cname_assemblies = cname_provenance['assemblies']
    if len(cname_assemblies) != len(expected) or {
        row['identity'].split(', ', 1)[0]: row['sha256'] for row in cname_assemblies
    } != expected:
        raise ValueError(f'S04 CNAME policy assembly identity mismatch: {case}')
    if cname_provenance['observation_ms'] != 50:
        raise ValueError(f'S04 CNAME policy observation window differs: {case}')
    validate_cname(cname_report['packets'], json.loads(cname_input))
print('S04 original Core and Advanced Blocking CNAME chains, client questions and upstream observations match the locked inputs.')

# Same order and filenames as the S04 acceptance digest. Keep prior reviews reproducible.
fixture_paths = [p for pattern in ('*-inputs.json', '*-reference.json') for p in sorted(s04.glob(pattern))]
verify_group(ROOT, fixture_paths, '6e37faa67f8f2174fae2be01981f7d2c852f86a83652a58e362c716317fcca1c',
             'S04 reviewed fixture set')
verify_s04_refresh(ROOT, verify_s04_decisions(ROOT))
print(verify_feed_transitions())
print(verify_feed_automatic())
print(verify_feed_periodic_edits(trigger='periodic'))
print('S04 test builds reproduced 13 pairs. The release feed checks reproduced four additional pairs.')

verify_s05_summaries(ROOT)
check_negative_semantic_reference()
print('S05 input schedules, worker, encrypted and validation baselines match their reviewed matrices and digests.')
print('S05 same-client encrypted adapter failure and correction match the recorded traces; original behavior and integrated resolver parity remain open.')
print('S05 isolated veth resolver source-bind trials match the recorded peer and typed failure traces; original resolver parity remains open.')
print('S05 iterative validation adapter matrix matches its recorded observations; reference equivalence and integrated resolver parity remain open.')
print('S05 UDP forwarded validation adapter outcomes and peer traces match the recorded matrix; paired comparison follows.')
s05 = ROOT / 'evidence/s05'
source_settings_paths = [
    s05 / 'resolver-source-settings-inputs.json',
    s05 / 'resolver-source-settings-reference.json',
]
validate_source_settings_reference(source_settings_paths[1])
verify_group(ROOT, source_settings_paths,
             '0719308e0166af41918b6946ab2f1d005ff7e288f831048b4e16bb28daf4ee22',
             'S05 original resolver source-setting API and peer observation')
print('S05 original source settings accepted seven submissions and separately read back one no-set removal scenario; IPv6 outbound bind and matched Rust API remain unmeasured.')
broad_original_paths = [
    s05 / 'resolver-stale-broad-fallback-inputs.json',
    s05 / 'resolver-stale-broad-fallback-reference.json',
]
validate_stale_broad_reference(broad_original_paths[1])
verify_group(ROOT, broad_original_paths,
             'e20ba6cb9d9405f48235414d722ba64773aefb60876c94083a83f25567ea6d32',
             'S05 original A-only broad ECS TTL-zero refresh')
print('S05 original broad TTL-zero refresh retained a live narrow cache tag but refetched the covered client; eight controls rejected.')
zero_denial_paths = [
    s05 / 'resolver-ecs-zero-denial-inputs.json',
    s05 / 'resolver-ecs-zero-denial-reference.json',
]
verify_group(ROOT, zero_denial_paths,
             'ffe86e2dc3cbf322dde921751ee395e2618c663abdbee83e4d6a0eb00038385a',
             'S05 original TTL-zero scoped NXDOMAIN and NODATA capture')
zero_denial = json.loads(zero_denial_paths[1].read_bytes())
if (zero_denial['case'] != 'S05-STALE-ZERO-DENIAL'
        or len(set(zero_denial['process_ids'])) != 2
        or len(zero_denial['result']) != 2
        or len(zero_denial['repeat']) != 2
        or len(zero_denial['controls_rejected']) != 12
        or not zero_denial['assembly_digest_rejection']['rejected_before_capture']):
    raise ValueError('S05 original TTL-zero denial evidence summary changed')
print('S05 original TTL-zero scoped denials retained stale negative state and refetched the next covered read; 12 controls rejected.')
zero_denial_native_dir = s05 / 'resolver-ecs-zero-denial-native'
zero_denial_native_paths = [zero_denial_native_dir / name for name in
                            ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_paths,
             '916d4b71c98001eb124cade580e2c1bd10bfffd67e29b2e5648b94728de14084',
             'S05 source-bound native TTL-zero scoped denial pair')
zero_denial_spec, zero_denial_reference = zero_denial_inputs()
verify_native_zero_denial_export(zero_denial_native_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
print('S05 archived native TTL-zero scoped denial pair matches frozen packets, captured source and nine controls; direct daemon cache metadata remains unobserved.')
zero_denial_native_previous_dir = s05 / 'resolver-ecs-zero-denial-native-current-0efd006'
zero_denial_native_previous_paths = [zero_denial_native_previous_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_previous_paths,
             'fa0f67d4254ee68652427d60e79373ca1c2326dff76be0c9b8a0f1585101e0bb',
             'S05 previous source-bound native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_previous_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_12561e6_dir = s05 / 'resolver-ecs-zero-denial-native-current-12561e6'
zero_denial_native_12561e6_paths = [zero_denial_native_12561e6_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_12561e6_paths,
             '8531cdce1db870500c97a02dafdbd7bfc056f9176b4acd127f1a6c260e6fe027',
             'S05 archived source-bound native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_12561e6_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_c0f66df_dir = s05 / 'resolver-ecs-zero-denial-native-current-c0f66df'
zero_denial_native_c0f66df_paths = [zero_denial_native_c0f66df_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_c0f66df_paths,
             '7d3f61a8413b962d0de6c86633538eb7620e57e9abdb64ca5421a700db0919d3',
             'S05 archived c0f66df native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_c0f66df_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
cache_record = zero_denial_native_c0f66df_dir / 'cache.json'
if hashlib.sha256(cache_record.read_bytes()).hexdigest() != '43f73e5b00d49f5ecda2f092ddd869ff04a8b8f1e7af6824e25c4b509481283e':
    raise ValueError('S05 instrumented cache record changed')
verify_cache_pair(cache_record, zero_denial_spec, zero_denial_native_c0f66df_paths[:2])
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-1dae11e'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '3fa6caeb9b021f399ae898926a5e84056ca804046ceb036823a216f4a8db6e1a',
             'S05 archived 1dae11e native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
cache_record = zero_denial_native_current_dir / 'cache.json'
if hashlib.sha256(cache_record.read_bytes()).hexdigest() != '3796a8b4c54d193cfb9580cff84c5b8a64238661ce8923606767c955d6fe242a':
    raise ValueError('S05 instrumented cache record changed')
verify_cache_pair(cache_record, zero_denial_spec, zero_denial_native_current_paths[:2])
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-fc8a9ac'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '56647ae357eba110611a575c091c2af086ddacce34de1451dc10c948e6a9f87d',
             'S05 archived fc8a9ac native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
cache_record = zero_denial_native_current_dir / 'cache.json'
if hashlib.sha256(cache_record.read_bytes()).hexdigest() != '811189240ef9595055c7387b66f58c6d2d2803a336c661fa23f471b9a10e308c':
    raise ValueError('S05 archived fc8a9ac instrumented cache record changed')
verify_cache_pair(cache_record, zero_denial_spec, zero_denial_native_current_paths[:2])
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-63f278f'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '217665503ce1c32259cf2fcb22a783c950368b00212acb86ba07015ec1b30b13',
             'S05 archived 63f278f native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-f689781'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '4212933bb17f1eee1bed15297a0432e0758df7eef904852b719d20044276faa0',
             'S05 archived f689781 native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-8dd1782'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '99690808f566b4d36e7f52c0509661d2d23e6ac257d8e85d5e9ae70c23770936',
             'S05 archived 8dd1782 native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-35982ed'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             '7a08f4df417772a66ea6869cd4a6dbb664426e03b551bca9f52553fe8cd57947',
             'S05 archived 35982ed native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-e2b7d5e'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             'f3539984edf7c38e77165871f732db5db5b1d0d1469bc865c4a3a8cc7b5d6388',
    'S05 archived e2b7d5e native TTL-zero scoped denial pair')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
    require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-e55fb8f'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
    '02fda63a83af01cac6d9a419ff7dbb49c0a5c351e5b37ce5a3557ffe4e85ba48',
    'S05 archived e55fb8f native TTL-zero scoped denial pair including vendored runtime')
verify_native_zero_denial_export(zero_denial_native_current_dir,
    zero_denial_spec, zero_denial_reference, require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-edd819d'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
    '488b3ab836c3b977b12123f20f72b4934ea0326564b728ecc1adaa7082d28946',
    'S05 archived edd819d native TTL-zero scoped denial pair including vendored runtime')
verify_native_zero_denial_export(zero_denial_native_current_dir,
    zero_denial_spec, zero_denial_reference, require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-1d1e804'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
    '7bf3355466dcdd5c7121e9955ebfb255b457382d71e1c2d4116b09ff0bb9cc80',
             'S05 archived 1d1e804 native TTL-zero scoped denial pair including vendored runtime')
verify_native_zero_denial_export(zero_denial_native_current_dir,
    zero_denial_spec, zero_denial_reference,
                                 require_current=False)
zero_denial_native_current_dir = s05 / 'resolver-ecs-zero-denial-native-current-cd5aa23'
zero_denial_native_current_paths = [zero_denial_native_current_dir / name for name in
                                    ('candidate-a.json', 'candidate-b.json', 'comparison.json')]
verify_group(ROOT, zero_denial_native_current_paths,
             'a828c22cced5bae0f40b91b3c97928ca216be831985e1fed17c7c960a071a613',
             'S05 archived cd5aa23 native TTL-zero scoped denial pair including vendored runtime')
verify_native_zero_denial_export(zero_denial_native_current_dir,
                                 zero_denial_spec, zero_denial_reference,
                                 require_current=False)
for revision, expected_digest, current in [
        ('67341aa', 'd75cbe6bb58026c7a781275b49ae4baf6fa6df426a114c6ef70cc768f4328082', False),
        ('bee5a1e', '8d08a13495b1cd56a69cfeef5f490b129fdacf77f40a67e11847eb92f957dc7c', False),
        ('68700e9', 'a231f0f5c2c870f45e16a0cbfc95c0c86f8a9f29cc5a14104a67810715240ef9', False)]:
    denial_publication = s05 / f'resolver-ecs-zero-denial-native-current-{revision}'
    denial_files = [denial_publication / name for name in
                    ('candidate-a.json', 'candidate-b.json', 'comparison.json', 'cache.json')]
    verify_group(ROOT, denial_files, expected_digest, f'S05 TTL-zero denial and cache publications at {revision}')
    verify_native_zero_denial_export(denial_publication, zero_denial_spec, zero_denial_reference,
                                     require_current=current)
    verify_cache_pair(denial_files[3], zero_denial_spec, denial_files[:2])
    print(f'S05 TTL-zero scoped denial matched both stock replays and 16 cache publications at {revision}.')
signed_ecs_paths = [s05 / name for name in (
    'resolver-validation-ecs-inputs.json',
    'resolver-validation-ecs-reference.json',
    'resolver-validation-ecs-native-candidate-a.json',
    'resolver-validation-ecs-native-candidate-b.json',
    'resolver-validation-ecs-native-comparison.json',
)]
verify_group(ROOT, signed_ecs_paths,
             '562c4af3cb1f62ac28678065f9dd9cfc1cb9cdb183aa46186c363fdcc8be6249',
             'S05 original and native signed ECS pair')
signed_a, signed_b, signed_pair = (json.loads(path.read_bytes())
                                   for path in signed_ecs_paths[2:])
if (signed_pair['case'] != 'S05-ECS-001'
        or signed_pair['source_commit'] != signed_a['provenance']['source']['commit']
        or signed_a['provenance']['source'] != signed_b['provenance']['source']
        or signed_a['trials'] != signed_b['trials']
        or signed_pair['two_candidate_typed_runs_equal'] is not True
        or signed_pair['independent_processes'] != 10
        or signed_pair['client_rrsig_validity_checked_and_peer_bound'] is not True
        or len(signed_pair['original_differences']) != 25
        or len(signed_pair['controls_rejected']) != 10
        or signed_pair['candidate_cache_state_observed'] is not False):
    raise ValueError('S05 signed ECS public comparison changed')
signed_source = signed_a['provenance']['source']
if signed_source['commit'] != '6a8cc8c305c42cab49d9b1e4d829ca470e9b176e':
    raise ValueError('S05 signed ECS captured source commit changed')
if subprocess.run(['git', 'merge-base', '--is-ancestor',
                   signed_source['commit'], 'HEAD'], cwd=ROOT,
                  check=False, capture_output=True).returncode != 0:
    raise ValueError('S05 signed ECS captured source is not an ancestor')
if subprocess.check_output(['git', 'rev-parse',
                            signed_source['commit'] + ':crates'],
                           cwd=ROOT, text=True).strip() != signed_source['crates_tree']:
    raise ValueError('S05 signed ECS crates tree source differs')
signed_digests = source_digests(ROOT, signed_source['commit'], signed_source['source_sha256'])
for source_name, source_sha in signed_source['source_sha256'].items():
    if signed_digests[source_name] != source_sha:
        raise ValueError(f'S05 signed ECS archived source changed: {source_name}')
print('S05 original and native signed ECS reports remain source-bound; the capture-only cryptographic check is preserved by reviewed report hashes.')
negative_malformed_input_path = s05 / 'resolver-negative-malformed-inputs.json'
negative_malformed_reference_path = s05 / 'resolver-negative-malformed-reference.json'
validate_negative_malformed_reference(
    json.loads(negative_malformed_reference_path.read_bytes()),
    json.loads(negative_malformed_input_path.read_bytes()))
verify_group(ROOT, [negative_malformed_input_path, negative_malformed_reference_path],
             'c371a4c76f31f4b5f7e591a0a475e4cb4171d099077563e7e31f77ae93a40e85',
             'S05 original malformed-EDE negative cache admission reference')
print('S05 original negative admission preserves valid and unrelated SOA denials while malformed EDE causes a failure cache entry; nine controls rejected.')
def verify_historical_source(build, label):
    commit = build['source_commit']
    if subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                      cwd=ROOT, check=False, capture_output=True).returncode != 0:
        raise ValueError(f'{label} source is not an ancestor')
    expected = build['source_sha256']
    actual = source_digests(ROOT, commit, expected)
    for source, digest in expected.items():
        if actual[source] != digest:
            raise ValueError(f'{label} source blob changed: {source}')


negative_native_current = [
    s05 / 'resolver-negative-malformed-daemon-current-a.json',
    s05 / 'resolver-negative-malformed-daemon-current-b.json',
]
compare_native_negative_malformed(*negative_native_current, require_current=False)
verify_group(ROOT, negative_native_current,
             '98c334921cc649159abdc5d2fd1c4b3d985d80b480573d1b22ee8239c1e786fe',
             'S05 historical native negative admission pair')
for path in negative_native_current:
    verify_historical_source(json.loads(path.read_bytes())['provenance'],
                             'S05 historical native negative admission pair')
negative_native_pre_positive = [
    s05 / 'resolver-negative-malformed-daemon-current-pre-positive-ede-a.json',
    s05 / 'resolver-negative-malformed-daemon-current-pre-positive-ede-b.json',
]
verify_group(ROOT, negative_native_pre_positive,
             '34a9c8e842a93230e6e3ce10b4fd505f1e6552a764bb6551d8f82ca4c4ee676f',
             'S05 pre-positive-EDE native negative admission pair')
for path in negative_native_pre_positive:
    historical = json.loads(path.read_bytes())
    verify_historical_source(historical['provenance'], 'S05 historical negative admission')
    current = json.loads(negative_native_current[0].read_bytes())
    if (historical['rows'] != current['rows']
            or historical['reference_comparison'] != current['reference_comparison']):
        raise ValueError('S05 negative admission outcome changed from historical pair')
print('S05 final-source negative admission pair returned covering-SOA NXDOMAIN without short EDE and rejected six controls; earlier source-bound observations agree.')
positive_ede_input = s05 / 'resolver-positive-ede-inputs.json'
positive_ede_reference = s05 / 'resolver-positive-ede-reference.json'
validate_positive_ede_reference(positive_ede_reference)
verify_group(ROOT, [positive_ede_input, positive_ede_reference],
             '01318be969eb6e2863ef4829e0decad7fc56f2a00bbdaef74f6fc40360862d9a',
             'S05 original positive EDE admission reference')
positive_ede_native = [
    s05 / 'resolver-positive-ede-native-a.json',
    s05 / 'resolver-positive-ede-native-b.json',
]
compare_native_positive_ede(*positive_ede_native, require_current=False)
verify_group(ROOT, [s05 / 'resolver-positive-ede-native-inputs.json', *positive_ede_native],
             '41aa60b571e9e4ce8f6442b312305f8abfe838d8f91abf36ce3a74eb9b3cbd62',
             'S05 historical native positive EDE admission pair')
for path in positive_ede_native:
    verify_historical_source(json.loads(path.read_bytes())['provenance'],
                             'S05 historical native positive EDE admission pair')
print('S05 positive EDE original and Rust daemon pairs preserve valid EDE A answers; one-byte EDE original SERVFAIL and Rust A remain a pending deviation.')

# The source-bound refresh above supplies current admission qualification.
# Preserve these older reports and controls within their recorded snapshots.
for revision, digest, current in (
        ('92a7f45', '9055734d2d5dfbffd3dbf78186b88543bab60f717e2d29cc1cc9cfb24d8f2f3a', False),
        ('54ae4b1', '852ee9a2eea5623762494b7d1e0ba2df265b499e1e613e9f2489a1daf65c8c45', False),
        ('a3d859a', '2f7a36e50e6723db52af09c0552b54d0a443945a82171f3d9d70ddbe24a59899', False),
        ('f81a7e3', '3b5824e1da7147d14c630cadf99afe35b649e178271430ed30f6bcd5ed420cd1', False),
        ('68700e9', '6c5e3f3f53cdfd243243bfc9d45b6accdd0e16ad39daf365a00c17bbba7ddd39', False)):
    admission_cache_path = s05 / f'resolver-admission-cache-{revision}.json'
    verify_group(ROOT, [admission_cache_path], digest,
                 f'S05 positive and negative admission cache publications and reads at {revision}')
    admission_cache = json.loads(admission_cache_path.read_bytes())
    verify_admission_cache(admission_cache, require_current=current)
    admission_cache_controls(admission_cache)
print('S05 historical admission-cache snapshots and ten controls verified; the current-source refresh is required separately above.')


def verify_pre_positive_pair(paths, expected_digest, label, current, outcome_key):
    verify_group(ROOT, paths, expected_digest, label)
    reports = [json.loads(path.read_bytes()) for path in paths]
    if (reports[0]['process_id'] == reports[1]['process_id']
            or reports[0]['provenance']['source_commit'] !=
            reports[1]['provenance']['source_commit']):
        raise ValueError(f'{label} process or source identity differs')
    for historical in reports:
        verify_historical_source(historical['provenance'], label)
        if (historical[outcome_key] != current[outcome_key]
                or historical['reference_comparison'] != current['reference_comparison']):
            raise ValueError(f'{label} outcome differs from current replay')


for prefix, group_digest, outcome_key in (
    ('resolver-negative-malformed-daemon-current',
     'c5bc8260886dc3d888df0581507ac2bd28e28ff686f30ff2202cbb62073eb587', 'rows'),
    ('resolver-positive-ede-native',
     '4f7c4db71cf31087d88203047844f0267a30f4c930e744e00f35a68d34b8d0fa', 'rows'),
    ('resolver-stale-zero-ttl-daemon-current',
     '05273d6f49e55d0cdb4bafd54025aba78d08156c7be0c072a697d2e03fc755fe', 'result'),
    ('resolver-ecs-stale-zero-ttl-daemon-candidate',
     '36f5dd45d334543272ca4c085d18b55700d95975ac30337d56ad23ef590568f6', 'result'),
    ('resolver-stale-referral-daemon-current',
     'c9a5f545e0bc5de983ea6e2871c1c155a78040de7504af3bfc156c0c73c2d170', 'result'),
):
    archived = [s05 / f'{prefix}-pre-scope-{letter}.json' for letter in 'ab']
    current = json.loads((s05 / f'{prefix}-a.json').read_bytes())
    verify_pre_positive_pair(archived, group_digest,
                             f'S05 pre-scope {prefix} daemon pair', current, outcome_key)

broad_pre_paths = [s05 / f'resolver-stale-broad-fallback-native-prefix-{part}.json'
                   for part in ('a', 'b', 'pair')]
verify_group(ROOT, broad_pre_paths,
             '6844fa925f7c4fa5ebd722cd5d81dab4579d8b9e4021b4599cee6e4dbca3fa31',
             'S05 pre-correction native broad ECS fallback pair')
broad_pre = [json.loads(path.read_bytes()) for path in broad_pre_paths[:2]]
if (broad_pre[0]['process_id'] == broad_pre[1]['process_id']
        or broad_pre[0]['provenance']['source_commit'] !=
        broad_pre[1]['provenance']['source_commit']):
    raise ValueError('S05 pre-correction broad fallback process or source identity differs')
for historical in broad_pre:
    verify_historical_source(historical['provenance'], 'S05 pre-correction broad fallback')
    covered = historical['result']['rows'][3]
    if covered['client']['answer'] != '192.0.2.1' or covered['peer_requests'] != 0:
        raise ValueError('S05 pre-correction broad fallback outcome changed')

broad_current_paths = [s05 / f'resolver-stale-broad-fallback-native-current-{part}.json'
                       for part in ('a', 'b', 'pair')]
broad_current = [json.loads(path.read_bytes()) for path in broad_current_paths[:2]]
for report in broad_current:
    validate_native_stale_broad(report, require_current=False)
compare_native_stale_broad(*broad_current)
broad_pair = json.loads(broad_current_paths[2].read_bytes())
if (broad_pair['source_commit'] != broad_current[0]['provenance']['source_commit']
        or broad_pair['daemon_executable_sha256'] !=
        broad_current[0]['provenance']['daemon_executable_sha256']
        or broad_pair['process_ids'] != [report['process_id'] for report in broad_current]
        or broad_pair['first_sha256'] != hashlib.sha256(broad_current_paths[0].read_bytes()).hexdigest()
        or broad_pair['second_sha256'] != hashlib.sha256(broad_current_paths[1].read_bytes()).hexdigest()):
    raise ValueError('S05 corrected broad fallback pair provenance differs')
original_broad = json.loads(broad_original_paths[1].read_bytes())['result']['rows']
for report in broad_current:
    for candidate, original in zip(report['result']['rows'], original_broad, strict=True):
        if (candidate['id'] != original['id']
                or candidate['client']['answer'] != original['client']['answer']
                or candidate['peer_requests'] != original['peer_requests']
                or candidate['late_peer_requests'] != 0):
            raise ValueError('S05 corrected broad fallback client or peer work differs')
    if report['result']['rows'][2]['client']['ttl'] != 0:
        raise ValueError('S05 corrected broad fallback TTL-zero deviation changed')
verify_group(ROOT, broad_current_paths,
             'eb72f0cee3c14fb8ea6b77e42023872cf7242547011898a4c0239d68f49ac813',
             'S05 corrected native broad ECS fallback pair')
print('S05 broad ECS fallback refetched the covered narrow name after TTL-zero refresh; original direct state remains unobserved; current native cache observations are checked separately below.')
historical_negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-5ea47fb.json'
historical_negative_candidate = json.loads(historical_negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(historical_negative_candidate, require_current=False)
verify_group(ROOT, [historical_negative_candidate_path],
             '620a8cbbca915be24c1bc766e5ae83d3b31cbdffc8b40e0e395d55fc0aa6f6a3',
             'S05 historical signed-negative Rust daemon candidate replay')
recent_negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-83df914.json'
recent_negative_candidate = json.loads(recent_negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(recent_negative_candidate, require_current=False)
verify_group(ROOT, [recent_negative_candidate_path],
             'bce43a86b3600113fab9d9ff7b7da58698f121cb87a3816af42c6e3f17638cc9',
             'S05 previous signed-negative Rust daemon candidate replay')
pre_udp_negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-pre-udp.json'
pre_udp_negative_candidate = json.loads(pre_udp_negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(pre_udp_negative_candidate, require_current=False)
verify_group(ROOT, [pre_udp_negative_candidate_path],
             '735df366c783ae09a7fd39745efce603ba6af0f70e37a2da6bbb9f0abb7d09c5',
             'S05 pre-native-UDP signed-negative Rust daemon candidate replay')
pre_final_negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-pre-final.json'
pre_final_negative_candidate = json.loads(pre_final_negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(pre_final_negative_candidate, require_current=False)
verify_group(ROOT, [pre_final_negative_candidate_path],
             '4a21f64df9b8ae2b696afcc006254f453c987057d13151e5b740940213be9434',
             'S05 pre-final signed-negative Rust daemon candidate replay')
pre_scope_negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-pre-scope.json'
pre_scope_negative_candidate = json.loads(pre_scope_negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(pre_scope_negative_candidate, require_current=False)
verify_group(ROOT, [pre_scope_negative_candidate_path],
             '89da47e91f9df35fed442db6ec5c5ac16ce76b6f3e9063d4048f1bf75680db12',
             'S05 pre-scope signed-negative Rust daemon candidate replay')
negative_candidate_path = s05 / 'resolver-negative-daemon-candidate-dot.json'
negative_candidate = json.loads(negative_candidate_path.read_bytes())
validate_resolver_negative_candidate_report(negative_candidate, require_current=False)
if any((negative_candidate['trials'] != prior['trials']
        or negative_candidate['peer_work'] != prior['peer_work'])
       for prior in (historical_negative_candidate, recent_negative_candidate,
                     pre_udp_negative_candidate, pre_final_negative_candidate,
                     pre_scope_negative_candidate)):
    raise ValueError('S05 signed-negative historical outcomes differ from earlier replay')
verify_group(ROOT, [negative_candidate_path],
             '84e4e56e451c3d4c96491bb6773cc63f940f240b83667e5a290e36c6dbe98fe1',
             'S05 historical signed-negative Rust daemon candidate replay')
print('S05 historical signed-negative Rust daemon matched earlier ordinary and semantic outcomes; extra cold peer work and Q040 review remain open.')
iterative_ecs_input_path = s05 / 'resolver-iterative-unsolicited-ecs-inputs.json'
iterative_ecs_report_path = s05 / 'resolver-iterative-unsolicited-ecs-reference.json'
iterative_ecs_input_bytes = iterative_ecs_input_path.read_bytes()
validate_iterative_ecs_reference(
    json.loads(iterative_ecs_report_path.read_bytes()),
    json.loads(iterative_ecs_input_bytes), iterative_ecs_input_bytes, ROOT,
    json.loads((s05 / 'resolver-validation-reference.json').read_bytes())['provenance'],
    require_current=False)
verify_group(ROOT, [iterative_ecs_input_path, iterative_ecs_report_path],
             'd79e8ee5f1f0a1e612d439249213c6a6c653b3512c309d4ff4df943da07be556',
             'S05 original iterative unsolicited ECS reference')
print('S05 original iterative resolver served an unsolicited ECS leaf warm across clients with zero second peer requests, both validation modes.')
ecs_reporting_report_path = s05 / 'resolver-ecs-reporting-reference.json'
validate_resolver_ecs_reporting_report(
    json.loads(ecs_reporting_report_path.read_bytes()), iterative_ecs_input_path, ROOT,
    require_current=False)
verify_group(ROOT, [iterative_ecs_input_path, ecs_reporting_report_path],
             'c6e06f42cb7ebc6e13455751d45ad15b4472d555391418b14f2532a9a4829cb5',
             'S05 original unsolicited ECS reporting reference')
print('S05 original unsolicited ECS reporting shows a cache hit on the second client with no ECS field in the file log or direct cache A record.')
ecs_private_input_path = s05 / 'resolver-ecs-private-source-inputs.json'
ecs_private_report_path = s05 / 'resolver-ecs-private-source-reference.json'
validate_resolver_ecs_private_report(
    json.loads(ecs_private_report_path.read_bytes()), ecs_private_input_path, ROOT)
verify_group(ROOT, [ecs_private_input_path, ecs_private_report_path],
             'c28fdf43c527517f04fa7e08a1cabb91d09cd2fe9e1e87460dd2c310286b9830',
             'S05 original ECS private-source reference')
print('S05 original private socket and private client ECS cases sent no ECS upstream; explicit private ECS was omitted from the warm client reply.')
ecs_explicit_zero_net_paths = [
    s05 / 'resolver-ecs-explicit-zero-net-inputs.json',
    s05 / 'resolver-ecs-explicit-zero-net-reference.json',
]
validate_ecs_explicit_zero_net_reference(
    json.loads(ecs_explicit_zero_net_paths[1].read_bytes()), require_current=False)
verify_group(ROOT, ecs_explicit_zero_net_paths,
             'dd27dad0cb23cee38dadf7cdbc19c18f873dc83de04ac328451efcd87e94133a',
             'S05 original explicit 0NET ECS reference')
print('S05 original explicit 0NET client ECS was sent upstream and retained with source/scope 8 across cold and warm replies.')
ecs_cap_zero_no_client_paths = [
    s05 / 'resolver-ecs-cap-zero-no-client-inputs.json',
    s05 / 'resolver-ecs-cap-zero-no-client-reference.json',
]
validate_ecs_cap_zero_no_client_reference(
    json.loads(ecs_cap_zero_no_client_paths[1].read_bytes()))
verify_group(ROOT, ecs_cap_zero_no_client_paths,
             '796c2fc72799b10c6470084eb8eb45e2b5d646eab676ce95b8ea0255d725974b',
             'S05 original zero-cap no-client ECS reference')
print('S05 original zero maximum accepted a no-client-ECS loopback route; upstream and client ECS were absent, with one cold and zero warm peer requests.')
ecs_cap_zero_explicit_paths = [
    s05 / 'resolver-ecs-cap-zero-explicit-inputs.json',
    s05 / 'resolver-ecs-cap-zero-explicit-reference.json',
]
validate_ecs_cap_zero_explicit_reference(json.loads(ecs_cap_zero_explicit_paths[1].read_bytes()))
verify_group(ROOT, ecs_cap_zero_explicit_paths,
             'e4b73fa0ab5f9c1b52b5a2c61cd9d7dc9e62fdd8fb1f85dde4a762ccc24571bc',
             'S05 original explicit-client ECS under zero maximum reference')
print('S05 original maximum zero sent ECS source zero upstream for an explicit /24 client; cold source zero became warm source /24, with scope zero and no new warm peer work.')
pre_ede_native_ecs_zero_boundary_paths = [
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-a.json',
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-ca4bb4d-b.json',
]
pre_ede_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                    for path in pre_ede_native_ecs_zero_boundary_paths]
for report in pre_ede_native_ecs_zero_boundary:
    validate_native_ecs_zero_boundaries_report(report, require_current=False)
if set(pre_ede_native_ecs_zero_boundary[0]['process_ids']) & set(
        pre_ede_native_ecs_zero_boundary[1]['process_ids']):
    raise ValueError('S05 pre-EDE native zero-boundary process identity reused')
verify_group(ROOT, pre_ede_native_ecs_zero_boundary_paths,
             'bb43b1b0625d7267b24a77d7f941fddf60b8eab7f3662a02b4a0f19cb8016d83',
             'S05 pre-EDE native zero-boundary daemon replay')
pre_final_native_ecs_zero_boundary_paths = [
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-e3db628-a.json',
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-e3db628-b.json',
]
pre_final_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                      for path in pre_final_native_ecs_zero_boundary_paths]
for report in pre_final_native_ecs_zero_boundary:
    validate_native_ecs_zero_boundaries_report(report, require_current=False)
if (set(pre_final_native_ecs_zero_boundary[0]['process_ids'])
        & set(pre_final_native_ecs_zero_boundary[1]['process_ids'])):
    raise ValueError('S05 pre-positive-EDE native zero-boundary process identity reused')
verify_group(ROOT, pre_final_native_ecs_zero_boundary_paths,
             'e0cd99244f9b94dfab1a1bb9233c9b250065738f8fdaecd91a2ff1cef8a6656c',
             'S05 pre-positive-EDE native zero-boundary daemon replay')
pre_scope_native_ecs_zero_boundary_paths = [
    s05 / 'resolver-ecs-zero-boundaries-native-pre-scope-a.json',
    s05 / 'resolver-ecs-zero-boundaries-native-pre-scope-b.json',
]
pre_scope_native_ecs_zero_boundary = [json.loads(path.read_bytes())
                                      for path in pre_scope_native_ecs_zero_boundary_paths]
for report in pre_scope_native_ecs_zero_boundary:
    validate_native_ecs_zero_boundaries_report(report, require_current=False)
if (set(pre_scope_native_ecs_zero_boundary[0]['process_ids'])
        & set(pre_scope_native_ecs_zero_boundary[1]['process_ids'])):
    raise ValueError('S05 pre-scope native zero-boundary process identity reused')
verify_group(ROOT, pre_scope_native_ecs_zero_boundary_paths,
             'cd3afb5e573e82ef32f2effe3c81777d986976b815f7c5ec69bb8bc0e2c967a9',
             'S05 pre-scope native zero-boundary daemon replay')
native_ecs_zero_boundary_paths = [
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-a.json',
    s05 / 'resolver-ecs-zero-boundaries-native-candidate-b.json',
]
compare_native_ecs_zero_boundaries(*native_ecs_zero_boundary_paths,
                                   require_current=False, expected_do=True)
verify_group(ROOT, native_ecs_zero_boundary_paths,
'f4787869388c456e67f4b117a96944e119d6a04656f14a25974e2dafc5652de4',
             'S05 historical native ECS zero-boundary daemon replay')
for path in native_ecs_zero_boundary_paths:
    verify_historical_source(json.loads(path.read_bytes())['provenance'],
                             'S05 historical native ECS zero-boundary daemon replay')
print('S05 historical native ECS zero-boundary replay withheld explicit 0NET ECS and rejected an ECS-enabled zero cap; current-source matrix remains open.')
for revision, digest, current in (
        ('candidate', '073c2f206e207c7ee7b5e56b5999fa360ce2a8cc73a57d3bf2e1350ae62bbec5', False),
        ('54ae4b1', '170254c35c444c8fc4e8b7787996e14be50aa096c6a2ed09618f3b0bed76a1b1', False),
        ('a3d859a', 'b53091d3e9a85582af8d800e159e1f2eddfe71bfe6ca1636bf6376c35745eb48', False),
        ('f81a7e3', '2088f505e3e53632722609ce178d526db32e21797359d96b5a8d5e1761e401b2', False),
        ('68700e9', '0da253a6d24b7d7c5e35b5571f648d4c52269087c573ca8a1cb79f7a86716e24', False),
        ('06127c1', 'e97b4ca974b59f83b8f106eacae63796bd8b9427a2c595b4ba30f411bf185d80', False),
        ('608c18b', 'f88a53eefb8a7a85585e47d371b5856f5908acdc9234150233efc6d20de8fd38', False),
        ('d91aae8', 'fc8e1380c494cd4b740467b07e18698975763843fb23f22fb7f19d7b3f78b12c', False),
        ('a7330b6', '68871d6a35c70b6a9ce7df2a261c3fbba0abab5a84afd9432344503bff0c2101', False),
        ('68dc24e', 'd4e15d842873bdd292244c71eb0aed9975b796215ef8377b57fc3a2b558252aa', False),
        ('a15ba75', 'ae2327a21e3bd12c931d8ce2e707694d2a8b1fd278acec967c1fa6db90b2806d', False)):
    native_ecs_cap_zero_paths = [s05 / f'resolver-ecs-cap-zero-native-{revision}-{part}.json'
                               for part in ('a', 'b')]
    native_ecs_cap_zero_pair_path = s05 / f'resolver-ecs-cap-zero-native-{revision}-pair.json'
    native_ecs_cap_zero_pair = compare_native_ecs_cap_zero(
        *native_ecs_cap_zero_paths, require_current=current, expected_do=True)
    if native_ecs_cap_zero_pair != json.loads(native_ecs_cap_zero_pair_path.read_bytes()):
        raise ValueError('S05 native ECS zero-cap pair changed')
    verify_group(ROOT, [*native_ecs_cap_zero_paths, native_ecs_cap_zero_pair_path], digest,
                 f'S05 native ECS zero-cap daemon replay at {revision}')
print(verify_native_route_pairs())
print('S05 current native ECS zero-cap replay accepted both routes, sent explicit source /0 upstream, echoed client /24 with scope /0 and reused warm answers with no second peer work.')
zero_cap_cache_path = s05 / 'resolver-ecs-cap-zero-cache-7d7a80e.json'
verify_group(ROOT, [zero_cap_cache_path],
             'd9f96bbeb5a1237e6f37270408b26ad59b2dc9bf5f1a0375a1a854c6b6accd4c',
             'S05 native ECS zero-cap cache publication and selection')
zero_cap_cache = json.loads(zero_cap_cache_path.read_bytes())
verify_zero_cap_cache(zero_cap_cache)
zero_cap_cache_controls(zero_cap_cache)
print('S05 zero-cap cache observer matched stock replies and peer work. '
      'It verified unscoped and covering /0 entries on publication and warm reuse.')
native_ecs_private_path = s05 / 'resolver-ecs-private-daemon-candidate.json'
historical_native_ecs_private = json.loads(native_ecs_private_path.read_bytes())
validate_native_ecs_private_report(historical_native_ecs_private, require_current=False)
verify_group(ROOT, [native_ecs_private_path],
             '410cb66afcd5566ab3ad28d6000dee2539e2ba7077289ece1357caecb3d5da65',
             'S05 historical native ECS private-source Rust daemon replay')
historical_native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-candidate-3849830-a.json',
    s05 / 'resolver-ecs-private-daemon-candidate-3849830-b.json',
]
historical_native_ecs_private_pair = [json.loads(path.read_bytes())
                                      for path in historical_native_ecs_private_paths]
for report in historical_native_ecs_private_pair:
    validate_native_ecs_private_report(report, require_current=False)
    if (report['results'] != historical_native_ecs_private['results']
            or report['reference_comparison']
            != historical_native_ecs_private['reference_comparison']):
        raise ValueError('S05 historical paired native ECS private outcomes differ')
if set(historical_native_ecs_private_pair[0]['process_ids']) & set(
        historical_native_ecs_private_pair[1]['process_ids']):
    raise ValueError('S05 historical native ECS private process identity reused')
verify_group(ROOT, historical_native_ecs_private_paths,
             'aa537cec533ee871b86b2830dc67a917b828866c3e6ace429a3f14654a9ed081',
             'S05 previous paired native ECS private-source Rust daemon replay')
pre_udp_native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-candidate-0fef354-a.json',
    s05 / 'resolver-ecs-private-daemon-candidate-0fef354-b.json',
]
pre_udp_native_ecs_private = [json.loads(path.read_bytes())
                              for path in pre_udp_native_ecs_private_paths]
for report in pre_udp_native_ecs_private:
    validate_native_ecs_private_report(report, require_current=False)
    if (report['results'] != historical_native_ecs_private['results']
            or report['reference_comparison']
            != historical_native_ecs_private['reference_comparison']):
        raise ValueError('S05 pre-native-UDP paired ECS private outcomes differ')
if set(pre_udp_native_ecs_private[0]['process_ids']) & set(
        pre_udp_native_ecs_private[1]['process_ids']):
    raise ValueError('S05 pre-native-UDP private ECS process identity reused')
verify_group(ROOT, pre_udp_native_ecs_private_paths,
             'ac56929fc8a9c2ce47286fe28f090143ae87014555af3d2d1536587bf3eae3b9',
             'S05 pre-native-UDP paired ECS private-source Rust daemon replay')
pre_ede_native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-candidate-4d936cb-a.json',
    s05 / 'resolver-ecs-private-daemon-candidate-4d936cb-b.json',
]
pre_ede_native_ecs_private = [json.loads(path.read_bytes())
                              for path in pre_ede_native_ecs_private_paths]
for report in pre_ede_native_ecs_private:
    validate_native_ecs_private_report(report, require_current=False)
    if report['results'] != historical_native_ecs_private['results']:
        raise ValueError('S05 pre-EDE native ECS private outcomes differ')
if set(pre_ede_native_ecs_private[0]['process_ids']) & set(
        pre_ede_native_ecs_private[1]['process_ids']):
    raise ValueError('S05 pre-EDE native ECS private process identity reused')
verify_group(ROOT, pre_ede_native_ecs_private_paths,
             '8f39c552275a08834c06e561e760b898254b2e42a389ab5a7ed516722dfba930',
             'S05 pre-EDE native ECS private-source daemon replay')
pre_final_native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-candidate-e3db628-a.json',
    s05 / 'resolver-ecs-private-daemon-candidate-e3db628-b.json',
]
pre_final_native_ecs_private = [json.loads(path.read_bytes())
                                for path in pre_final_native_ecs_private_paths]
for report in pre_final_native_ecs_private:
    validate_native_ecs_private_report(report, require_current=False)
    if report['results'] != historical_native_ecs_private['results']:
        raise ValueError('S05 pre-positive-EDE native ECS private outcomes differ')
if set(pre_final_native_ecs_private[0]['process_ids']) & set(
        pre_final_native_ecs_private[1]['process_ids']):
    raise ValueError('S05 pre-positive-EDE native ECS private process identity reused')
verify_group(ROOT, pre_final_native_ecs_private_paths,
             '61c11654dd4cb27b0b9e03cf3f5fee5706cf4ffd7236b680cad413f466d7bc11',
             'S05 pre-positive-EDE native ECS private-source daemon replay')
pre_scope_native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-pre-scope-a.json',
    s05 / 'resolver-ecs-private-daemon-pre-scope-b.json',
]
pre_scope_native_ecs_private = [json.loads(path.read_bytes())
                                for path in pre_scope_native_ecs_private_paths]
for report in pre_scope_native_ecs_private:
    validate_native_ecs_private_report(report, require_current=False)
if (set(pre_scope_native_ecs_private[0]['process_ids'])
        & set(pre_scope_native_ecs_private[1]['process_ids'])):
    raise ValueError('S05 pre-scope native private ECS process identity reused')
verify_group(ROOT, pre_scope_native_ecs_private_paths,
             'cabdb4b970805bb1be39722f095c4fca9e2b53c13c89bf79e18c9d0589565b26',
             'S05 pre-scope native private ECS daemon replay')
native_ecs_private_paths = [
    s05 / 'resolver-ecs-private-daemon-candidate-a.json',
    s05 / 'resolver-ecs-private-daemon-candidate-b.json',
]
compare_native_ecs_private(*native_ecs_private_paths, require_current=False)
native_ecs_private_reports = [json.loads(path.read_bytes())
                              for path in native_ecs_private_paths]
for report in native_ecs_private_reports:
    validate_native_ecs_private_report(report, require_current=False)
if set(native_ecs_private_reports[0]['process_ids']) & set(native_ecs_private_reports[1]['process_ids']):
    raise ValueError('S05 historical native ECS private-source process identity reused')
current_native_ecs_private = native_ecs_private_reports[0]
if (current_native_ecs_private['results'] != historical_native_ecs_private['results']
        or current_native_ecs_private['reference_comparison']
        != historical_native_ecs_private['reference_comparison']):
    raise ValueError('S05 historical native ECS private-source outcomes differ from earlier replay')
verify_group(ROOT, native_ecs_private_paths,
             'a7cb800ae65f4a5ffb5edca6f0ea3c3cefa092e303a11485381c9e7f678cf637',
             'S05 historical native ECS private-source Rust daemon replay')
cache_observation_path = s05 / 'resolver-ecs-private-cache-observation.json'
cache_observation = json.loads(cache_observation_path.read_bytes())
verify_group(ROOT, [cache_observation_path],
             '15880b36ecab87a5011843ac2d2d26fe7ac58bc5fce5261c6e6c9a531bc79e62',
             'S05 historical private-source cache publication observation')
if subprocess.run(
        ['git', 'merge-base', '--is-ancestor', cache_observation['source_commit'],
         current_native_ecs_private['provenance']['source_commit']], cwd=ROOT, check=False).returncode != 0:
    raise ValueError('S05 private ECS cache observation source is not an ancestor of the candidate replay')
if cache_observation['input_sha256'] != current_native_ecs_private['provenance']['input_sha256']:
    raise ValueError('S05 private ECS cache observation input differs from candidate replay')
if cache_observation['original_reference_sha256'] != current_native_ecs_private['provenance']['original_reference_sha256']:
    raise ValueError('S05 private ECS cache observation reference differs from candidate replay')
pool_path = 'crates/tdns-resolver/src/pool.rs'
observer_path = cache_observation['observer']['source']
source_commit = cache_observation['source_commit']
clean_pool = subprocess.check_output(['git', 'show', f'{source_commit}:{pool_path}'], cwd=ROOT)
observer = subprocess.check_output(['git', 'show', f'{source_commit}:{observer_path}'], cwd=ROOT)
publication = b'            sender.send_replace(Some(result));'
instrumented_publication = (
    b'            let snapshot = observe_cache(&state, &self.key, self.limits);\n'
    + b'            sender.send_replace(Some(result));\n'
    + b'            drop(state);\n'
    + b'            eprintln!("synthetic-cache {snapshot}");'
)
if clean_pool.count(publication) != 1:
    raise ValueError('S05 private ECS cache observer publication point changed')
instrumented_pool = clean_pool.replace(publication, instrumented_publication) + b'\n' + observer
if hashlib.sha256(clean_pool).hexdigest() != cache_observation['observer']['clean_pool_sha256']:
    raise ValueError('S05 private ECS clean pool source digest changed')
if hashlib.sha256(observer).hexdigest() != cache_observation['observer']['source_sha256']:
    raise ValueError('S05 private ECS observer source digest changed')
if hashlib.sha256(instrumented_pool).hexdigest() != cache_observation['observer']['instrumented_pool_sha256']:
    raise ValueError('S05 private ECS instrumented pool source digest changed')
expected_cache_scenarios = [
    'private_socket_no_client_ecs', 'explicit_private_client_ecs', 'public_socket_no_client_ecs'
]
if ([row['name'] for row in cache_observation['scenarios']] != expected_cache_scenarios
        or cache_observation['process_count'] != 3
        or len({row['process_id'] for row in cache_observation['scenarios']}) != 3
        or cache_observation['controls_rejected'] != 4
        or not cache_observation['pinned_reference_replay_passed']):
    raise ValueError('S05 private ECS cache observer process or replay controls changed')
comparison = cache_observation['comparison']
if (not comparison['process_sets_disjoint'] or not comparison['typed_outcomes_equal']
        or comparison['stock_outcome_sha256'] != comparison['instrumented_outcome_sha256']
        or comparison['stock_daemon_sha256'] != cache_observation['stock_daemon_sha256']
        or comparison['instrumented_daemon_sha256']
        != cache_observation['observer']['instrumented_daemon_sha256']
        or set(comparison['instrumented_process_ids'])
        != {row['process_id'] for row in cache_observation['scenarios']}
        or set(comparison['stock_process_ids']) & set(comparison['instrumented_process_ids'])):
    raise ValueError('S05 private ECS stock and instrumented daemon comparison changed')
for row in cache_observation['scenarios']:
    if (row['peer_requests'] != [1, 0] or not row['exact_cache_entry']
            or row['scoped_entries'] != 0 or row['client_source_prefix'] is not None
            or row['upstream_ecs_prefix'] is not None or row['failure_cached']
            or row['flight_active']):
        raise ValueError(f"S05 private ECS native cache publication changed: {row['name']}")
print('S05 historical native ECS private-source replay matched six captured daemon outcomes; historical 27c2296 publication probes confirmed unscoped cache entries in three UDP scenarios.')
private_publication = s05 / 'resolver-ecs-private-publication-67341aa.json'
verify_group(ROOT, [private_publication], 'e0bf37f2bcd00baedd6bb64e6136c41dbed19a20d3fdc383c6b448e598dfa5c4',
             'S05 private-source ECS wire and cache publications')
verify_private_cache(json.loads(private_publication.read_bytes()))
print('S05 private ECS matched 12 daemon trials and six process-bound cache publications at 67341aa.')

historical_benchmark_input = s05 / 'resolver-ecs-benchmark-source-two-client-inputs.json'
historical_benchmark_reference = s05 / 'resolver-ecs-benchmark-source-two-client-reference.json'
historical_benchmark_native_paths = [
    s05 / 'resolver-ecs-benchmark-source-native-two-client-a.json',
    s05 / 'resolver-ecs-benchmark-source-native-two-client-b.json',
]
historical_benchmark_original = json.loads(historical_benchmark_reference.read_bytes())
historical_benchmark_native = [json.loads(path.read_bytes())
                               for path in historical_benchmark_native_paths]
if (historical_benchmark_original['input_sha256']
        != hashlib.sha256(historical_benchmark_input.read_bytes()).hexdigest()
        or historical_benchmark_original['comparison']['peer_requests'] != [1, 0]
        or len(set(historical_benchmark_original['process_ids'])) != 2
        or len(historical_benchmark_original['controls_rejected']) != 8):
    raise ValueError('S05 historical two-client Benchmarking source observations changed')
for report in [historical_benchmark_original, *historical_benchmark_native]:
    build = report.get('build') or report['provenance']
    verify_historical_source(build, 'S05 historical Benchmarking')
if (set(historical_benchmark_native[0]['process_ids'])
        & set(historical_benchmark_native[1]['process_ids'])
        or any(report['provenance']['original_sha256']
               != hashlib.sha256(historical_benchmark_reference.read_bytes()).hexdigest()
               or report['result']['scenario']['peer_requests'] != [1, 0]
               or report['result'] != historical_benchmark_native[0]['result']
               for report in historical_benchmark_native)):
    raise ValueError('S05 historical native two-client Benchmarking source pair changed')
verify_group(ROOT, [historical_benchmark_input, historical_benchmark_reference],
             'a95b8048eea063dcb1434ba38232f6f80ff484d286a5cd83c64bb10e62f4b562',
             'S05 historical original two-client Benchmarking source capture')
verify_group(ROOT, historical_benchmark_native_paths,
             'cdcaf8e915473f7d74a837d72c53684eee843e990b651982160086bf6d660cd0',
             'S05 historical native two-client Benchmarking source pair')
benchmark_input_path = s05 / 'resolver-ecs-benchmark-source-inputs.json'
benchmark_reference_path = s05 / 'resolver-ecs-benchmark-source-reference.json'
benchmark_reference = json.loads(benchmark_reference_path.read_bytes())
validate_ecs_benchmark_source_reference(benchmark_reference)
verify_group(ROOT, [benchmark_input_path, benchmark_reference_path],
             'cb40208d1743eeaf27ceeaa4c35f068357acfe4a9a4c0ea2892749f1d3666564',
             'S05 original disjoint Benchmarking source capture')
pre_final_native_benchmark_paths = [
    s05 / 'resolver-ecs-benchmark-source-native-candidate-ca6c742-a.json',
    s05 / 'resolver-ecs-benchmark-source-native-candidate-ca6c742-b.json',
]
pre_final_native_benchmark = [json.loads(path.read_bytes())
                              for path in pre_final_native_benchmark_paths]
for report in pre_final_native_benchmark:
    validate_native_ecs_benchmark_source_report(report, require_current=False)
if (set(pre_final_native_benchmark[0]['process_ids'])
        & set(pre_final_native_benchmark[1]['process_ids'])
        or pre_final_native_benchmark[0]['result'] != pre_final_native_benchmark[1]['result']):
    raise ValueError('S05 pre-positive-EDE native Benchmarking source pair changed')
verify_group(ROOT, pre_final_native_benchmark_paths,
             '9a4da9fd4aaaa323e5e6a3f42b0481bd4c320a22679dca33beeac4e9df790e9d',
             'S05 pre-positive-EDE native Benchmarking source pair')
pre_scope_native_benchmark_paths = [
    s05 / 'resolver-ecs-benchmark-source-native-pre-scope-a.json',
    s05 / 'resolver-ecs-benchmark-source-native-pre-scope-b.json',
]
pre_scope_native_benchmark = [json.loads(path.read_bytes())
                              for path in pre_scope_native_benchmark_paths]
for report in pre_scope_native_benchmark:
    validate_native_ecs_benchmark_source_report(report, require_current=False)
if (set(pre_scope_native_benchmark[0]['process_ids'])
        & set(pre_scope_native_benchmark[1]['process_ids'])):
    raise ValueError('S05 pre-scope native Benchmarking source process identity reused')
verify_group(ROOT, pre_scope_native_benchmark_paths,
             '0be368db46ffdeb2e2ac4b726e5b96d7f30040536acaae6e12598542ec6d246e',
             'S05 pre-scope native Benchmarking source pair')
native_benchmark_paths = [
    s05 / 'resolver-ecs-benchmark-source-native-candidate-a.json',
    s05 / 'resolver-ecs-benchmark-source-native-candidate-b.json',
]
compare_native_ecs_benchmark_source(*native_benchmark_paths,
                                    require_current=False, expected_do=True)
native_benchmark_reports = [json.loads(path.read_bytes()) for path in native_benchmark_paths]
for report in native_benchmark_reports:
    validate_native_ecs_benchmark_source_report(report, require_current=False,
                                                expected_do=True)
if set(native_benchmark_reports[0]['process_ids']) & set(native_benchmark_reports[1]['process_ids']):
    raise ValueError('S05 historical native Benchmarking source process identity reused')
verify_group(ROOT, native_benchmark_paths,
             'cd0a74f51268b24049ff9375c871f8804e54b0a5179e4152d3014cdabad59a71',
             'S05 historical native disjoint Benchmarking source pair')
print('S05 original Benchmarking source capture partitioned two /24 ranges, while historical Rust withheld inferred ECS and shared one unscoped answer across them; current stock/observer cache observations are checked separately below.')
benchmark_distinct_original_paths = [
    s05 / 'resolver-ecs-benchmark-distinct-inputs.json',
    s05 / 'resolver-ecs-benchmark-distinct-reference.json',
]
validate_ecs_benchmark_distinct_reference(
    json.loads(benchmark_distinct_original_paths[1].read_bytes()))
verify_group(ROOT, benchmark_distinct_original_paths,
             'b2ef6d27a68a9a61d057008af3560d1e7c83fd37d3fd48edb4a4acb81daef2a7',
             'S05 source-dependent original Benchmarking ECS answer pair')
benchmark_distinct_native_paths = [
    s05 / 'resolver-ecs-benchmark-distinct-native-a.json',
    s05 / 'resolver-ecs-benchmark-distinct-native-b.json',
]
benchmark_distinct_pair_path = s05 / 'resolver-ecs-benchmark-distinct-native-pair.json'
benchmark_distinct_pair = compare_native_ecs_benchmark_distinct(
    *benchmark_distinct_native_paths, require_current=False, expected_do=True)
if benchmark_distinct_pair != json.loads(benchmark_distinct_pair_path.read_bytes()):
    raise ValueError('S05 source-dependent Benchmarking ECS pair result changed')
verify_group(ROOT, [*benchmark_distinct_native_paths, benchmark_distinct_pair_path],
             '301237ed2f5ff9e98ce291849344b76b0dd8baffbc71e18c1d884b9dded4ea65',
             'S05 source-dependent native Benchmarking ECS answer pair')
print('S05 source-dependent Benchmarking peer returned A85 to the original disjoint client and A84 to Rust after inferred ECS was withheld; privacy policy approval remains open.')
stale_cname_scope_original_paths = [
    s05 / 'resolver-stale-cname-scope-inputs.json',
    s05 / 'resolver-stale-cname-scope-reference.json',
]
validate_stale_cname_scope_reference(
    json.loads(stale_cname_scope_original_paths[1].read_bytes()))
verify_group(ROOT, stale_cname_scope_original_paths,
             '308c9564aaa89a2274a05abc1b438b7a7beea1aee51ba0b50b835b99ea350f24',
             'S05 original changed CNAME scope reference')
stale_cname_scope_pre_paths = [
    s05 / 'resolver-stale-cname-scope-native-pre-fix-a.json',
    s05 / 'resolver-stale-cname-scope-native-pre-fix-b.json',
]
compare_native_stale_cname_scope(*stale_cname_scope_pre_paths,
                                 require_current=False)
verify_group(ROOT, stale_cname_scope_pre_paths,
             '3f6613760539380fd254a468f8306ce81db27fa616a19c2fdf752bd26bc3698f',
             'S05 pre-fix native changed CNAME scope pair')
stale_cname_scope_post_paths = [
    s05 / 'resolver-stale-cname-scope-native-post-fix-a.json',
    s05 / 'resolver-stale-cname-scope-native-post-fix-b.json',
]
compare_native_stale_cname_scope(*stale_cname_scope_post_paths,
                                 require_current=False)
verify_group(ROOT, stale_cname_scope_post_paths,
             'f79eeb6f31fcb1d491c9fc78b27524ef646435cab88e71618d5bef4d6d034e25',
             'S05 corrected native changed CNAME scope pair')
print('S05 changed CNAME scope: original and pre-fix Rust served old broad stale A before held peer reply; corrected Rust waited for the new scoped A. Current direct native cache observations are checked separately below.')
cname_negative_input_path = s05 / 'resolver-cname-negative-inputs.json'
cname_negative_reference_path = s05 / 'resolver-cname-negative-reference.json'
validate_cname_negative_reference(json.loads(cname_negative_reference_path.read_bytes()),
                                  cname_negative_input_path)
verify_group(ROOT, [cname_negative_input_path, cname_negative_reference_path],
             'b7f14ce77f3d016473defafab04e7c1135a9fb80f12c22c6355dccd785b765ce',
             'S05 original CNAME terminal denial reference')
cname_negative_historical = [
    s05 / 'resolver-cname-negative-native-a.json',
    s05 / 'resolver-cname-negative-native-b.json',
    s05 / 'resolver-cname-negative-native-pair.json',
]
verify_group(ROOT, cname_negative_historical,
             '15d74a3d7d8cab8bcfe321ac106482eec4f7b61b69bec80ccb4cc06a3775307b',
             'S05 historical pre-TTL-correction CNAME daemon replay')
cname_negative_pre_udp = [
    s05 / 'resolver-cname-negative-native-corrected-pre-udp-a.json',
    s05 / 'resolver-cname-negative-native-corrected-pre-udp-b.json',
    s05 / 'resolver-cname-negative-native-corrected-pre-udp-pair.json',
]
for path in cname_negative_pre_udp[:2]:
    validate_native_cname_negative_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, cname_negative_pre_udp,
             'efb64767b229a9706a892e68f1b22c9e24d3065fdc2728df4f48846918d39437',
             'S05 pre-native-UDP corrected CNAME daemon replay')
cname_negative_pre_final = [
    s05 / 'resolver-cname-negative-native-corrected-a-pre-final.json',
    s05 / 'resolver-cname-negative-native-corrected-b-pre-final.json',
    s05 / 'resolver-cname-negative-native-corrected-pair-pre-final.json',
]
for path in cname_negative_pre_final[:2]:
    validate_native_cname_negative_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, cname_negative_pre_final,
             '2361b71dd6fbbd88e396cd4e9ec0143e7a1c0eb02e17b6b76a47ea9dd608740a',
             'S05 pre-final corrected CNAME daemon replay')
cname_negative_pre_scope = [
    s05 / 'resolver-cname-negative-native-corrected-a-pre-scope.json',
    s05 / 'resolver-cname-negative-native-corrected-b-pre-scope.json',
    s05 / 'resolver-cname-negative-native-corrected-pair-pre-scope.json',
]
for path in cname_negative_pre_scope[:2]:
    validate_native_cname_negative_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, cname_negative_pre_scope,
             '51b133840ef944bc8c63b78c601f08ecfc5949bcffd27cd5de8809f56ca40f6b',
             'S05 pre-scope corrected CNAME daemon replay')
cname_negative_current = [
    s05 / 'resolver-cname-negative-native-corrected-a.json',
    s05 / 'resolver-cname-negative-native-corrected-b.json',
]
cname_negative_pair = s05 / 'resolver-cname-negative-native-corrected-pair.json'
if (compare_native_cname_negative(*(path.relative_to(ROOT) for path in cname_negative_current),
                                  require_current=False)
        != json.loads(cname_negative_pair.read_bytes())):
    raise ValueError('S05 historical CNAME denial paired comparison changed')
if any(json.loads(current.read_bytes())['results'] !=
       json.loads(prior.read_bytes())['results']
       for current, prior in zip(cname_negative_current, cname_negative_pre_udp[:2])):
    raise ValueError('S05 historical CNAME denial outcomes differ from pre-UDP replay')
verify_group(ROOT, [*cname_negative_current, cname_negative_pair],
             'e4bef73a22ee16a56dad6ac000ee8a0fc9f550f556a4eab5b4aacc509533f899',
             'S05 historical CNAME terminal denial Rust daemon replay')
print('S05 CNAME terminal denials retain alias TTL 60; Rust caps negative SOA to 45, uses one extra cold alias query, and makes zero warm peer requests.')
tc_incomplete_input_path = s05 / 'resolver-tc-incomplete-inputs.json'
tc_incomplete_reference_path = s05 / 'resolver-tc-incomplete-reference.json'
validate_tc_incomplete_reference(json.loads(tc_incomplete_reference_path.read_bytes()),
                                 tc_incomplete_input_path)
verify_group(ROOT, [tc_incomplete_input_path, tc_incomplete_reference_path],
             'ebbb93c5de18308c5742abe4fec68fef8004043f1362e7a6801f461ec2abe466',
             'S05 original incomplete TC UDP/TCP fallback reference')
print('S05 original incomplete TC UDP reply caused same-ID TCP retry; client A TTL 60 was cached warm with no new peer work.')
tc_incomplete_pre_ede_paths = [
    s05 / 'resolver-tc-incomplete-native-pre-ede-a.json',
    s05 / 'resolver-tc-incomplete-native-pre-ede-b.json',
    s05 / 'resolver-tc-incomplete-native-pre-ede-pair.json',
]
for path in tc_incomplete_pre_ede_paths[:2]:
    validate_native_tc_incomplete_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, tc_incomplete_pre_ede_paths,
             'a05a20afdfc9d57a0e82561e5085de85e44a102434b33d536990ae75272c043e',
             'S05 pre-malformed-EDE native incomplete-TC daemon replay')
tc_incomplete_pre_final_paths = [
    s05 / 'resolver-tc-incomplete-native-a-pre-final.json',
    s05 / 'resolver-tc-incomplete-native-b-pre-final.json',
    s05 / 'resolver-tc-incomplete-native-pair-pre-final.json',
]
for path in tc_incomplete_pre_final_paths[:2]:
    validate_native_tc_incomplete_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, tc_incomplete_pre_final_paths,
             '0ae2879394a0689a443d85807fce236fa8e855a386889d73af6a4437d7b1637d',
             'S05 pre-final native incomplete-TC daemon replay')
tc_incomplete_pre_scope_paths = [
    s05 / 'resolver-tc-incomplete-native-a-pre-scope.json',
    s05 / 'resolver-tc-incomplete-native-b-pre-scope.json',
    s05 / 'resolver-tc-incomplete-native-pair-pre-scope.json',
]
for path in tc_incomplete_pre_scope_paths[:2]:
    validate_native_tc_incomplete_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, tc_incomplete_pre_scope_paths,
             'ce9a6ddf7759432027cc7cb18a7b10a5cabbaf5416dd71fefe34e0a8f7c505e7',
             'S05 pre-scope native incomplete-TC daemon replay')
tc_incomplete_native_paths = [
    s05 / 'resolver-tc-incomplete-native-a.json',
    s05 / 'resolver-tc-incomplete-native-b.json',
]
tc_incomplete_native_pair = s05 / 'resolver-tc-incomplete-native-pair.json'
if (compare_native_tc_incomplete(*(path.relative_to(ROOT) for path in tc_incomplete_native_paths),
                                 require_current=False)
        != json.loads(tc_incomplete_native_pair.read_bytes())):
    raise ValueError('S05 historical native incomplete-TC paired comparison changed')
if any(json.loads(current.read_bytes())['result'] !=
       json.loads(prior.read_bytes())['result']
       for current, prior in zip(tc_incomplete_native_paths,
                                 tc_incomplete_pre_ede_paths[:2])):
    raise ValueError('S05 historical incomplete-TC outcomes differ from pre-EDE replay')
verify_group(ROOT, [*tc_incomplete_native_paths, tc_incomplete_native_pair],
             '59ac6d27549cb1d8381819bc006b5d4e024f254c7aba83b4fc38676014d43ea7',
             'S05 historical native incomplete-TC daemon replay')
print('S05 historical native UDP forwarder retried incomplete correlated TC over TCP; two isolated daemons matched observable original fields, with Rust cache metadata unobserved.')
udp_late_paths = [
    s05 / 'resolver-udp-late-inputs.json',
    s05 / 'resolver-udp-late-reference.json',
]
validate_udp_late_reference(json.loads(udp_late_paths[1].read_bytes()),
                            json.loads(udp_late_paths[0].read_bytes()))
verify_group(ROOT, udp_late_paths,
             '3085bf5efa126f76cc41f7d45f5d4aa9494b320e94e8e4bdb765a8efd3e3bca6',
             'S05 original late wrong-ID UDP reference')
print('S05 original complete wrong-ID UDP reply caused early SERVFAIL and a failure-cache diagnostic; short malformed packets waited for the correlated reply.')
udp_late_native_paths = [
    s05 / 'resolver-udp-late-native-a.json',
    s05 / 'resolver-udp-late-native-b.json',
]
udp_late_native_pair = s05 / 'resolver-udp-late-native-pair.json'
for path in udp_late_native_paths:
    validate_native_udp_late_report(json.loads(path.read_bytes()), current=False)
if (compare_native_udp_late(*(path.relative_to(ROOT) for path in udp_late_native_paths),
                            current=False)
        != json.loads(udp_late_native_pair.read_bytes())):
    raise ValueError('S05 native late-UDP paired comparison changed')
verify_group(ROOT, [*udp_late_native_paths, udp_late_native_pair],
             '064b1500362ec24b875f6e4342008782eea688444a6a7aa40e363ffd35bba769',
             'S05 exact-input native late-UDP daemon replay')
print('S05 native late-UDP pair ignored the complete preceding-ID reply and short malformed packets, then returned the correlated A with no warm peer work; six controls rejected.')
iterative_ecs_candidate_path = s05 / 'resolver-iterative-unsolicited-ecs-candidate.json'
historical_iterative_ecs_candidate = json.loads(iterative_ecs_candidate_path.read_bytes())
validate_iterative_ecs_candidate(historical_iterative_ecs_candidate, ROOT,
                                 require_current=False)
verify_group(ROOT, [iterative_ecs_candidate_path],
             '6574710fd695a9c109b19da2fa55a5e04c7f617c866a16473d45703b09b59e20',
             'S05 historical native iterative unsolicited ECS replay')
pre_udp_iterative_ecs_candidate_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-b830d75-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-b830d75-b.json',
]
pre_udp_iterative_ecs_candidate = [json.loads(path.read_bytes())
                                   for path in pre_udp_iterative_ecs_candidate_paths]
for report in pre_udp_iterative_ecs_candidate:
    validate_iterative_ecs_candidate(report, ROOT, require_current=False)
    if report['profiles'] != historical_iterative_ecs_candidate['profiles']:
        raise ValueError('S05 pre-native-UDP iterative ECS outcomes differ')
if set(pre_udp_iterative_ecs_candidate[0]['process_ids']) & set(
        pre_udp_iterative_ecs_candidate[1]['process_ids']):
    raise ValueError('S05 pre-native-UDP iterative ECS process identity reused')
verify_group(ROOT, pre_udp_iterative_ecs_candidate_paths,
             '2f049e3e104adcd4d41adacd7719f988b5b30e27e8631775d490fe6554fbf9e9',
             'S05 pre-native-UDP native iterative unsolicited ECS replay')
pre_ede_iterative_ecs_candidate_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-4df8ca3-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-4df8ca3-b.json',
]
pre_ede_iterative_ecs_candidate = [json.loads(path.read_bytes())
                                   for path in pre_ede_iterative_ecs_candidate_paths]
for report in pre_ede_iterative_ecs_candidate:
    validate_iterative_ecs_candidate(report, ROOT, require_current=False)
    if report['profiles'] != historical_iterative_ecs_candidate['profiles']:
        raise ValueError('S05 pre-EDE iterative ECS outcomes differ')
if set(pre_ede_iterative_ecs_candidate[0]['process_ids']) & set(
        pre_ede_iterative_ecs_candidate[1]['process_ids']):
    raise ValueError('S05 pre-EDE iterative ECS process identity reused')
verify_group(ROOT, pre_ede_iterative_ecs_candidate_paths,
             'f6ae100dc4bf6dfe8e9ae3c788eeead3b6121719aa6934ced61618166d10bc56',
             'S05 pre-EDE native iterative unsolicited ECS replay')
pre_final_iterative_ecs_candidate_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-e3db628-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-e3db628-b.json',
]
pre_final_iterative_ecs_candidate = [json.loads(path.read_bytes())
                                     for path in pre_final_iterative_ecs_candidate_paths]
for report in pre_final_iterative_ecs_candidate:
    validate_iterative_ecs_candidate(report, ROOT, require_current=False)
    if report['profiles'] != historical_iterative_ecs_candidate['profiles']:
        raise ValueError('S05 pre-positive-EDE iterative ECS outcomes differ')
if set(pre_final_iterative_ecs_candidate[0]['process_ids']) & set(
        pre_final_iterative_ecs_candidate[1]['process_ids']):
    raise ValueError('S05 pre-positive-EDE iterative ECS process identity reused')
verify_group(ROOT, pre_final_iterative_ecs_candidate_paths,
             '09a90ab7098614ef815a1c52864e29706ac6bd7271658c72210511ded05ef3c0',
             'S05 pre-positive-EDE native iterative unsolicited ECS replay')
pre_scope_iterative_ecs_candidate_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-pre-scope-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-pre-scope-b.json',
]
pre_scope_iterative_ecs_candidate = [json.loads(path.read_bytes())
                                     for path in pre_scope_iterative_ecs_candidate_paths]
for report in pre_scope_iterative_ecs_candidate:
    validate_iterative_ecs_candidate(report, ROOT, require_current=False)
if (set(pre_scope_iterative_ecs_candidate[0]['process_ids'])
        & set(pre_scope_iterative_ecs_candidate[1]['process_ids'])):
    raise ValueError('S05 pre-scope iterative ECS process identity reused')
verify_group(ROOT, pre_scope_iterative_ecs_candidate_paths,
             'f84bae993489330f3ea3569534a7c4ed163a62ab65d9f1dda9da27f662d68b42',
             'S05 pre-scope native iterative unsolicited ECS replay')
iterative_ecs_candidate_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-candidate-b.json',
]
compare_iterative_ecs_independent(*iterative_ecs_candidate_paths, ROOT,
                                  require_current=False)
current_iterative_ecs_candidate = json.loads(iterative_ecs_candidate_paths[0].read_bytes())
historical_iterative_profiles = [dict(profile) for profile in
                                 historical_iterative_ecs_candidate['profiles']]
for profile in historical_iterative_profiles:
    profile['normal_reply'] = {**profile['normal_reply'], 'do': True}
historical_iterative_profiles[0]['normal_reply']['answers'] = [1, 46]
if current_iterative_ecs_candidate['profiles'] != historical_iterative_profiles:
    raise ValueError('S05 historical iterative ECS daemon outcomes differ from earlier replay')
verify_group(ROOT, iterative_ecs_candidate_paths,
             'e1a62cda59cb0ec327fd6e82fb5ae104c7d6032b6dc623b8a2c43b5f1b199d14',
             'S05 historical native iterative unsolicited ECS replay')
print('S05 historical iterative resolver rejected the unsolicited ECS leaf before cache admission in both validation modes; DO1 plain signed control now returns A and RRSIG.')
current_iterative_ecs_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-native-24f863d-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-native-24f863d-b.json',
]
current_iterative_ecs_pair = s05 / 'resolver-iterative-unsolicited-ecs-native-24f863d-pair.json'
for path in current_iterative_ecs_paths:
    validate_iterative_ecs_candidate(json.loads(path.read_bytes()), ROOT,
                                     require_current=False)
if (compare_iterative_ecs_independent(*current_iterative_ecs_paths, ROOT,
                                      require_current=False)
        != json.loads(current_iterative_ecs_pair.read_bytes())):
    raise ValueError('S05 historical iterative unsolicited ECS pair summary changed')
verify_group(ROOT, [*current_iterative_ecs_paths, current_iterative_ecs_pair],
             'd9fa7d83fb0174388f7a1ec0657d780bc13365564849b27dd237858ea0af4886',
             'S05 historical iterative unsolicited ECS replay at 24f863d')
print('S05 historical iterative unsolicited ECS replay passed twice with ten unique process IDs and six rejected controls.')
current_iterative_ecs_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-native-295f8ad-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-native-295f8ad-b.json',
]
current_iterative_ecs_pair = s05 / 'resolver-iterative-unsolicited-ecs-native-295f8ad-pair.json'
for path in current_iterative_ecs_paths:
    validate_iterative_ecs_candidate(json.loads(path.read_bytes()), ROOT,
                                     require_current=False)
if (compare_iterative_ecs_independent(*current_iterative_ecs_paths, ROOT,
                                      require_current=False)
        != json.loads(current_iterative_ecs_pair.read_bytes())):
    raise ValueError('S05 historical iterative unsolicited ECS pair summary changed')
verify_group(ROOT, [*current_iterative_ecs_paths, current_iterative_ecs_pair],
             '968141af80440b835b5c4361af496f68869c5d9732a2ed972bdeb83dec785eee',
             'S05 historical iterative unsolicited ECS replay at 295f8ad')
print('S05 historical iterative unsolicited ECS replay passed twice with ten unique process IDs and six rejected controls.')

current_iterative_ecs_paths = [
    s05 / 'resolver-iterative-unsolicited-ecs-native-a3d859a-a.json',
    s05 / 'resolver-iterative-unsolicited-ecs-native-a3d859a-b.json',
]
current_iterative_ecs_pair = s05 / 'resolver-iterative-unsolicited-ecs-native-a3d859a-pair.json'
for path in current_iterative_ecs_paths:
    validate_iterative_ecs_candidate(json.loads(path.read_bytes()), ROOT,
                                     require_current=False)
if (compare_iterative_ecs_independent(*current_iterative_ecs_paths, ROOT,
                                      require_current=False)
        != json.loads(current_iterative_ecs_pair.read_bytes())):
    raise ValueError('S05 historical iterative unsolicited ECS pair summary changed')
verify_group(ROOT, [*current_iterative_ecs_paths, current_iterative_ecs_pair],
             'f82c22733a27275d3be58d8e8a752fc2af2ff7e8400a8ca33701074cc9436e15',
             'S05 historical iterative unsolicited ECS replay at a3d859a')
print('S05 historical iterative unsolicited ECS replay passed twice with ten unique process IDs and six rejected controls.')

for revision, digest, current in (
        ('f81a7e3', '61313368556b444f3b1016de08dbcaff7170db6b790710567063fd3de00c1bce', False),
        ('68700e9', '2c0fe8a491eb3bcc5174d55f21e9f33c6417a68e0bcb7cc652e8a63562e59ce5', False),
        ('06127c1', '19e46cbad88b63d0230ea6961c39eb7783637312f5b57bf22f2961df41659037', False),
        ('608c18b', 'e6840f5b5e5adc1e0768339719c66b829e68c8b8028d93ef8d58868b36512b98', False),
        ('d91aae8', '782626124915ad7f64ad85967fb822fdcee15b261cacd8643de8e51e81599fc5', False),
        ('a7330b6', '7ae45b35785d9ff201b9fd728d54c4d3ee55b38e8a1e0786c348d8b6293f19a4', False),
        ('a15ba75', 'f8f139cde0597f534ed4de7890a117139a764c3dad49a51878d6f84aa893cd43', False)):
    current_iterative_ecs_paths = [
        s05 / f'resolver-iterative-unsolicited-ecs-native-{revision}-a.json',
        s05 / f'resolver-iterative-unsolicited-ecs-native-{revision}-b.json',
    ]
    current_iterative_ecs_pair = s05 / f'resolver-iterative-unsolicited-ecs-native-{revision}-pair.json'
    for path in current_iterative_ecs_paths:
        validate_iterative_ecs_candidate(json.loads(path.read_bytes()), ROOT,
                                         require_current=current)
    if (compare_iterative_ecs_independent(*current_iterative_ecs_paths, ROOT,
                                          require_current=current)
            != json.loads(current_iterative_ecs_pair.read_bytes())):
        raise ValueError('S05 iterative unsolicited ECS pair summary changed')
    verify_group(ROOT, [*current_iterative_ecs_paths, current_iterative_ecs_pair],
                 digest,
                 f'S05 iterative unsolicited ECS replay at {revision}')
    print('S05 iterative unsolicited ECS replay passed twice with ten unique process IDs and six rejected controls.')

iterative_negative_paths = [s05 / f'resolver-iterative-nxdomain-54ae4b1-{part}.json'
                           for part in ('a', 'b')]
verify_group(ROOT, iterative_negative_paths,
             '53d4bb04ebdf745a7d1af24724a0d55a8305aea706dd6a22c67554ffbc4de9d3',
             'S05 minimized NS negative daemon pair')
iterative_negative = [json.loads(path.read_bytes()) for path in iterative_negative_paths]
verify_iterative_negative_pair(*iterative_negative, require_current=False)
iterative_negative_controls(*iterative_negative)
iterative_negative_paths = [s05 / f'resolver-iterative-nxdomain-a3d859a-{part}.json'
                           for part in ('a', 'b')]
verify_group(ROOT, iterative_negative_paths,
             'c36e74422253b02f300904fdfb21710a43b99175f4aa0a06ee0f80390c08f202',
             'S05 minimized NS negative daemon pair')
iterative_negative = [json.loads(path.read_bytes()) for path in iterative_negative_paths]
verify_iterative_negative_pair(*iterative_negative, require_current=False)
iterative_negative_controls(*iterative_negative)

for revision, digest, current in (
        ('f81a7e3', '81ac5fa536716be60a34383d138b84c8238a926220df8930912943bb5a14280b', False),
        ('68700e9', 'acdd80ef4e70dfffdb7713a745469e746e0ddb1df9a66d53f9888226ef0a4c55', False),
        ('06127c1', '8bbcc6f6983359cd6bf892bde12ef17bbc22bbc57b2325bece103ba6a0a19269', False),
        ('608c18b', '1af42e79967bc2ac904d71c32279551f65ba4b44862b030cfbfaa4f4f661ef33', False),
        ('d91aae8', 'aa8ac48c4ff43679b9fe3ec7fde05edea5a6060439ede1e2aef7a1b72b152ae2', False),
        ('a7330b6', 'b2e7db449359aa93ca87bb50f2e865a77735d7c3a379730439fc938666c70650', False),
        ('a15ba75', '04c3182a17ea23e0ec22d7e3919b3b4a6b6b64afa1b2ed250c1c59360f9a629a', False)):
    iterative_negative_paths = [s05 / f'resolver-iterative-nxdomain-{revision}-{part}.json'
                               for part in ('a', 'b')]
    verify_group(ROOT, iterative_negative_paths,
                 digest,
                 'S05 minimized NS negative daemon pair')
    iterative_negative = [json.loads(path.read_bytes()) for path in iterative_negative_paths]
    verify_iterative_negative_pair(*iterative_negative, require_current=current)
    iterative_negative_controls(*iterative_negative)
for suffix, corrected, digest in (
        ('', 'a3d859a', '73c3a67b2ea7633ce6ceef8f276f210a6e14055afecea052c0a917227321d280'),
        ('-peer-f81a7e3', 'f81a7e3', '1c924c8ce760f807b938abb9f7f6c7c8a1b11943964bb8a88e5b793f0c7d8ab4'),
        ('-peer-68700e9', '68700e9', '4906e754a494280b096158c38c548786a7f0c93d15b7bf57adf3bb1d7685762b'),
        ('-peer-06127c1', '06127c1', '51b139c4243a8889cfdbb65cab3a6a856de4b052991e4166e7f3c310d0349be2'),
        ('-peer-608c18b', '608c18b', '7c1c904a9e636462445f9e5a84e74571276b20b142c404bbb6f8c90bb8dadd17'),
        ('-peer-d91aae8', 'd91aae8', '6894c484a2d10d84b5aa9ba8b3370740868861d0a6b92cd1fc9dc34ba0223f88'),
        ('-peer-a7330b6', 'a7330b6', '7292e580bf6861d1b42cb651322cfe5270d95de6037e91903e27a8bddde40bf2'),
):
    before_path = s05 / f'resolver-iterative-nxdomain-before-eca6ffa{suffix}.json'
    verify_group(ROOT, [before_path], digest, 'S05 minimized NS negative pre-correction reproduction')
    verify_iterative_negative_before(
        json.loads(before_path.read_bytes()),
        json.loads((s05 / f'resolver-iterative-nxdomain-{corrected}-a.json').read_bytes()))
print('S05 minimized NS negative replay passed 36 scenarios twice, 360 replies and nine controls.')

pressure_reuse_paths = []
for stem in ('resolver-doq-reuse', 'resolver-cache-pressure', 'resolver-doq-views'):
    inputs, report = (s05 / f'{stem}-{kind}.json' for kind in ('inputs', 'reference'))
    verify_pressure_reuse(json.loads(report.read_bytes()), inputs.read_bytes())
    pressure_reuse_paths.extend((inputs, report))
verify_group(ROOT, pressure_reuse_paths,
             "17c7a0899e9d9d03671b635c58e7b785a53dcbd91cf15754eab9469330d103d5",
             "S05 DoQ reuse and native cache pressure reference")

doq_candidate_path = s05 / 'resolver-doq-views-rust-68700e9.json'
pressure_profile_path = ROOT / 'evidence/s15/doq-cache-profile-68700e9.json'
verify_group(ROOT, [doq_candidate_path, pressure_profile_path],
             '5442f8177b31bbeaace985c1ac20045555d469ce735b625e1e28e9f7bf88909b',
             'S05 two-view daemon replay and S15 paired measurements')
doq_candidate = json.loads(doq_candidate_path.read_bytes())
pressure_profile = json.loads(pressure_profile_path.read_bytes())
if (doq_candidate['reference_sha256'] != hashlib.sha256(
        (s05 / 'resolver-doq-views-reference.json').read_bytes()).hexdigest()
        or pressure_profile['candidate_commit'] != '68700e9a678ef7210f8fe5c0a155d46631fb4cff'
        or any(sample['binary_sha256'] != doq_candidate['daemon_sha256']
               for sample in pressure_profile['samples'] if sample['scenario'] != 'cache-before')):
    raise ValueError('DoQ original capture or measured daemon differs')
print('S05 two-view daemon replay matched seven original replies in each of four processes.')

cache_admission_input_path = s05 / 'resolver-cache-admission-inputs.json'
cache_admission_report_path = s05 / 'resolver-cache-admission-reference.json'
cache_admission_input_bytes = cache_admission_input_path.read_bytes()
cache_admission_inputs = json.loads(cache_admission_input_bytes)
cache_admission_report = json.loads(cache_admission_report_path.read_bytes())
validate_resolver_cache_admission_reference(cache_admission_report,
                                            cache_admission_inputs,
                                            cache_admission_input_bytes)
verify_group(ROOT, [cache_admission_input_path, cache_admission_report_path],
             'd94c457f8ea9a64a192bd6e728a893a9f2db0140c68dd92decb376b5a6e8c6c7',
             'S05 original full-live-cache admission resolver reference')
print('S05 original one-entry cache admitted two live answers before maintenance and served the first warm.')
cache_maintenance_input_path = s05 / 'resolver-cache-maintenance-inputs.json'
cache_maintenance_report_path = s05 / 'resolver-cache-maintenance-reference.json'
cache_maintenance_input_bytes = cache_maintenance_input_path.read_bytes()
validate_resolver_cache_maintenance_reference(
    json.loads(cache_maintenance_report_path.read_bytes()),
    json.loads(cache_maintenance_input_bytes), cache_maintenance_input_bytes)
verify_group(ROOT, [cache_maintenance_input_path, cache_maintenance_report_path],
             '81e2bafb1f98129abcacdfa041b569437ab7cebcebbb731aff70a1ac40b90cfd',
             'S05 original full-live-cache maintenance resolver reference')
print('S05 pinned maintenance removed the older live answer and retained the recent one; warm and cold peer controls agree.')
zero_ttl_input_path = s05 / 'resolver-stale-zero-ttl-inputs.json'
zero_ttl_report_path = s05 / 'resolver-stale-zero-ttl-reference.json'
zero_ttl_input_bytes = zero_ttl_input_path.read_bytes()
validate_resolver_stale_zero_ttl_reference(
    json.loads(zero_ttl_report_path.read_bytes()),
    json.loads(zero_ttl_input_bytes), zero_ttl_input_bytes)
verify_group(ROOT, [zero_ttl_input_path, zero_ttl_report_path],
             'a2157c559d6c181149ee7db96ca1594b8ad9495139e6c0834ebe48eb05cbbb9a',
             'S05 original TTL-zero stale refresh reference')
print('S05 pinned TTL-zero refresh returned the new A with TTL 30, retained it only as stale and refetched on the next read.')
stale_zero_ttl_candidate_paths = [
    s05 / 'resolver-stale-zero-ttl-daemon-candidate-a.json',
    s05 / 'resolver-stale-zero-ttl-daemon-candidate-b.json',
]
verify_group(ROOT, stale_zero_ttl_candidate_paths,
             'ab34d73b6d57cc45491ee70276883c7df07204d9c13716f44c71e8922e9fb7fa',
             'S05 historical native TTL-zero stale Rust daemon replay')
historical_stale_zero_ttl = [json.loads(path.read_bytes())
                             for path in stale_zero_ttl_candidate_paths]
for report in historical_stale_zero_ttl:
    verify_historical_source(report['provenance'], 'S05 historical TTL-zero')
stale_zero_ttl_current_paths = [
    s05 / 'resolver-stale-zero-ttl-daemon-current-a.json',
    s05 / 'resolver-stale-zero-ttl-daemon-current-b.json',
]
compare_native_stale_zero_ttl(*stale_zero_ttl_current_paths, require_current=False)
stale_zero_ttl_reports = [json.loads(path.read_bytes())
                          for path in stale_zero_ttl_current_paths]
for report in stale_zero_ttl_reports:
    verify_historical_source(report['provenance'], 'S05 historical native TTL-zero stale replay')
if stale_zero_ttl_reports[0]['process_id'] == stale_zero_ttl_reports[1]['process_id']:
    raise ValueError('S05 historical native TTL-zero stale process identity reused')
current_stale_zero_ttl = stale_zero_ttl_reports[0]
if any((report['result'] != current_stale_zero_ttl['result']
        or report['reference_comparison'] != current_stale_zero_ttl['reference_comparison'])
       for report in historical_stale_zero_ttl):
    raise ValueError('S05 historical TTL-zero outcomes differ from earlier replay')
verify_group(ROOT, stale_zero_ttl_current_paths,
             '7e10577fb3dec97bd6b8a7a773f1e10c8544987a0f983360b458ef9bcd7d80f1',
             'S05 historical native TTL-zero stale Rust daemon replay')
verify_pre_positive_pair([
    s05 / 'resolver-stale-zero-ttl-daemon-current-pre-positive-ede-a.json',
    s05 / 'resolver-stale-zero-ttl-daemon-current-pre-positive-ede-b.json',
], 'e239beaf1a3080dab4e1b3a5ab194a0dc266f3ab71a46943bc1cf43aca86bfc3',
    'S05 pre-positive-EDE native TTL-zero pair', current_stale_zero_ttl, 'result')
print('S05 historical native TTL-zero stale daemon replay retained the prior A until refresh and rejected six mutation controls.')
ecs_stale_zero_input_path = s05 / 'resolver-ecs-stale-zero-ttl-inputs.json'
ecs_stale_zero_report_path = s05 / 'resolver-ecs-stale-zero-ttl-reference.json'
ecs_stale_zero_input_bytes = ecs_stale_zero_input_path.read_bytes()
validate_resolver_ecs_stale_zero_ttl_reference(
    json.loads(ecs_stale_zero_report_path.read_bytes()),
    json.loads(ecs_stale_zero_input_bytes), ecs_stale_zero_input_bytes)
verify_group(ROOT, [ecs_stale_zero_input_path, ecs_stale_zero_report_path],
             '23e39054d36070356bfe0d8465004d25341a5ef1963a2e0f198af085e2ad5b05',
             'S05 original disjoint ECS TTL-zero stale refresh reference')
print('S05 pinned ECS TTL-zero refresh kept the disjoint answer warm, retained the new first answer only as stale and refetched on the next read.')
ecs_stale_zero_candidate_paths = [
    s05 / 'resolver-ecs-stale-zero-ttl-daemon-candidate-a.json',
    s05 / 'resolver-ecs-stale-zero-ttl-daemon-candidate-b.json',
]
compare_native_ecs_stale_zero_ttl(*ecs_stale_zero_candidate_paths,
                                  require_current=False)
ecs_stale_zero_reports = [json.loads(path.read_bytes())
                          for path in ecs_stale_zero_candidate_paths]
for report in ecs_stale_zero_reports:
    verify_historical_source(report['provenance'], 'S05 historical disjoint ECS TTL-zero replay')
if ecs_stale_zero_reports[0]['process_id'] == ecs_stale_zero_reports[1]['process_id']:
    raise ValueError('S05 historical disjoint ECS TTL-zero process identity reused')
verify_group(ROOT, ecs_stale_zero_candidate_paths,
             '8fb9e9f7dc8e6835c62c481aca09cdf8f16f519df175aac97c392ef6f681cff5',
             'S05 historical disjoint ECS TTL-zero Rust daemon replay')
verify_pre_positive_pair([
    s05 / 'resolver-ecs-stale-zero-ttl-daemon-candidate-pre-positive-ede-a.json',
    s05 / 'resolver-ecs-stale-zero-ttl-daemon-candidate-pre-positive-ede-b.json',
], '05b35e14249bdd3f30ad28667a18010a202bb57226180c57ebcd45043005f1c4',
    'S05 pre-positive-EDE scoped TTL-zero pair',
    json.loads(ecs_stale_zero_candidate_paths[0].read_bytes()), 'result')
print('S05 native disjoint ECS TTL-zero replay preserved the other scope and rejected twelve mutation controls.')
broadcast_input = (s05 / 'forwarding-peer-broadcast-inputs.json').read_bytes()
broadcast_report = json.loads((s05 / 'forwarding-peer-broadcast-reference.json').read_text())
if hashlib.sha256(broadcast_input).hexdigest() != broadcast_report['input_sha256']:
    raise ValueError('S05 broadcast peer input digest mismatch')
if broadcast_report['provenance'] != forwarding_report['provenance']:
    raise ValueError('S05 broadcast peer assembly provenance differs')
if validate_forwarding(broadcast_report['observations'], json.loads(broadcast_input)) != broadcast_report['impact']:
    raise ValueError('S05 broadcast peer observation differs')
if broadcast_report['controls_rejected'] != [
    'replaced the broadcast route with the unicast control', 'duplicated process'
]:
    raise ValueError('S05 broadcast peer controls incomplete')
print('S05 pinned Advanced Forwarding app admitted an IPv4 limited-broadcast peer and selected its route.')
reply_inputs = (s05 / 'resolver-reply-inputs.json').read_bytes()
reply_report = json.loads((s05 / 'resolver-reply-reference.json').read_text())
if hashlib.sha256(reply_inputs).hexdigest() != reply_report['input_sha256']:
    raise ValueError('S05 recursive reply input digest mismatch')
reply_provenance = reply_report['provenance']
reply_assemblies = reply_provenance['assemblies']
expected = {**core, 'DnsServerCore.ApplicationCommon': blocking_assemblies['DnsServerCore.ApplicationCommon']}
if len(reply_assemblies) != len(expected) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in reply_assemblies
} != expected:
    raise ValueError('S05 recursive reply assembly identity mismatch')
if (reply_provenance['peer_observer_control'] is not True or type(reply_provenance['peer_queries']) is not int
        or reply_provenance['peer_queries'] != 0 or reply_provenance['observation_ms'] != 50
        or reply_report['controls_rejected'] != list(RESOLVER_REPLY_CONTROLS)):
    raise ValueError('S05 recursive reply observation record differs')
validate_resolver_replies(reply_report['packets'], json.loads(reply_inputs))
print('S05 original recursive reply flags, EDNS errors and sections agree with the captured wire.')

sharing_input_path = s05 / 'resolver-sharing-inputs.json'
sharing_report_path = s05 / 'resolver-sharing-reference.json'
sharing_inputs = sharing_input_path.read_bytes()
sharing_spec = json.loads(sharing_inputs)
sharing_report = json.loads(sharing_report_path.read_bytes())
sharing_provenance = sharing_report['provenance']
if (hashlib.sha256(sharing_inputs).hexdigest() != sharing_report['input_sha256']
        or sharing_provenance['culture'] != 'en-US'
        or sharing_provenance['runtime'] != reply_provenance['runtime']
        or sharing_provenance['observation_ms'] != sharing_spec['observation_ms']
        or sharing_report['controls_rejected'] != list(RESOLVER_SHARING_CONTROLS)):
    raise ValueError('S05 original shared-work observation record differs')
sharing_assemblies = sharing_provenance['assemblies']
if len(sharing_assemblies) != len(expected) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in sharing_assemblies
} != expected:
    raise ValueError('S05 original shared-work assembly identity mismatch')
if len(sharing_report['trials']) != 1:
    raise ValueError('S05 original shared-work trial membership differs')
validate_resolver_sharing(sharing_report['trials'][0], sharing_spec)
verify_group(ROOT, [sharing_input_path, sharing_report_path],
             '462b0ec6c2c7379b0c8f560b17fcf9f192778eaa835baf13c4154ebf5f915b62',
             'S05 original shared-work reference')
print('S05 original first-caller timeout, surviving shared worker, second-caller answer and warm cache match the paired capture.')

waiter_cap_input_path = s05 / 'resolver-waiter-cap-inputs.json'
waiter_cap_reference_path = s05 / 'resolver-waiter-cap-reference.json'
validate_waiter_cap_reference(json.loads(waiter_cap_reference_path.read_bytes()),
                              waiter_cap_input_path)
verify_group(ROOT, [waiter_cap_input_path, waiter_cap_reference_path],
             'bc62e6130eea2e804012dddbb0b07c994260f5ef43d9baf6195c2f2c4f8bbd75',
             'S05 original bounded same-key three-caller waiter reference')
print('S05 original three same-key callers shared one held task and peer request; individual waiter attachment and saturation remain unobserved.')
waiter_cap_native_paths = [
    s05 / 'resolver-waiter-cap-native-a.json',
    s05 / 'resolver-waiter-cap-native-b.json',
]
waiter_cap_native_pair = s05 / 'resolver-waiter-cap-native-pair.json'
if (compare_native_waiter_cap(*waiter_cap_native_paths, require_current=False,
                              expected_do=True)
        != json.loads(waiter_cap_native_pair.read_bytes())):
    raise ValueError('S05 historical bounded native waiter paired comparison changed')
verify_group(ROOT, [*waiter_cap_native_paths, waiter_cap_native_pair],
             '8bf4921dcddc69ecb757faf98c1f72d2598cf98db3d44c88bf881bd97233f231',
             'S05 historical exact-input bounded native three-caller waiter replay')
waiter_cap_reports = [json.loads(path.read_bytes()) for path in waiter_cap_native_paths]
for report in waiter_cap_reports:
    verify_historical_source(report['provenance'], 'S05 historical bounded native waiter replay')
if waiter_cap_reports[0]['daemon_process_id'] == waiter_cap_reports[1]['daemon_process_id']:
    raise ValueError('S05 historical bounded native waiter process identity reused')
waiter_cap_pair = json.loads(waiter_cap_native_pair.read_bytes())
if (waiter_cap_pair['daemon_process_ids'] != [report['daemon_process_id'] for report in waiter_cap_reports]
        or waiter_cap_pair['runner_process_ids'] != [report['runner_process_id'] for report in waiter_cap_reports]):
    raise ValueError('S05 historical bounded native waiter pair identity changed')
print('S05 native three-caller replay matched the bounded original client and peer outcome with seven controls; candidate client timeout is 2900 ms versus 3000 ms original, and saturation remains unobserved.')

sharing_dot_input_path = s05 / 'resolver-sharing-dot-inputs.json'
sharing_dot_report_path = s05 / 'resolver-sharing-dot-reference.json'
sharing_dot_inputs = sharing_dot_input_path.read_bytes()
sharing_dot_spec = json.loads(sharing_dot_inputs)
sharing_dot_report = json.loads(sharing_dot_report_path.read_bytes())
sharing_dot_provenance = sharing_dot_report['provenance']
if (hashlib.sha256(sharing_dot_inputs).hexdigest() != sharing_dot_report['input_sha256']
        or sharing_dot_spec['second_transport'] != 'dot'
        or sharing_dot_provenance['second_transport'] != 'dot'
        or sharing_dot_provenance['culture'] != 'en-US'
        or sharing_dot_provenance['runtime'] != reply_provenance['runtime']
        or sharing_dot_provenance['assemblies'] != sharing_assemblies
        or sharing_dot_provenance['observation_ms'] != sharing_dot_spec['observation_ms']
        or sharing_dot_report['controls_rejected'] != list(RESOLVER_SHARING_CONTROLS)
        or len(sharing_dot_report['trials']) != 1):
    raise ValueError('S05 original mixed UDP/DoT shared-work observation differs')
validate_resolver_sharing(sharing_dot_report['trials'][0], sharing_dot_spec)
verify_group(ROOT, [sharing_dot_input_path, sharing_dot_report_path],
             'fab1990deda7212d0c4295ded0c0d72dcb1c355abaf9245ae7ab209de52ef459',
             'S05 original mixed UDP/DoT shared-work reference')
print('S05 original UDP timeout and surviving DoT caller shared one peer query; the warm UDP caller used cache.')

sharing_doh2_input_path = s05 / 'resolver-sharing-doh2-inputs.json'
sharing_doh2_report_path = s05 / 'resolver-sharing-doh2-reference.json'
sharing_doh2_inputs = sharing_doh2_input_path.read_bytes()
sharing_doh2_spec = json.loads(sharing_doh2_inputs)
sharing_doh2_report = json.loads(sharing_doh2_report_path.read_bytes())
sharing_doh2_provenance = sharing_doh2_report['provenance']
if (hashlib.sha256(sharing_doh2_inputs).hexdigest() != sharing_doh2_report['input_sha256']
        or sharing_doh2_spec['second_transport'] != 'doh2'
        or sharing_doh2_provenance['second_transport'] != 'doh2'
        or {key: value for key, value in sharing_doh2_provenance.items()
            if key != 'second_transport'} != sharing_provenance
        or sharing_doh2_report['controls_rejected'] != list(RESOLVER_SHARING_CONTROLS)
        or len(sharing_doh2_report['trials']) != 1):
    raise ValueError('S05 original mixed UDP/DoH2 shared-work observation differs')
validate_resolver_sharing(sharing_doh2_report['trials'][0], sharing_doh2_spec)
verify_group(ROOT, [sharing_doh2_input_path, sharing_doh2_report_path],
             'aaed3a272d9242c8fcf538bb2daa78b6b29624c97aebcfc6b62d35c1143e3e61',
             'S05 original mixed UDP/DoH2 shared-work reference')
print('S05 original UDP timeout and surviving DoH2 caller shared one peer query; the warm UDP caller used cache.')

all_expired_input_path = s05 / 'resolver-all-expired-inputs.json'
all_expired_report_path = s05 / 'resolver-all-expired-reference.json'
all_expired_inputs = all_expired_input_path.read_bytes()
all_expired_spec = json.loads(all_expired_inputs)
all_expired_report = json.loads(all_expired_report_path.read_bytes())
if (hashlib.sha256(all_expired_inputs).hexdigest() != all_expired_report['input_sha256']
        or all_expired_report['provenance'] != sharing_provenance
        or all_expired_report['controls_rejected'] != list(ALL_EXPIRED_CONTROLS)
        or len(all_expired_report['trials']) != 1):
    raise ValueError('S05 original all-expired shared-work record differs')
validate_resolver_sharing(all_expired_report['trials'][0], all_expired_spec)
verify_group(ROOT, [all_expired_input_path, all_expired_report_path],
             '03b34738efa293dead55f435e1c70af2d3a9026e96739fbb782998463aa1e011',
             'S05 original all-expired shared-work reference')
print('S05 both timed-out callers, surviving shared worker and late warm cache match the paired capture.')

recovery_input_path = s05 / 'resolver-all-expired-recovery-inputs.json'
recovery_report_path = s05 / 'resolver-all-expired-recovery-reference.json'
recovery_inputs = recovery_input_path.read_bytes()
recovery_spec = json.loads(recovery_inputs)
recovery_report = json.loads(recovery_report_path.read_bytes())
if (hashlib.sha256(recovery_inputs).hexdigest() != recovery_report['input_sha256']
        or recovery_report['provenance'] != sharing_provenance
        or recovery_report['controls_rejected'] != list(RECOVERY_CONTROLS)
        or len(recovery_report['trials']) != 1):
    raise ValueError('S05 original all-expired recovery record differs')
validate_resolver_sharing(recovery_report['trials'][0], recovery_spec)
recovery_extra = {'worker_released_after_reply', 'fresh', 'fresh_peer',
                  'fresh_peer_requests', 'peer_requests_after_fresh'}
if {key: value for key, value in recovery_report['trials'][0].items()
        if key not in recovery_extra} != all_expired_report['trials'][0]:
    raise ValueError('S05 all-expired recovery changed the frozen common schedule')
verify_group(ROOT, [recovery_input_path, recovery_report_path],
             'e2d24aa75385eb795ef696a0f4e7c406e61c91313e62b0d0a99f787de38ede80',
             'S05 original all-expired recovery reference')
print('S05 all-expired worker cleanup and one fresh forwarded query match the paired capture.')

stale_sharing_input_path = s05 / 'resolver-stale-sharing-inputs.json'
stale_sharing_report_path = s05 / 'resolver-stale-sharing-reference.json'
stale_sharing_inputs = stale_sharing_input_path.read_bytes()
stale_sharing_spec = json.loads(stale_sharing_inputs)
stale_sharing_report = json.loads(stale_sharing_report_path.read_bytes())
if (hashlib.sha256(stale_sharing_inputs).hexdigest() != stale_sharing_report['input_sha256']
        or stale_sharing_report['provenance'] != sharing_provenance
        or stale_sharing_report['controls_rejected'] != list(RESOLVER_STALE_SHARING_CONTROLS)
        or len(stale_sharing_report['trials']) != 1):
    raise ValueError('S05 original stale-sharing observation record differs')
validate_resolver_stale_sharing(stale_sharing_report['trials'][0], stale_sharing_spec)
verify_group(ROOT, [stale_sharing_input_path, stale_sharing_report_path],
             '8d66cbeba7dcbe2bf566dcfdf11c7e5c624e172ca0f93c68abd6b0a9043d63f0',
             'S05 original stale-sharing reference')
print('S05 two staggered clients received their own stale replies while one refresh remained pending.')

ineligible_input_path = s05 / 'resolver-stale-sharing-ineligible-inputs.json'
ineligible_report_path = s05 / 'resolver-stale-sharing-ineligible-reference.json'
ineligible_inputs = ineligible_input_path.read_bytes()
ineligible_spec = json.loads(ineligible_inputs)
ineligible_report = json.loads(ineligible_report_path.read_bytes())
if (hashlib.sha256(ineligible_inputs).hexdigest() != ineligible_report['input_sha256']
        or ineligible_report['provenance'] != stale_sharing_report['provenance']
        or ineligible_report['controls_rejected'] != list(INELIGIBLE_CONTROLS)
        or len(ineligible_report['trials']) != 1):
    raise ValueError('S05 original ineligible stale-sharing observation record differs')
validate_resolver_stale_sharing(ineligible_report['trials'][0], ineligible_spec)
verify_group(ROOT, [ineligible_input_path, ineligible_report_path],
             '8f61556659e1b288c902627a33f18bd3a070ca10c20091a6c6528a149075a9f2',
             'S05 original ineligible stale-sharing reference')
print('S05 two staggered clients waited beyond stale eligibility and received one fresh shared answer.')

disconnect_input_path = s05 / 'resolver-disconnect-inputs.json'
disconnect_report_path = s05 / 'resolver-disconnect-reference.json'
disconnect_inputs = disconnect_input_path.read_bytes()
disconnect_spec = json.loads(disconnect_inputs)
disconnect_report = json.loads(disconnect_report_path.read_bytes())
disconnect_provenance = disconnect_report['provenance']
if (hashlib.sha256(disconnect_inputs).hexdigest() != disconnect_report['input_sha256']
        or disconnect_provenance['culture'] != 'en-US'
        or disconnect_provenance['runtime'] != reply_provenance['runtime']
        or disconnect_provenance['observation_ms'] != disconnect_spec['observation_ms']
        or disconnect_report['controls_rejected'] != list(RESOLVER_DISCONNECT_CONTROLS)):
    raise ValueError('S05 original disconnected-work observation record differs')
disconnect_assemblies = disconnect_provenance['assemblies']
if len(disconnect_assemblies) != len(expected) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in disconnect_assemblies
} != expected:
    raise ValueError('S05 original disconnected-work assembly identity mismatch')
if len(disconnect_report['trials']) != 1:
    raise ValueError('S05 original disconnected-work trial membership differs')
validate_resolver_disconnect(disconnect_report['trials'][0], disconnect_spec)
verify_group(ROOT, [disconnect_input_path, disconnect_report_path],
             'c57bb4d6b83e2f2be457310f78bd3c650ed5d174782a1679ae848f31aec384ba',
             'S05 original disconnected-work reference')
print('S05 original resolver work survives the sole TCP caller closing and publishes a warm cache answer.')

shared_disconnect_input_path = s05 / 'resolver-shared-disconnect-inputs.json'
shared_disconnect_report_path = s05 / 'resolver-shared-disconnect-reference.json'
shared_disconnect_inputs = shared_disconnect_input_path.read_bytes()
shared_disconnect_spec = json.loads(shared_disconnect_inputs)
shared_disconnect_report = json.loads(shared_disconnect_report_path.read_bytes())
if (hashlib.sha256(shared_disconnect_inputs).hexdigest() != shared_disconnect_report['input_sha256']
        or shared_disconnect_report['provenance'] != disconnect_provenance
        or shared_disconnect_report['controls_rejected'] != list(SHARED_CONTROLS)
        or len(shared_disconnect_report['trials']) != 1):
    raise ValueError('S05 original shared-disconnect observation record differs')
validate_resolver_disconnect(shared_disconnect_report['trials'][0], shared_disconnect_spec)
verify_group(ROOT, [shared_disconnect_input_path, shared_disconnect_report_path],
             '39e786ddbb94b3a935ab9fe98cd39d93326ca452351dab155bd5025ceaa3323f',
             'S05 original shared-disconnect reference')
print('S05 original TCP disconnect leaves a joined UDP caller pending; one peer answer serves it and the warm cache.')

dot_disconnect_input_path = s05 / 'resolver-shared-disconnect-dot-inputs.json'
dot_disconnect_report_path = s05 / 'resolver-shared-disconnect-dot-reference.json'
dot_disconnect_inputs = dot_disconnect_input_path.read_bytes()
dot_disconnect_spec = json.loads(dot_disconnect_inputs)
dot_disconnect_report = json.loads(dot_disconnect_report_path.read_bytes())
dot_disconnect_provenance = dot_disconnect_report['provenance']
if (hashlib.sha256(dot_disconnect_inputs).hexdigest() != dot_disconnect_report['input_sha256']
        or dot_disconnect_spec['first_transport'] != 'dot'
        or dot_disconnect_provenance.get('first_transport') != 'dot'
        or {key: value for key, value in dot_disconnect_provenance.items()
            if key != 'first_transport'} != disconnect_provenance
        or dot_disconnect_report['controls_rejected'] != list(SHARED_CONTROLS)
        or len(dot_disconnect_report['trials']) != 1):
    raise ValueError('S05 original DoT shared-disconnect observation record differs')
validate_resolver_disconnect(dot_disconnect_report['trials'][0], dot_disconnect_spec)
verify_group(ROOT, [dot_disconnect_input_path, dot_disconnect_report_path],
             '3f6a5c729a1def37fb12f287a04a6f71d62715193c5b85e31691f9bec5a3f21c',
             'S05 original DoT shared-disconnect reference')
print('S05 original DoT disconnect leaves a joined UDP caller pending; one peer answer serves it and the warm cache.')

admission_input_path = s05 / 'resolver-admission-inputs.json'
admission_report_path = s05 / 'resolver-admission-reference.json'
admission_inputs = admission_input_path.read_bytes()
admission_spec = json.loads(admission_inputs)
admission_report = json.loads(admission_report_path.read_bytes())
admission_provenance = admission_report['provenance']
if (hashlib.sha256(admission_inputs).hexdigest() != admission_report['input_sha256']
        or admission_provenance['culture'] != 'en-US'
        or admission_provenance['runtime'] != reply_provenance['runtime']
        or admission_provenance['processors'] != 1
        or admission_provenance['concurrency'] != 1
        or admission_provenance['queue_size'] != admission_spec['queue_size']
        or admission_provenance['observation_ms'] != admission_spec['observation_ms']
        or admission_report['controls_rejected'] != list(RESOLVER_ADMISSION_CONTROLS)):
    raise ValueError('S05 original admission observation record differs')
admission_assemblies = admission_provenance['assemblies']
if len(admission_assemblies) != len(expected) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in admission_assemblies
} != expected:
    raise ValueError('S05 original admission assembly identity mismatch')
if len(admission_report['trials']) != 1:
    raise ValueError('S05 original admission trial membership differs')
validate_resolver_admission(admission_report['trials'][0], admission_spec)
verify_group(ROOT, [admission_input_path, admission_report_path],
             'bf0ca6d59bff5858dd23d3a000ea74719bbbddd6491be65fa6119eee70f012f3',
             'S05 original admission reference')
print('S05 original resolver queue capacity, warm and local hits, UDP/TCP same-key timeouts, distinct overflow drop and recovery match the paired capture.')

stale_inputs = (s05 / 'resolver-stale-inputs.json').read_bytes()
stale_spec = json.loads(stale_inputs)
stale_report = json.loads((s05 / 'resolver-stale-reference.json').read_text())
stale_provenance = stale_report['provenance']
stale_assemblies = stale_provenance['assemblies']
if (hashlib.sha256(stale_inputs).hexdigest() != stale_report['input_sha256']
        or stale_provenance['culture'] != 'en-US' or stale_provenance['runtime'] != reply_provenance['runtime']
        or stale_provenance['quiet_window_ms'] != stale_spec['quiet_window_ms']
        or stale_report['controls_rejected'] != list(RESOLVER_STALE_CONTROLS)):
    raise ValueError('S05 stale refresh observation record differs')
if len(stale_assemblies) != len(expected) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in stale_assemblies
} != expected:
    raise ValueError('S05 stale refresh assembly identity mismatch')
validate_stale_trials(stale_report['trials'], stale_spec)
print('S05 original stale refresh order, reply data and effective cache expiry agree with the captured trials.')
stale_candidate = json.loads((s05 / 'resolver-spike-stale.json').read_text())
validate_stale_candidate(stale_candidate, stale_report['trials'], stale_spec)
print('S05 unsigned stale replies agree with the reference. Both adapter cache states and peer traces match the reviewed trials.')

stale_referral_input_path = s05 / 'resolver-stale-referral-inputs.json'
stale_referral_report_path = s05 / 'resolver-stale-referral-reference.json'
stale_referral_input_bytes = stale_referral_input_path.read_bytes()
validate_stale_referral_reference(
    json.loads(stale_referral_report_path.read_bytes()),
    json.loads(stale_referral_input_bytes), stale_referral_input_bytes)
verify_group(ROOT, [stale_referral_input_path, stale_referral_report_path],
             '55843d15990fd519e09d5db94fd086fb08fbc7a3edc88fcf9bfe3d1f7a70fd38',
             'S05 original stale-referral reference')
print('S05 pinned NS-only stale refresh replaced the old stale A with empty NOERROR; eight controls rejected.')
historical_stale_referral_paths = [
    s05 / 'resolver-stale-referral-daemon-candidate-a.json',
    s05 / 'resolver-stale-referral-daemon-candidate-b.json',
]
verify_group(ROOT, historical_stale_referral_paths,
             '589b3cf884492da691941caac8827759df1d47b8d2590d2b3446cd2028b1a457',
             'S05 historical native stale-referral Rust daemon replay')
historical_stale_referral = [json.loads(path.read_bytes())
                             for path in historical_stale_referral_paths]
for report in historical_stale_referral:
    verify_historical_source(report['provenance'], 'S05 historical stale-referral')
if historical_stale_referral[0]['process_id'] == historical_stale_referral[1]['process_id']:
    raise ValueError('S05 historical stale-referral process identity reused')
stale_referral_historical_current_paths = [
    s05 / 'resolver-stale-referral-daemon-current-a.json',
    s05 / 'resolver-stale-referral-daemon-current-b.json',
]
compare_native_stale_referral(*stale_referral_historical_current_paths,
                              require_current=False)
stale_referral_historical_reports = [json.loads(path.read_bytes())
                                     for path in stale_referral_historical_current_paths]
for report in stale_referral_historical_reports:
    verify_historical_source(report['provenance'], 'S05 historical native stale-referral replay')
if stale_referral_historical_reports[0]['process_id'] == stale_referral_historical_reports[1]['process_id']:
    raise ValueError('S05 historical native stale-referral process identity reused')
verify_group(ROOT, stale_referral_historical_current_paths,
             '5049379844a48697a7646c5e9c55d862f277954c4d5bf9bba8fdfcf1874ad2c5',
             'S05 historical native stale-referral Rust daemon replay')
stale_referral_current_paths = [
    s05 / 'resolver-stale-referral-daemon-current-e61150d-a.json',
    s05 / 'resolver-stale-referral-daemon-current-e61150d-b.json',
]
compare_native_stale_referral(*stale_referral_current_paths, require_current=False)
stale_referral_reports = [json.loads(path.read_bytes())
                          for path in stale_referral_current_paths]
if stale_referral_reports[0]['process_id'] == stale_referral_reports[1]['process_id']:
    raise ValueError('S05 current native stale-referral process identity reused')
current_stale_referral = stale_referral_reports[0]
if any((report['result'] != current_stale_referral['result']
        or report['reference_comparison'] != current_stale_referral['reference_comparison'])
       for report in [*historical_stale_referral,
                      *stale_referral_historical_reports]):
    raise ValueError('S05 current stale-referral outcomes differ from earlier replay')
verify_pre_positive_pair([
    s05 / 'resolver-stale-referral-daemon-current-pre-positive-ede-a.json',
    s05 / 'resolver-stale-referral-daemon-current-pre-positive-ede-b.json',
], '8c69bf8f8e4e1e262eec55a1adf8e0029d8856f587097d76cb22b2abcf9eef5c',
    'S05 pre-positive-EDE stale-referral pair', current_stale_referral, 'result')
print('S05 e61150d stale-referral daemon replay retains the A with EDE 3 in two source-bound processes; six controls rejected. This replay is historical at the current candidate; original empty NOERROR remains a pending deviation.')
stale_referral_cache_path = s05 / 'resolver-stale-referral-cache-e61150d.json'
stale_referral_cache = json.loads(stale_referral_cache_path.read_bytes())
verify_group(ROOT, [stale_referral_cache_path],
             '3fc3dc32fdf112fe01f0e7bab4e3bb9f688f4b9bf5e8f10b295176a067ba1e28',
             'S05 historical stale-referral cache publication observation')
verify_stale_referral_cache_record(stale_referral_cache, require_current=False,
                                   observer_commit='0438c84d67497afbd896f894a9d33f807e7d791d')
print('S05 e61150d disposable stale-referral observer confirms retained cache and retry state; instrumented wire outcomes match the stock daemon pair. This observer is historical at the current candidate.')

def stale_cache_state(record):
    return [{key: value for key, value in snapshot.items() if key != 'pid'}
            for snapshot in record['runs'][0]['snapshots']]


archived_s05_short = ARCHIVED_S05_RUNTIME[:7]
for revision, expected_digest in [
        ('356b477', '979d84fb9065bfec7d974783f73e93d0287a4b5814b5d8bfc2ea8563f99ac563'),
        ('4dfe4c3', '394766683a95e535323173027b3b293e51a0ef0273dc8dbbcb3fec647f8965e2'),
        ('baad7c8', '2ddd7c5b6a4fe94d67f40264c36a16315db3743e1d518b9068c30cb1108d4180'),
        ('9f3b9e2', '7ef42d58bfb1c01162ef1a4b429f8d742ee6d639886149366048579023d0865a'),
        ('023c40b', '1d90d4252e8f4e01357d131cc386cdd07c34136a63867e238ac4b63a5440436a'),
        ('72ac421', '1da28102c01657bb7f5a58a59a6decaee64d6498a5e0ca617ce7f15448439990'),
        (archived_s05_short, '23284de53c95af3ced30d0b8bcd6ad699b284bcefaa43a46fc766865dce44c20'),
        ('37ae958', 'a1dd9e487a15629b81b648812ba0565278d5970e9d687086ea1d5533bdd2fd0d')]:
    path = s05 / f'resolver-stale-referral-cache-{revision}.json'
    verify_group(ROOT, [path], expected_digest, f'S05 {revision} stale-referral cache publication')
    record = json.loads(path.read_bytes())
    verify_stale_referral_cache_record(record, require_current=False)
    if stale_cache_state(record) != stale_cache_state(stale_referral_cache):
        raise ValueError(f'S05 {revision} stale-referral cache publication state changed')
    for run in ('a', 'b'):
        stock_path = s05 / f'resolver-stale-referral-daemon-current-{revision}-{run}.json'
        if json.loads(stock_path.read_bytes())['result'] != current_stale_referral['result']:
            raise ValueError(f'S05 {revision} stale-referral client or peer outcome changed')
print('S05 stale-referral stock and observer pairs through 37ae958 retain earlier client, peer and cache publication outcomes.')

for revision, expected_digest in [
        ('9f3b9e2', 'ed057002db918bdfd2684fdd8b523c9d99e6a7c6703b32c59f16269b4022d1a5'),
        ('023c40b', '8b040552f6280544037d52f22816f6bd4883f9a2fa793856ed8b27e6159ccb76'),
        ('72ac421', 'a4acf5878b7bf655bac487f770b1cda36be0a7d7f784376a54d02dd98c70e10b'),
        (archived_s05_short, 'da48905ffb06fcafe85b688e59d468d14feaba05feea60725e8e284c26aef1ef'),
        ('37ae958', '29bc0eb869cb24fca2c87e33bb40b970791a0efef2b03509c19c30ecd39d6788')]:
    recovery_path = s05 / f'resolver-stale-referral-recovery-{revision}.json'
    verify_group(ROOT, [recovery_path], expected_digest, 'S05 stale-referral deadline recovery')
    publication = json.loads((s05 / f'resolver-stale-referral-cache-{revision}.json').read_bytes())
    stock = json.loads((s05 / publication['reports'][2]['path']).read_bytes())
    verify_recovery(json.loads(recovery_path.read_bytes()), publication, stock['provenance']['daemon_executable_sha256'])
print('S05 stale-referral recovery verified both deadline orders on the stock and instrumented executables.')

stale_referral_f516_paths = [
    s05 / 'resolver-stale-referral-daemon-current-f516029-a.json',
    s05 / 'resolver-stale-referral-daemon-current-f516029-b.json',
]
compare_native_stale_referral(*stale_referral_f516_paths, require_current=False)
stale_referral_f516_publication_path = s05 / 'resolver-stale-referral-cache-f516029.json'
stale_referral_f516_publication = json.loads(stale_referral_f516_publication_path.read_bytes())
verify_group(ROOT, [stale_referral_f516_publication_path],
             'b14ecb0974e7631cc725ad2b33c5bf7876bfd068341dd0573708df506e8c33d9',
             'S05 current stale-referral cache publication at f516029')
verify_stale_referral_cache_record(stale_referral_f516_publication, require_current=False)
stale_referral_f516_recovery_path = s05 / 'resolver-stale-referral-recovery-f516029.json'
verify_group(ROOT, [stale_referral_f516_recovery_path],
             'd05fbb13ac12b98008c7d3163c037c7dce9733a61df7c11326b9c38eb41d78cb',
             'S05 current stale-referral deadline recovery at f516029')
stale_referral_f516_stock = json.loads(
    (s05 / 'resolver-stale-referral-daemon-current-f516029-a.json').read_bytes())
verify_recovery(json.loads(stale_referral_f516_recovery_path.read_bytes()),
                stale_referral_f516_publication,
                stale_referral_f516_stock['provenance']['daemon_executable_sha256'])
print('S05 f516029 stale-referral replay is verified as historical; cache retry publication and both deadline-order recovery states verified.')

for revision, publication_digest, recovery_digest, current in (
        ('380dab5', '26aef942f143718bf568f541d72443523584f12af893fde20b5f803689442e06',
         '22f932dc49ee0653706eba0644f9440eb9465b2c8577240ebf74503cab7129b7', False),
        (ARCHIVED_STALE_REFERRAL_REPLAY[:7], 'b78de997530d4b3582532538afc98b2ab0d462bb17b3d492be2bec09677861d7',
         'f6fe8818634a37f81f644c24647e7ca4783558060ca43ea06cf64db5802c23eb', False),
        ('29400f9', '56c9408265b9a3974e1bfef9025c5a121bd0635c55cdc2bc66ec7947faf0179e',
         'f93afed30d04ecd7f393efb2c8ae2e97094494a6153a3efc57a467b8004da179', False),
        ('5bec46c', 'ccb3c4142098c873962957510d7f5200f1bda5233e9a13f9ff8ca41e306b6bc1',
         '587c7972b1da13f67272dcf441046f189a492e77212502ff5f829f71a5a96643', False),
        ('ea72324', '948aa2edd6b8e085188ea6001897d8b1e3933c1be513c7c96eee5198271ab86f',
         'e0a3064d379eb389a47055a6e9a0603aaa6e58e3d1dd401b929010ae1ebaf211', False),
        ('a5b48f8', '4c6d78252fbc86dc50cae144409ccb23d3963b5c0685ffc70470adeb32cafffe',
         'a31d938dd2a43441f8a5c48204757ba12df875e87cacaa09704ad03b2f75b2eb', False),
        ('6d93eff', 'fe305fb14de921bfdf1b88247241c93aad6c81aa69afbc3c543b2f689ce27f39',
         'cf66a6962fb3bea2fc2575ace1c68270e900847a7d473c07c46387537bd5003d', False),
        ('295f8ad', 'e8f87e56731e081b4b9354ff2f200a254196e46c8fd6565af59e1525c96b62e6',
         '944d19d240991810f00a601456e8f0d694326d2dcb3cb6ebc84e9d8b7fbf81c9', False),
        ('a3d859a', 'd62820f1226fa2ee214c72e8028e0cffce561914dd9487302714429786c24e63',
         'd9df788e75a597268d747785a32676820d11b8ad7de17238ffdfe42737f5bd44', False),
        ('f81a7e3', '314a23c86994e27d3e08b12c5c407b9cc1b30e263149b22969586496a3d2e2f1',
         '7dae482164eb4fcafe619c62a057b5fa574832b220fc1d274ae13aedd0f344b5', False),
        ('b270ae2', '9fcfed0e9388f5084290c9244289fc755ba1beb97a52181ad9e9a774d27c4200',
         'a445d82374c5ac6a78167f24358616360d3f8f592a19ff301f50c886cbdc193d', False),
        ('8c282fe', '7f684211ca23b1b2d332df264c055eac0ba1c55f3b7d25a5f5bdd62c5f986b96',
         '4bc4a79980cb0a020b90f87556c6646efaad7a3c2bce5a6f935158ba49b299bc', False),
        ('1296462', '862b5773c00027e295c30f364d2c41b8acfe64331c5a7d3896e8aad712ae9eeb',
         'd34ca13e089a4ebdc595762a16855c2b65cd90280bb91a1d2428602ef0f3a207', False),
        ('13a8b0b', 'fabba3e324ec986a774bdcfc7360cb532a5fd9e6af9ec8e5e9ea2fe3cb53f430',
         'f32489c771a7e30ed255d54eac3b8ed7931d5593bb8bf57a61741bc25cf8b5a2', False),
        ('c1940c7', '646f4d7fa0b9a7b4fa9a98af4dc80896683811bfbf233b40fe5870bf90583119',
         '77733bd7f9d4801077eb93c1f9fb1844e5042f46fb7c9166a9f27cb4edb60c0a', False),
        ('a60e9b9', '071564a55e9f860ee19c9220bbd32bbcac84047ee685b4f5c1e54880ec170a4b',
         '955cd312ebc9acd8a502c3aaf85fcd34429109d5145396e250ac93863013b39e', False),
        ('5cc9549', 'c74d9caf53c0b5e5e28dc72e3e4990485b0aa67b5a4ad2d0063498772f343808',
         'd1c235566c3fd156164df120695ca78d17a0b0dd56632e01614a7fcf4e3af684', False),
        ('83c70a1', 'a5d2719ac6b8d4706fbb0aadf519fcf840ee9f73f23a1b94d9f66f371b2b151e',
         '33cb38c0575bc886cef8c01680d014f8b9de1fab6e74064d8df4da8e0b40de90', False),
        ('87a0849', 'df1276a61760272e9f921007a85f8a69199c59b8a52415f6cf8d814fce200635',
         'd50091e550fe811a101ec0276137ac9a323c6789384edf63ccb36b98622cbe99', False),
        ('3809839', '3b8f574934229cf22e04308e8659c71f741a28f1be8f0b073c5d92dec680eb41',
         'e7bb7944fcc96d3ffeaa410a89fd944d53feec93cc27946b6e4da07568d41b1c', False),
        ('a821a03', '7c9f0e318de65cc1332ed197854fe7cc86bf3519cb139d0cd47be15ca5bcb8e6',
         'b40721cdcfa6642c209aae7a481fb605f8932fa929f0f3fa1235811df2f5d8dc', False),
        ('970b421', 'c56c3b12f606b974d9d9cb74081cdc1c2337a772461336bec5bd1ff0560e0e86',
         '9ce4f90c3ab997fa7e4fa3af491842bc415e6846525b45415e8cd09a42b46b2b', False),
        ('5c64fee', '6c9a71d9a77fc72f56fc361eef1e6edae891f2d04534a4a11fe5e0fd5c64444a',
         '35a32ff8c48ff28f81d0e70462262649c6d6d8a701bc805021e31adf36afb750', False),
        ('561c75f', 'f3011f4a75365cd039f6ae68ec39b687f09790c878368c084cab4d8b08d78c02',
         '74375375e23a7cf9455104add6eb0562fe923afdedcb5753fa8138de474dd685', False),
        ('b573029', 'd446891af744fa2d4fc4d2cc664feccb844bb95e5be199fb2cfa516b526fa26f',
         '7b77e5ce7a319f600399097acfda2526df2a6ec99471cf380cfcb9e17b56a33c', True),
        ('9aa0d62', '58b523fba0cc9e92a64d29cf5137a282ee518511fd8c6900327cd74d1a35835e',
         'd0721032b91ae1105c770c9ccd83652544c490b02c0a4a18246fcd90c9c602c1', True)):
    stock_paths = [s05 / f'resolver-stale-referral-daemon-current-{revision}-{run}.json'
                   for run in ('a', 'b')]
    compare_native_stale_referral(*stock_paths, require_current=current)
    publication_path = s05 / f'resolver-stale-referral-cache-{revision}.json'
    verify_group(ROOT, [publication_path], publication_digest,
                 f'S05 stale-referral cache publication at {revision}')
    publication = json.loads(publication_path.read_bytes())
    verify_stale_referral_cache_record(publication, require_current=current)
    recovery_path = s05 / f'resolver-stale-referral-recovery-{revision}.json'
    verify_group(ROOT, [recovery_path], recovery_digest, f'S05 stale-referral deadline recovery at {revision}')
    stock = json.loads(stock_paths[0].read_bytes())
    verify_recovery(json.loads(recovery_path.read_bytes()), publication,
                    stock['provenance']['daemon_executable_sha256'])
    status = 'source-current' if current else 'historical'
    print(f'S05 {revision} {status} stale-referral replay verified cache retry publication and both deadline orders.')
    if publication['schema'] == 2:
        print(f'S05 {revision} stale-referral reads retained the published generation, active retry and zero flights in two daemons.')

validation_inputs = (s05 / 'resolver-validation-inputs.json').read_bytes()
validation_spec = json.loads(validation_inputs)
validation_reference_bytes = (s05 / 'resolver-validation-reference.json').read_bytes()
if hashlib.sha256(validation_reference_bytes).hexdigest() != '6856996970caf149f3f6e1305d9924d9d046c79256b0f7abca715a59039afed9':
    raise ValueError('S05 resolver validation reference digest changed')
validation_report = json.loads(validation_reference_bytes)
validation_provenance = validation_report['provenance']
validation_assemblies = validation_provenance['assemblies']
expected_validation_assemblies = {**expected, 'BouncyCastle.Cryptography': validation_spec['bouncy_castle_sha256']}
if (hashlib.sha256(validation_inputs).hexdigest() != validation_report['input_sha256']
        or validation_provenance['culture'] != 'en-US'
        or validation_provenance['observation_ms'] != validation_spec['observation_ms']
        or validation_report['controls_rejected'] != list(RESOLVER_VALIDATION_CONTROLS)):
    raise ValueError('S05 resolver validation observation record differs')
if len(validation_assemblies) != len(expected_validation_assemblies) or {
    row['identity'].split(', ', 1)[0]: row['sha256'] for row in validation_assemblies
} != expected_validation_assemblies:
    raise ValueError('S05 resolver validation assembly identity mismatch')
validate_resolver_trials(validation_report['trials'], validation_spec)
print('S05 original DNSSEC validator observations match the locked case membership and peer traffic.')
failure_expiry_inputs = (s05 / 'resolver-validation-failure-expiry-inputs.json').read_bytes()
failure_expiry_reference = (s05 / 'resolver-validation-failure-expiry-reference.json').read_bytes()
if (hashlib.sha256(failure_expiry_inputs).hexdigest() != 'c1e7c132615542fefb4ca01f71d6c47b32512ec8a301032f0df4d1af64f876a4'
        or hashlib.sha256(failure_expiry_reference).hexdigest() != '17b53d7177962a46cd33c14be5f219f7e04dab95a5b0d69b5457661d477fb608'):
    raise ValueError('S05 bad-cache expiry frozen input or report digest changed')
failure_expiry = json.loads(failure_expiry_reference)
if (failure_expiry['input_sha256'] != hashlib.sha256(failure_expiry_inputs).hexdigest()
        or failure_expiry['provenance'] != validation_provenance
        or failure_expiry['controls_rejected'] != list(FAILURE_EXPIRY_CONTROLS)):
    raise ValueError('S05 bad-cache expiry provenance or controls changed')
validate_failure_expiry_report(failure_expiry, json.loads(failure_expiry_inputs))
print('S05 original bad-cache expiry repeated A after 11.25 seconds; the DS-mismatch case also repeated DNSKEY. Warm failures made zero peer requests.')
cold_failure_inputs = (s05 / 'resolver-failure-inputs.json').read_bytes()
cold_failure_reference = (s05 / 'resolver-failure-reference.json').read_bytes()
if (hashlib.sha256(cold_failure_inputs).hexdigest() != '102d06e1f84b39a418cd67dd54c46b3281177fe5c76b546d278909bf0d27424e'
        or hashlib.sha256(cold_failure_reference).hexdigest() != 'bf654e2a035db05f9a220373dfc8b284822264def1aabb196e6c64901adc8e8f'):
    raise ValueError('S05 cold-failure frozen input or report digest changed')
cold_failure = json.loads(cold_failure_reference)
cold_assemblies = cold_failure['provenance']['assemblies']
if (cold_failure['input_sha256'] != hashlib.sha256(cold_failure_inputs).hexdigest()
        or cold_failure['provenance']['culture'] != 'en-US'
        or cold_failure['provenance']['quiet_window_ms'] != 100
        or cold_failure['controls_rejected'] != list(COLD_FAILURE_CONTROLS)
        or len(cold_assemblies) != len(expected)
        or {row['identity'].split(', ', 1)[0]: row['sha256'] for row in cold_assemblies} != expected):
    raise ValueError('S05 cold-failure provenance or controls changed')
validate_cold_failure_report(cold_failure, json.loads(cold_failure_inputs))
expired_inputs = s05 / 'resolver-expired-stale-failure-inputs.json'
expired_reference = s05 / 'resolver-expired-stale-failure-reference.json'
verify_group(ROOT, [expired_inputs, expired_reference],
             'fefde8db81b9a5e5eeff326b3c6f2f170936be21d2baa88d0d5e7150a0614599',
             'S05 original expired-stale failure inputs and paired reference')
expired = json.loads(expired_reference.read_bytes())
expired_commit = expired['source_commit']
if (subprocess.run(['git', 'merge-base', '--is-ancestor', expired_commit, 'HEAD'], cwd=ROOT).returncode
        or subprocess.check_output(['git', 'rev-parse', f'{expired_commit}:tools/reference/ResolverReply'],
                                   text=True, cwd=ROOT).strip() != expired['runner_tree']
        or expired['input_sha256'] != hashlib.sha256(expired_inputs.read_bytes()).hexdigest()
        or any(expired[k] != cold_failure['provenance'][k] for k in ('runtime', 'culture', 'assemblies'))
        or len(expired['runs']) != 2 or len({run['pid'] for run in expired['runs']}) != 2
        or len({run['raw_sha256'] for run in expired['runs']}) != 2):
    raise ValueError('S05 expired-stale failure reference provenance changed')
print('S05 paired original runs observed stale expiry before SERVFAIL, a two-second FailureCache, warm reuse and positive recovery.')
expired_observer = s05 / 'resolver-expired-stale-cache-fc3cce9.json'
verify_group(ROOT, [expired_observer],
             'cdfc6a90fdd533a1d2cc91df56a817d3b0660a57dc143802b6190ef22fb1af32',
             'S05 expired-stale failure daemon publications')
verify_expired_stale_cache(json.loads(expired_observer.read_bytes()), require_current=False)
for revision, expected_digest in [
        ('9f3b9e2', '52829330b76115586aac1178382a37c9a64662496e64c931214755c8d15cd0ea'),
        ('023c40b', 'f8d145c3a3a92485c3d58192c56cb2537415cd833eb412483a5bd81fa3f70216'),
        ('72ac421', '32103831cd05a32d6bff16e11c350e8c41e31233eaa0c73ae90c88e986589a9e'),
        (archived_s05_short, '04ff9cbfa2f99b2cb4354752e9b4041ec31f6f16a12b528d8f827b561659f2f9'),
        ('37ae958', '91a1b01fd74176c45abc1362c37cd8e4f6cbb14ed6aa1748707571b7ceb58589')]:
    expired_path = s05 / f'resolver-expired-stale-cache-{revision}.json'
    verify_group(ROOT, [expired_path], expected_digest, 'S05 expired-stale failure daemon publications')
    verify_expired_stale_cache(json.loads(expired_path.read_bytes()), require_current=False)
print('S05 stock and instrumented daemon pairs matched five replies. Both observers recorded expired-entry removal, caller-key failure backoff and fresh recovery.')

print('S05 original cold SERVFAIL was cached until expiry with matching peer and client observations.')
cold_timeout_inputs = (s05 / 'resolver-timeout-inputs.json').read_bytes()
cold_timeout_reference = (s05 / 'resolver-timeout-reference.json').read_bytes()
if (hashlib.sha256(cold_timeout_inputs).hexdigest() != 'd172ebfbd3c98e6d57ac42e349890890dda9676a46bb04a42c07471f92072a0d'
        or hashlib.sha256(cold_timeout_reference).hexdigest() != 'cc3c8e8bc65d10ca614d170566c6751e7350a0650b213303dec3b2323bd1cb88'):
    raise ValueError('S05 cold-timeout frozen input or report digest changed')
cold_timeout = json.loads(cold_timeout_reference)
timeout_provenance = cold_timeout['provenance']
if (cold_timeout['input_sha256'] != hashlib.sha256(cold_timeout_inputs).hexdigest()
        or timeout_provenance['culture'] != 'en-US'
        or timeout_provenance['client_timeout_ms'] != 2900
        or timeout_provenance['forwarder_timeout_ms'] != 1000
        or timeout_provenance['forwarder_retries'] != 1
        or timeout_provenance['quiet_window_ms'] != 100
        or cold_timeout['controls_rejected'] != list(COLD_TIMEOUT_CONTROLS)
        or {row['identity'].split(', ', 1)[0]: row['sha256']
            for row in timeout_provenance['assemblies']} != expected):
    raise ValueError('S05 cold-timeout provenance or controls changed')
validate_cold_timeout_report(cold_timeout, json.loads(cold_timeout_inputs))
print('S05 original cold timeout retried once without EDNS, cached EDE 22 and 13, and recovered after expiry.')
fallback_inputs = (s05 / 'resolver-timeout-fallback-inputs.json').read_bytes()
fallback_reference = (s05 / 'resolver-timeout-fallback-reference.json').read_bytes()
if (hashlib.sha256(fallback_inputs).hexdigest() != '532ea2fd955c9a4acf2d855f13594699699941f75c9bb8a7344e9329710eddd9'
        or hashlib.sha256(fallback_reference).hexdigest() != '2230ee9c92bc562054cecd1dbcc2aa3d409fcf641d00f66c6dba26fa24bda2f2'):
    raise ValueError('S05 timeout-fallback frozen input or report digest changed')
fallback = json.loads(fallback_reference)
fallback_provenance = fallback['provenance']
if (fallback['input_sha256'] != hashlib.sha256(fallback_inputs).hexdigest()
        or fallback_provenance['runtime'] != '10.0.16'
        or fallback_provenance['culture'] != 'en-US'
        or fallback_provenance['fallback'] is not True
        or fallback_provenance['client_timeout_ms'] != 2900
        or fallback_provenance['forwarder_timeout_ms'] != 1000
        or fallback_provenance['forwarder_retries'] != 1
        or fallback_provenance['quiet_window_ms'] != 100
        or fallback['controls_rejected'] != list(TIMEOUT_FALLBACK_CONTROLS)
        or {row['identity'].split(', ', 1)[0]: row['sha256']
            for row in fallback_provenance['assemblies']} != expected):
    raise ValueError('S05 timeout-fallback provenance or controls changed')
validate_timeout_fallback_report(fallback, json.loads(fallback_inputs))
print('S05 original EDNS timeout recovered through a plain retry, then served a warm cached A with zero peer queries.')
concurrent_input_path = s05 / 'resolver-timeout-fallback-concurrent-inputs.json'
concurrent_reference_path = s05 / 'resolver-timeout-fallback-concurrent-reference.json'
verify_group(ROOT, [concurrent_input_path, concurrent_reference_path],
             '15636ceab3cba67d92aeeded0de3e39207c82877c5ea2663efb5bc54ad3b340e',
             'S05 original concurrent plain-fallback source-bound pair')
concurrent_dot_path = s05 / 'resolver-timeout-fallback-concurrent-e432bb2.json'
verify_group(ROOT, [concurrent_dot_path],
             'f8574c85128a5f9ba9603c1632f83029d6f5822a3c46ab6f16a8ab1d1ffa3818',
             'S05 refreshed original concurrent plain-fallback source-bound pair')
concurrent_doh_path = s05 / 'resolver-timeout-fallback-concurrent-9f3b9e2.json'
verify_group(ROOT, [concurrent_doh_path],
             'f0ffa022b7e0978c08b49d8eec87def0a8483b5435f9b802d31a426d1eb22dbb',
             'S05 concurrent plain-fallback pair with the DoH ECS harness')
concurrent_current_path = s05 / 'resolver-timeout-fallback-concurrent-8164c44.json'
verify_group(ROOT, [concurrent_current_path],
             '454081113bda611754b660835856e43033534ccffa0bf508bb494a82cd445ea5',
             'S05 concurrent plain-fallback pair with the DoQ capture harness')
concurrent_replies = {
    phase: {'id': 54340 + index, 'rcode': 0, 'address': '192.0.2.32',
            'ttl': 60, 'response_do': False}
    for index, phase in enumerate(('first', 'second', 'warm_do', 'warm_plain'))
}
for path, revision in (
        (concurrent_reference_path, '5e5c6f943d8de0da1749177d4f7f18fc8cfa3967'),
        (concurrent_dot_path, 'e432bb2cb424c8f986ed2411fdcf2d960c78e66c'),
        (concurrent_doh_path, '9f3b9e2c08d2d25170bf9dabfc80b93dece90994'),
        (concurrent_current_path, '8164c4414ebab21034e6f2bfc3becac9177a14a5')):
    concurrent = json.loads(path.read_bytes())
    validate_timeout_fallback_concurrent_source(concurrent['source'], require_current=path == concurrent_current_path)
    if (concurrent['source']['source_commit'] !=
            revision
            or concurrent['input_sha256'] != hashlib.sha256(
                concurrent_input_path.read_bytes()).hexdigest()
            or concurrent['controls_rejected'] != list(TIMEOUT_FALLBACK_CONCURRENT_CONTROLS)
            or concurrent['provenance']['assemblies'] != fallback_provenance['assemblies']
            or concurrent['provenance']['runtime'] != fallback_provenance['runtime']
            or concurrent['provenance']['culture'] != fallback_provenance['culture']
            or concurrent['provenance']['concurrent'] is not True
            or len(concurrent['process_ids']) != 2 or len(set(concurrent['process_ids'])) != 2
            or any(type(pid) is not int or pid <= 0 for pid in concurrent['process_ids'])
            or set(concurrent['raw_sha256']) != {'a', 'b'}
            or any(len(value) != 64 for value in concurrent['raw_sha256'].values())
            or concurrent['trial'] != {
                'replies': concurrent_replies,
                'published': {'rcode': 0, 'records': [{'type': 1, 'ttl': 60}], 'ede': []},
                'first_peer': [{'edns': True}, {'edns': False}],
                'while_held_peer_queries': 0,
                'warm_peer_queries': 0,
            }):
        raise ValueError('S05 original concurrent plain-fallback observation changed')
print('S05 pinned original shared the DO=0 and DO=1 lookup during a held plain retry; both received A32 and served warm without a second peer request. Eight controls rejected.')
timeout_fallback_historical = [
    s05 / 'resolver-timeout-fallback-native-candidate-a.json',
    s05 / 'resolver-timeout-fallback-native-candidate-b.json',
]
timeout_fallback_pair = s05 / 'resolver-timeout-fallback-native-comparison.json'
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                    s05 / 'resolver-timeout-fallback-reference.json',
                    *timeout_fallback_historical, timeout_fallback_pair],
             'fa07aafe5986e03eea6d6f5ede40086a12dd64bd2de3c4fb3de068e506218191',
             'S05 archived native EDNS timeout-fallback source-bound pair')
timeout_fallback_native_dir = s05 / 'resolver-timeout-fallback-native-current-b646746'
timeout_fallback_native = [timeout_fallback_native_dir / name for name in
                           ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_native_dir / 'comparison.json'
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                    s05 / 'resolver-timeout-fallback-reference.json',
                    *timeout_fallback_native, timeout_fallback_current_pair],
             'ef3cefd58133a575e52a7c679da2527d80430fb4d387215c4244f8fde4cfddae',
             'S05 historical native EDNS timeout-fallback source-bound pair')
print('S05 historical native EDNS timeout-fallback pair kept the original A but refetched on the warm query; nine controls rejected.')
timeout_fallback_proof_dir = s05 / 'resolver-timeout-fallback-native-current-8dd1782'
timeout_fallback_proof_runs = [timeout_fallback_proof_dir / name for name in
                               ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_proof_pair = timeout_fallback_proof_dir / 'comparison.json'
if json.loads(timeout_fallback_proof_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_proof_runs, require_current=False):
    raise ValueError('S05 proof-aware timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                    s05 / 'resolver-timeout-fallback-reference.json',
                    *timeout_fallback_proof_runs, timeout_fallback_proof_pair],
             '485d279259f593233a4c2b9d9cdad4fc3cdbe7aa07b21818d7b26cd4f6a426a6',
             'S05 archived proof-aware native EDNS timeout-fallback source-bound pair')
print('S05 archived proof-aware EDNS timeout-fallback pair matched the original [2,0] peer counts; nine controls rejected.')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-35982ed'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                 ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 archived 35982ed timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                    s05 / 'resolver-timeout-fallback-reference.json',
                    *timeout_fallback_current_runs, timeout_fallback_current_pair],
             'ba06683e6ce25c92f43ca467b0ad36ccc1afe70964fb194b80c54647bc992282',
             'S05 archived 35982ed proof-aware native EDNS timeout-fallback pair')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-e2b7d5e'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                 ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 archived e2b7d5e timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                    s05 / 'resolver-timeout-fallback-reference.json',
                    *timeout_fallback_current_runs, timeout_fallback_current_pair],
             'a23f1cd8e8dceb380ce67709bca04052400ef5cf7b0b7e0c998863acd737ebe9',
    'S05 archived e2b7d5e proof-aware native EDNS timeout-fallback source-bound pair')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-e55fb8f'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 archived e55fb8f timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
    s05 / 'resolver-timeout-fallback-reference.json',
    *timeout_fallback_current_runs, timeout_fallback_current_pair],
    '9a92d5696ff507ac070e17432bf57e548186c06d417372e361d475e0d9702195',
    'S05 archived e55fb8f native EDNS timeout-fallback pair including vendored runtime')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-edd819d'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 archived edd819d timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
    s05 / 'resolver-timeout-fallback-reference.json',
    *timeout_fallback_current_runs, timeout_fallback_current_pair],
    'a212c6720aa67490aca22901f664b3e69de21feaaed284bf3f47afff81392c35',
    'S05 archived edd819d native EDNS timeout-fallback pair including vendored runtime')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-1d1e804'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
    ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 archived 1d1e804 timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
    s05 / 'resolver-timeout-fallback-reference.json',
    *timeout_fallback_current_runs, timeout_fallback_current_pair],
    '8103ffca2afe3dbc7c22ffa265ec7dd8614ef8c335ce190ee584aaac12574dca',
    'S05 archived 1d1e804 native EDNS timeout-fallback pair including vendored runtime')
timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-cd5aa23'
timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                 ('candidate-a.json', 'candidate-b.json')]
timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
        *timeout_fallback_current_runs, require_current=False):
    raise ValueError('S05 current timeout-fallback pair comparison changed')
verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
    s05 / 'resolver-timeout-fallback-reference.json',
    *timeout_fallback_current_runs, timeout_fallback_current_pair],
    '6ff6c571fe959c193e562d7e47650e0fe6b866339e25fe9b01a10c437f27d4ed',
    'S05 current cd5aa23 native EDNS timeout-fallback pair including vendored runtime')
print('S05 cd5aa23 proof-aware EDNS timeout-fallback pair matched the original [2,0] peer counts; nine controls rejected. This replay is historical at the current candidate.')
plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-c362780.json'
verify_group(ROOT, [plain_cache_record_path],
             'afb05c173fd941ce2b4a4fe527d9859ba8d3037e3548eb7947884168626a1e59',
    'S05 archived c362780 late-plain daemon cache publication observation')
verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
    require_current=False)
plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-e55fb8f.json'
verify_group(ROOT, [plain_cache_record_path],
    '8d19e622c3914b4a31f1c759b49ed20731220b760fba03c20b62130fb6c00a04',
    'S05 archived e55fb8f late-plain daemon cache publication observation including vendored runtime')
verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
    require_current=False)
plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-edd819d.json'
verify_group(ROOT, [plain_cache_record_path],
    '960eaeaa497bb352d154c644b9c9ffcf73c80e0529b214e68bdbb52fef157f1f',
    'S05 archived edd819d late-plain daemon cache publication observation including vendored runtime')
verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
    require_current=False)
plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-1d1e804.json'
verify_group(ROOT, [plain_cache_record_path],
    '74abed25bebcf88a7c029b95776ea2c6e1cc4d792665cf51585e8f88c137b4c2',
    'S05 archived 1d1e804 late-plain daemon cache publication observation including vendored runtime')
verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
                          require_current=False)
plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-cd5aa23.json'
verify_group(ROOT, [plain_cache_record_path],
    '24af8c665b914152c848a83393e380c7d57f5b9b6bd138eb7c6b74a336addde2',
    'S05 current cd5aa23 late-plain daemon cache publication observation including vendored runtime')
verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
                          require_current=False)
print('S05 cd5aa23 disposable daemon observer retained the fresh complete one-slot entry after late plain publication in two processes; six controls rejected. This replay is historical at the current candidate.')
if not same_record(json.loads((s05 / 'resolver-forwarded-validation-gap.json').read_bytes()),
                   compare_forwarded_validation()):
    raise ValueError('S05 forwarded validation comparison changed')
print('S05 UDP forwarded validation differences reproduce from independent original and earlier adapter records; that adapter did not emit client replies.')

validation_edns_input = (s05 / 'resolver-validation-edns-inputs.json').read_bytes()
validation_edns_reference = (s05 / 'resolver-validation-edns-reference.json').read_bytes()
if hashlib.sha256(validation_edns_input).hexdigest() != 'd7932ea91157c13effa9a1be885f148885e6512e0f1804345c2b70185a1037e0':
    raise ValueError('S05 EDNS validation reference input changed')
if hashlib.sha256(validation_edns_reference).hexdigest() != '678a3c149516301f126e0812882819b375a171f6968b929c2d0bf18fcf2a004e':
    raise ValueError('S05 EDNS validation reference report changed')
edns_reference = json.loads(validation_edns_reference)
if (edns_reference.get('input_sha256') != hashlib.sha256(validation_edns_input).hexdigest()
        or edns_reference.get('reply', {}).get('ad') is not True
        or edns_reference.get('reply', {}).get('addresses') != ['192.0.2.1']
        or len(edns_reference.get('peer', [])) != 8
        or any(row.get('unknown_edns') is not False for row in edns_reference['peer'])
        or len(edns_reference.get('controls_rejected', [])) != 4):
    raise ValueError('S05 EDNS validation reference observation changed')
print('S05 pinned original removed the unknown client EDNS option from all eight validation peer queries in two independent server processes.')

dual_signature_input = (s05 / 'resolver-validation-dual-signature-inputs.json').read_bytes()
dual_signature_reference = (s05 / 'resolver-validation-dual-signature-reference.json').read_bytes()
if hashlib.sha256(dual_signature_input).hexdigest() != '7e6ce946347291638070dc394df6e319cda698b09a0232ffdba3100bf99382fa':
    raise ValueError('S05 dual-signature validation input changed')
if hashlib.sha256(dual_signature_reference).hexdigest() != '706438325790f72d5918e50d07c0ead797e57cc9355fffae6bbc20012c8b9d6e':
    raise ValueError('S05 dual-signature validation reference changed')
dual_signature_reference = json.loads(dual_signature_reference)
dual_assemblies = dual_signature_reference['provenance']['assemblies']
if (dual_signature_reference.get('input_sha256') != hashlib.sha256(dual_signature_input).hexdigest()
        or dual_signature_reference.get('controls_rejected') != list(DUAL_SIGNATURE_CONTROLS)
        or {row['identity'].split(', ', 1)[0]: row['sha256'] for row in dual_assemblies}
            != expected_validation_assemblies
        or dual_signature_reference['reply']['answers'] != [1, 46, 46]
        or dual_signature_reference['reply']['ad'] is not True
        or dual_signature_reference['signatures_distinct'] is not True
        or len(dual_signature_reference['peer']) != 8):
    raise ValueError('S05 dual-signature reference observation changed')
print('S05 original returned two distinct signed RRSIGs with AD set after eight validation peer queries.')

validation_no_do_input = (s05 / 'resolver-validation-no-do-inputs.json').read_bytes()
validation_no_do_reference = (s05 / 'resolver-validation-no-do-reference.json').read_bytes()
if hashlib.sha256(validation_no_do_input).hexdigest() != '37f3aa76aacdec171085d3f53e9627d609f77061c7852a379982b17d44649f4d':
    raise ValueError('S05 no-DO validation reference input changed')
if hashlib.sha256(validation_no_do_reference).hexdigest() != 'ab2ca03d785db5548f5dcfdc697db973ab91bb851a4dc3d83a8eb962b5d20444':
    raise ValueError('S05 no-DO validation reference report changed')
no_do_reference = json.loads(validation_no_do_reference)
if (no_do_reference.get('input_sha256') != hashlib.sha256(validation_no_do_input).hexdigest()
        or no_do_reference.get('provenance') != validation_provenance
        or no_do_reference.get('controls_rejected') != [
            'wire AD changed', 'delegation peer observation removed',
            'client DO changed', 'reused process']
        or [trial.get('scenario') for trial in no_do_reference.get('trials', [])]
        != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
        or [trial.get('reply', {}).get('dnssec_ok') for trial in no_do_reference['trials']]
        != [False] * 4):
    raise ValueError('S05 no-DO validation reference observation changed')
print('S05 original no-DO DNSSEC validation replies and peer observations match four independently captured scenarios.')

validation_no_edns_input = (s05 / 'resolver-validation-no-edns-inputs.json').read_bytes()
validation_no_edns_reference = (s05 / 'resolver-validation-no-edns-reference.json').read_bytes()
if hashlib.sha256(validation_no_edns_input).hexdigest() != '73b6afefbceb321f4c95b26f971a69da1dab9f2878525fd56ce4fbe6b4f6c7b4':
    raise ValueError('S05 no-EDNS validation reference input changed')
if hashlib.sha256(validation_no_edns_reference).hexdigest() != 'f7f2a8de6f280f364e2d217b737e9762b1e4e814b7540248ec3df9215057cad3':
    raise ValueError('S05 no-EDNS validation reference report changed')
no_edns_reference = json.loads(validation_no_edns_reference)
if (no_edns_reference.get('input_sha256') != hashlib.sha256(validation_no_edns_input).hexdigest()
        or no_edns_reference.get('provenance') != validation_provenance
        or no_edns_reference.get('controls_rejected') != [
            'wire AD changed', 'delegation peer observation removed',
            'client EDNS changed', 'reused process']
        or [trial.get('scenario') for trial in no_edns_reference.get('trials', [])]
        != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
        or [trial.get('reply', {}).get('ede') for trial in no_edns_reference['trials']]
        != [None] * 4):
    raise ValueError('S05 no-EDNS validation reference observation changed')
print('S05 original no-EDNS DNSSEC validation replies and peer observations match four independently captured scenarios.')

validation_cold_cd_input = (s05 / 'resolver-validation-cold-cd-inputs.json').read_bytes()
validation_cold_cd_reference = (s05 / 'resolver-validation-cold-cd-reference.json').read_bytes()
if hashlib.sha256(validation_cold_cd_input).hexdigest() != 'e1e75752109a6957990fb9568e4af8d1f9c4a095c22b6b2111ce735c15e9ab2c':
    raise ValueError('S05 cold-CD validation reference input changed')
if hashlib.sha256(validation_cold_cd_reference).hexdigest() != 'fb86401966bfa21ef949948e51380abfd85449a468dbce6bdd0fe3ed73c1461f':
    raise ValueError('S05 cold-CD validation reference report changed')
cold_cd_reference = json.loads(validation_cold_cd_reference)
if (cold_cd_reference.get('input_sha256') != hashlib.sha256(validation_cold_cd_input).hexdigest()
        or cold_cd_reference.get('provenance') != validation_provenance
        or cold_cd_reference.get('controls_rejected') != [
            'wire AD changed', 'delegation peer observation removed',
            'client CD changed', 'reused process']
        or [trial.get('scenario') for trial in cold_cd_reference.get('trials', [])]
        != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
        or [trial.get('reply', {}).get('cd') for trial in cold_cd_reference['trials']]
        != [True] * 4):
    raise ValueError('S05 cold-CD validation reference observation changed')
print('S05 original cold-CD validation returned signed answers after full validation work, including both bogus cases.')

validation_no_edns_cd_input = (s05 / 'resolver-validation-no-edns-cd-inputs.json').read_bytes()
validation_no_edns_cd_reference = (s05 / 'resolver-validation-no-edns-cd-reference.json').read_bytes()
if hashlib.sha256(validation_no_edns_cd_input).hexdigest() != '0a5fd3ba7ba92732fd1962146611f3c85d0c97174c9ffe0cc36f6778e2104e60':
    raise ValueError('S05 no-EDNS CD validation reference input changed')
if hashlib.sha256(validation_no_edns_cd_reference).hexdigest() != '8798c43f374ed552ea8e375e5c3ff99d7f1dd4dc3af03b477afb93852541e97e':
    raise ValueError('S05 no-EDNS CD validation reference report changed')
no_edns_cd_reference = json.loads(validation_no_edns_cd_reference)
if (no_edns_cd_reference.get('input_sha256') != hashlib.sha256(validation_no_edns_cd_input).hexdigest()
        or no_edns_cd_reference.get('provenance') != validation_provenance
        or no_edns_cd_reference.get('controls_rejected') != [
            'wire AD changed', 'delegation peer observation removed',
            'client CD changed', 'reused process']
        or [trial.get('scenario') for trial in no_edns_cd_reference.get('trials', [])]
        != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
        or [trial.get('reply', {}).get('cd') for trial in no_edns_cd_reference['trials']]
        != [True] * 4):
    raise ValueError('S05 no-EDNS CD validation reference observation changed')
print('S05 original no-EDNS CD validation returned A after full validation work for secure, bogus and insecure chains.')

validation_no_do_cd_input = (s05 / 'resolver-validation-no-do-cd-inputs.json').read_bytes()
validation_no_do_cd_reference = (s05 / 'resolver-validation-no-do-cd-reference.json').read_bytes()
if hashlib.sha256(validation_no_do_cd_input).hexdigest() != '10ae6c3fba1628033dc2afbe0cd9b1b1f4e5f87330151bf351d3d0e53d4b7085':
    raise ValueError('S05 no-DO CD validation reference input changed')
if hashlib.sha256(validation_no_do_cd_reference).hexdigest() != '73a3d8d53cfd4a2e0740d2adcf47964ee6e1f3e215957317710e6e76f312d173':
    raise ValueError('S05 no-DO CD validation reference report changed')
no_do_cd_reference = json.loads(validation_no_do_cd_reference)
if (no_do_cd_reference.get('input_sha256') != hashlib.sha256(validation_no_do_cd_input).hexdigest()
        or no_do_cd_reference.get('provenance') != validation_provenance
        or no_do_cd_reference.get('controls_rejected') != [
            'wire AD changed', 'delegation peer observation removed',
            'client CD changed', 'reused process']
        or [trial.get('scenario') for trial in no_do_cd_reference.get('trials', [])]
        != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
        or [trial.get('reply', {}).get('cd') for trial in no_do_cd_reference['trials']]
        != [True] * 4):
    raise ValueError('S05 no-DO CD validation reference observation changed')
print('S05 original no-DO CD validation returned A with EDE after full validation work, including both bogus chains.')

production_validation_path = s05 / 'resolver-spike-production-validation.json'
production_validation_bytes = production_validation_path.read_bytes()
if hashlib.sha256(production_validation_bytes).hexdigest() != '8d89279531796373fe62af2d284fe08b60705b319440ed7b4c032f7de35066fe':
    raise ValueError('S05 production validation adapter report changed')
production_validation = json.loads(production_validation_bytes)
if production_validation.get('case') != 'S05-FORWARD-002':
    raise ValueError('S05 production validation adapter case changed')
expected_validation_outcomes = (
    ('signed', 'secure', 8, None),
    ('altered_signature', 'bogus', 8, None),
    ('wrong_delegation_key', 'bogus', 8, None),
    ('insecure_delegation', 'insecure', 8, None),
    ('signed', 'secure', 8, 'client_unknown_edns'),
    ('signed', 'secure', 8, 'client_no_do'),
    ('altered_signature', 'bogus', 8, 'client_no_do'),
    ('wrong_delegation_key', 'bogus', 8, 'client_no_do'),
    ('insecure_delegation', 'insecure', 8, 'client_no_do'),
    ('signed', 'secure', 8, 'client_no_edns'),
    ('altered_signature', 'bogus', 8, 'client_no_edns'),
    ('wrong_delegation_key', 'bogus', 8, 'client_no_edns'),
    ('insecure_delegation', 'insecure', 8, 'client_no_edns'),
    ('signed', 'secure', 8, 'client_cd'),
    ('altered_signature', 'bogus', 8, 'client_cd'),
    ('wrong_delegation_key', 'bogus', 8, 'client_cd'),
    ('insecure_delegation', 'insecure', 8, 'client_cd'),
    ('signed', 'secure', 8, 'client_no_edns_cd'),
    ('altered_signature', 'bogus', 8, 'client_no_edns_cd'),
    ('wrong_delegation_key', 'bogus', 8, 'client_no_edns_cd'),
    ('insecure_delegation', 'insecure', 8, 'client_no_edns_cd'),
    ('signed', 'secure', 8, 'client_no_do_cd'),
    ('altered_signature', 'bogus', 8, 'client_no_do_cd'),
    ('wrong_delegation_key', 'bogus', 8, 'client_no_do_cd'),
    ('insecure_delegation', 'insecure', 8, 'client_no_do_cd'),
    ('signed', 'secure', 8, 'dual_signature'),
)
trials = production_validation.get('trials')
if not isinstance(trials, list) or len(trials) != len(expected_validation_outcomes):
    raise ValueError('S05 production validation adapter case membership changed')
for trial, (scenario, outcome, count, input_variant) in zip(trials, expected_validation_outcomes):
    peer_queries = trial.get('peer_queries')
    if (trial.get('scenario') != scenario or trial.get('outcome') != outcome
            or trial.get('input') != input_variant
            or not isinstance(peer_queries, list) or len(peer_queries) != count
            or any(row.get('listener') != '127.0.0.12:8854'
                   or row.get('source') != '127.0.0.1'
                   or row.get('rd') is not True or row.get('cd') is not True
                   or row.get('do') is not True or row.get('ecs') is not False
                   or row.get('unknown_edns') is not (False if input_variant == 'client_unknown_edns' else None)
                   for row in peer_queries)
            or peer_queries[0].get('name') != 'lab.example.com.'
            or peer_queries[0].get('type') != 1):
        raise ValueError(f'S05 production validation adapter observation changed: {scenario}')
if ([row['unknown_edns'] for row in trials[4]['peer_queries']]
        != [row['unknown_edns'] for row in edns_reference['peer']]
        or len(trials[4]['peer_queries']) != edns_reference['reply']['peer_queries']):
    raise ValueError('S05 original and native EDNS validation peer observations differ')
client_fields = ('rcode', 'ad', 'cd', 'answers', 'addresses', 'signatures', 'ede')
for index, original in ((0, validation_report['trials'][0]['replies'][0]),
                        (3, validation_report['trials'][3]['replies'][0]),
                        (4, edns_reference['reply'])):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply['edns_present'] = True
    expected_reply['dnssec_ok'] = True
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 validated A client reply differs from pinned original: {index}')
for index, original, reason in ((1, validation_report['trials'][1]['replies'][0], 'signature'),
                                (2, validation_report['trials'][2]['replies'][0], 'missing_dnskey')):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=True)
    if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 EDNS bogus client reply differs from pinned original: {index}')
for index, original in ((5, no_do_reference['trials'][0]['reply']),
                        (8, no_do_reference['trials'][3]['reply'])):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply['edns_present'] = True
    expected_reply['dnssec_ok'] = False
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-DO validated A client reply differs from pinned original: {index}')
for index, original, reason in ((6, no_do_reference['trials'][1]['reply'], 'signature'),
                                (7, no_do_reference['trials'][2]['reply'], 'missing_dnskey')):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=False)
    if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-DO bogus client reply differs from pinned original: {index}')
for index, original in enumerate(no_edns_reference['trials'], start=9):
    original = original['reply']
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=False, dnssec_ok=False, ede=[])
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-EDNS validation client reply differs from pinned original: {index}')
    if original['rcode'] == 2 and trials[index].get('bogus_reason') != 'undetermined':
        raise ValueError(f'S05 no-EDNS failure gained an unsupported reason: {index}')
for index, original in ((13, cold_cd_reference['trials'][0]['reply']),
                        (16, cold_cd_reference['trials'][3]['reply'])):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=True)
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 cold-CD positive client reply differs from pinned original: {index}')
for index, original, reason in ((14, cold_cd_reference['trials'][1]['reply'], 'signature'),
                                (15, cold_cd_reference['trials'][2]['reply'], 'missing_dnskey')):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=True)
    if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 cold-CD bogus client reply differs from pinned original: {index}')
for index, original in enumerate(no_edns_cd_reference['trials'], start=17):
    expected_reply = {field: original['reply'][field] for field in client_fields}
    expected_reply.update(edns_present=False, dnssec_ok=False, ede=[])
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-EDNS CD client reply differs from pinned original: {index}')
    if original['scenario'] in ('altered_signature', 'wrong_delegation_key') and trials[index].get('bogus_reason') != 'undetermined':
        raise ValueError(f'S05 no-EDNS CD answer gained an unsupported reason: {index}')
for index, original in ((21, no_do_cd_reference['trials'][0]['reply']),
                        (24, no_do_cd_reference['trials'][3]['reply'])):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=False)
    if not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-DO CD positive client reply differs from pinned original: {index}')
for index, original, reason in ((22, no_do_cd_reference['trials'][1]['reply'], 'signature'),
                                (23, no_do_cd_reference['trials'][2]['reply'], 'missing_dnskey')):
    expected_reply = {field: original[field] for field in client_fields}
    expected_reply.update(edns_present=True, dnssec_ok=False)
    if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
        raise ValueError(f'S05 no-DO CD bogus client reply differs from pinned original: {index}')
expected_dual = {field: dual_signature_reference['reply'][field] for field in client_fields}
expected_dual.update(edns_present=True, dnssec_ok=True)
if not same_record(trials[25].get('client_reply'), expected_dual):
    raise ValueError('S05 dual-signature client reply differs from pinned original')
if sorted((row['name'], row['type']) for row in trials[25]['peer_queries']) != sorted(
        (row['name'], row['type']) for row in dual_signature_reference['peer']):
    raise ValueError('S05 dual-signature validation peer question multiset differs')
for index, original in enumerate(no_do_cd_reference['trials'], start=21):
    reference_questions = [(row['name'], row['type']) for row in original['peer']]
    candidate_questions = [(row['name'], row['type']) for row in trials[index]['peer_queries']]
    additional = [] if index != 24 else [('lab.example.com.', 2)]
    if sorted(candidate_questions) != sorted(reference_questions + additional):
        raise ValueError(f'S05 no-DO CD validation question multiset differs: {index}')
print('S05 native UDP validation adapter matched all 26 pinned cold client replies across EDNS and CD modes; cache parity remains open.')

signed_stale_inputs = (s05 / 'resolver-signed-stale-inputs.json').read_bytes()
signed_stale_spec = json.loads(signed_stale_inputs)
signed_stale_report = json.loads((s05 / 'resolver-signed-stale-reference.json').read_text())
if (hashlib.sha256(signed_stale_inputs).hexdigest() != signed_stale_report['input_sha256']
        or signed_stale_report['provenance'] != validation_provenance
        or signed_stale_report['provenance']['observation_ms'] != signed_stale_spec['observation_ms']
        or signed_stale_report['controls_rejected'] != list(RESOLVER_SIGNED_STALE_CONTROLS)):
    raise ValueError('S05 signed stale observation record differs')
validate_signed_stale_trials(signed_stale_report['trials'], signed_stale_spec)
print('S05 original signed stale AD, RRSIG generation, cache expiry and peer activity match the locked trials.')
expiry_inputs = (s05 / 'resolver-signed-stale-expiry-inputs.json').read_bytes()
expiry_report_bytes = (s05 / 'resolver-signed-stale-expiry-reference.json').read_bytes()
expiry_spec = json.loads(expiry_inputs)
expiry_report = json.loads(expiry_report_bytes)
expected_expiry_spec = dict(signed_stale_spec, first_id=24000, wait_before_refresh_ms=10200,
                            probe_after_ms=900, trials=[{'case': 'S05-STALE-002',
                            'scenario': 'stale_signature_expiry', 'validation': True,
                            'release': 'after_probe', 'refresh': 'secure'}])
if (hashlib.sha256(expiry_inputs).hexdigest() != expiry_report['input_sha256']
        or expiry_spec != expected_expiry_spec
        or expiry_report['provenance'] != signed_stale_report['provenance']
        or expiry_report['controls_rejected'] != list(SIGNED_EXPIRY_CONTROLS)
        or len(expiry_report['processes']) != 2
        or len(set(expiry_report['processes'])) != 2
        or len(expiry_report['expiry_margins_seconds']) != 2
        or not all(type(margin) is int and margin >= 1 for margin in expiry_report['expiry_margins_seconds'])
        or len(expiry_report['trials']) != 1):
    raise ValueError('S05 signed expiry original observation provenance differs')
validate_signed_expiry(expiry_report['trials'][0], expiry_spec)
print('S05 original served a signature-expired stale A with AD and EDE before held refresh release; two processes agreed.')
retry_inputs = (s05 / 'resolver-signed-stale-retry-inputs.json').read_bytes()
retry_report_bytes = (s05 / 'resolver-signed-stale-retry-reference.json').read_bytes()
retry_spec = json.loads(retry_inputs)
retry_report = json.loads(retry_report_bytes)
if (hashlib.sha256(retry_inputs).hexdigest()
        != '57a5346428d6dd475e34dae0cb9eada76aab22d075ba0c0c2fed1983915efb6d'
        or hashlib.sha256(retry_report_bytes).hexdigest()
        != '87e5529e213d2883ee1caf1ce97001391a4c4087ef9ff23fb3437523bc4e2d12'):
    raise ValueError('S05 signed stale nondefault retry fixture changed')
expected_retry_spec = dict(signed_stale_spec, first_id=23900, expiry_reset_ttl=15)
if (retry_spec != expected_retry_spec
        or retry_report['input_sha256'] != hashlib.sha256(retry_inputs).hexdigest()
        or retry_report['provenance'] != signed_stale_report['provenance']
        or retry_report['controls_rejected'] != signed_stale_report['controls_rejected']):
    raise ValueError('S05 signed stale nondefault retry provenance differs')
validate_signed_stale_trials(retry_report['trials'], retry_spec)
for original, retry in zip(signed_stale_report['trials'], retry_report['trials'], strict=True):
    normalized = json.loads(json.dumps(retry))
    if normalized['scenario'] != 'stale_valid':
        normalized['published']['ttl'] = signed_stale_spec['expiry_reset_ttl']
    for reply in normalized['replies']:
        if reply.pop('dnssec_ok', None) is not True:
            raise ValueError('S05 signed stale nondefault retry lost DNSSEC OK')
        reply['id'] -= retry_spec['first_id'] - signed_stale_spec['first_id']
        if normalized['scenario'] != 'stale_valid' and reply['ttl'] == retry_spec['expiry_reset_ttl']:
            reply['ttl'] = signed_stale_spec['expiry_reset_ttl']
    if normalized != original:
        raise ValueError(f"S05 signed stale nondefault retry changed {retry['scenario']} beyond retry timing")
print('S05 original 15-second signed stale retry differs from the 10-second run only in failed-refresh timing and query IDs.')
aaaa_inputs = (s05 / 'resolver-signed-stale-aaaa-inputs.json').read_bytes()
aaaa_report_bytes = (s05 / 'resolver-signed-stale-aaaa-reference.json').read_bytes()
aaaa_spec = json.loads(aaaa_inputs)
aaaa_report = json.loads(aaaa_report_bytes)
if (hashlib.sha256(aaaa_inputs).hexdigest()
        != '58f51d3f020705f9b627176bc946ea595e06bcda03c188f8d185d811dfe17de6'
        or hashlib.sha256(aaaa_report_bytes).hexdigest()
        != 'fe6bcf23437203ac7beb6aa65fae3758910f169e0fd61798b2265e02920d0af8'):
    raise ValueError('S05 signed stale AAAA fixture changed')
expected_aaaa_spec = dict(signed_stale_spec, record_type=28, address='2001:db8::1',
                          replacement_address='2001:db8::2', first_id=24000,
                          trials=[dict(trial, scenario=trial['scenario'].replace('stale_', 'stale_aaaa_', 1))
                                  for trial in signed_stale_spec['trials']])
if (aaaa_spec != expected_aaaa_spec
        or aaaa_report['input_sha256'] != hashlib.sha256(aaaa_inputs).hexdigest()
        or aaaa_report['provenance'] != signed_stale_report['provenance']
        or aaaa_report['controls_rejected'] != signed_stale_report['controls_rejected']):
    raise ValueError('S05 signed stale AAAA provenance differs')
validate_signed_stale_trials(aaaa_report['trials'], aaaa_spec)
if any(reply.get('dnssec_ok') is not True for trial in aaaa_report['trials']
       for reply in trial['replies']):
    raise ValueError('S05 signed stale AAAA reply lost DNSSEC OK')
print('S05 original signed AAAA stale prime, refresh, failed-refresh reset and warm reads match all three independent trials.')
signed_stale_candidate = json.loads((s05 / 'resolver-spike-signed-stale.json').read_text())
validate_signed_stale_candidate(signed_stale_candidate, signed_stale_report['trials'], signed_stale_spec)
print('S05 recorded Hickory signed stale replies agree with the original capture and the expiry control.')

view_inputs = (s05 / 'resolver-views-inputs.json').read_bytes()
view_spec = json.loads(view_inputs)
view_report = json.loads((s05 / 'resolver-views-reference.json').read_text())
if hashlib.sha256(view_inputs).hexdigest() != view_report['input_sha256']:
    raise ValueError('S05 resolver view input digest differs')
validate_view_report(view_report, view_spec)
view_candidate = json.loads((s05 / 'resolver-spike-forwarding-views.json').read_text())
validate_view_candidate(view_candidate, view_report['trials'], view_spec)
print('S05 original view routing and bounded cache variation agree with the pinned forwarding candidate observations.')
native_view_pre_final = [
    s05 / 'resolver-view-atomic-native-candidate-a-pre-final.json',
    s05 / 'resolver-view-atomic-native-candidate-b-pre-final.json',
]
for path in native_view_pre_final:
    validate_native_view_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, native_view_pre_final,
             '39c004c8b96019d05671c6580a2b3f5b611680b2122a273d05e8effd2d73c3f1',
             'S05 pre-final native view atomicity replay')
native_view_pre_scope = [
    s05 / 'resolver-view-atomic-native-candidate-a-pre-scope.json',
    s05 / 'resolver-view-atomic-native-candidate-b-pre-scope.json',
]
for path in native_view_pre_scope:
    validate_native_view_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, native_view_pre_scope,
             '50843fddeed692bffd07833a8b148188b1cf502ce2a20930522cd79598889041',
             'S05 pre-scope native view atomicity replay')
native_view_paths = [
    s05 / 'resolver-view-atomic-native-candidate-a.json',
    s05 / 'resolver-view-atomic-native-candidate-b.json',
]
compare_native_view_independent(*native_view_paths, require_current=False)
verify_group(ROOT, native_view_paths,
             '1955279fe2c1a75293915b9a0e0c50bcc79d813fbac9113814cf118993cda760',
             'S05 native view atomicity Rust daemon replay')
print('S05 native view replay retained separate cold work and warm hits across two independent process sets; Q010 review remains open.')

for fixture, digest in (
    ('resolver-view-admission', '5ef4a93143b2ae8f0ee2fec8e7b4e01ace7c34e1828941c20dbefe2dea4548b5'),
    ('resolver-view-admission-reverse', '26a755de7db70aa7d1d79f99731a05d1d0b4a918268e0d6bdab405b7bd557ad5'),
):
    admission_input_path = s05 / f'{fixture}-inputs.json'
    admission_report_path = s05 / f'{fixture}-reference.json'
    admission_inputs = admission_input_path.read_bytes()
    admission_spec = json.loads(admission_inputs)
    admission_report = json.loads(admission_report_path.read_bytes())
    if hashlib.sha256(admission_inputs).hexdigest() != admission_report['input_sha256']:
        raise ValueError(f'S05 {fixture} input digest differs')
    validate_view_admission_report(admission_report, admission_spec)
    verify_group(ROOT, [admission_input_path, admission_report_path], digest, f'S05 {fixture} reference')
print('S05 original same-view TCP disconnect retains capacity; cross-view overload drops and recovers in both directions.')

ecs_input_path = s05 / 'resolver-ecs-inputs.json'
ecs_report_path = s05 / 'resolver-ecs-reference.json'
ecs_inputs = json.loads(ecs_input_path.read_bytes())
ecs_report = json.loads(ecs_report_path.read_bytes())
validate_resolver_ecs_reference(ecs_report, ecs_inputs)
verify_group(ROOT, [ecs_input_path, ecs_report_path],
             'c74f0f5dfd06d683318f42be4a43c50c712832b5156dca07d49ea570a829f73d',
             'S05 original ECS cache selection reference')
print('S05 direct cache path selects the broader matching ECS scope in three overlapping cases.')
ecs_zero_coexist_input_path = s05 / 'resolver-ecs-zero-coexist-inputs.json'
ecs_zero_coexist_report_path = s05 / 'resolver-ecs-zero-coexist-reference.json'
ecs_zero_coexist_input_bytes = ecs_zero_coexist_input_path.read_bytes()
ecs_zero_coexist_inputs = json.loads(ecs_zero_coexist_input_bytes)
ecs_zero_coexist_report = json.loads(ecs_zero_coexist_report_path.read_bytes())
validate_resolver_ecs_zero_coexist_reference(ecs_zero_coexist_report,
                                             ecs_zero_coexist_inputs,
                                             ecs_zero_coexist_input_bytes)
verify_group(ROOT, [ecs_zero_coexist_input_path, ecs_zero_coexist_report_path],
             '264cfb34ce4b09e79d165080b9932082673428f81dbcc30e9921f3e6cf5a80c3',
             'S05 original ECS source-zero/global coexistence reference')
print('S05 direct cache path collapsed source-zero and global /0 entries in both insertion orders.')
ecs_zero_wire_input_path = s05 / 'resolver-ecs-zero-coexist-wire-inputs.json'
ecs_zero_wire_report_path = s05 / 'resolver-ecs-zero-coexist-wire-reference.json'
ecs_zero_wire_input_bytes = ecs_zero_wire_input_path.read_bytes()
ecs_zero_wire_inputs = json.loads(ecs_zero_wire_input_bytes)
ecs_zero_wire_report = json.loads(ecs_zero_wire_report_path.read_bytes())
validate_resolver_ecs_zero_coexist_wire_reference(ecs_zero_wire_report,
                                                  ecs_zero_wire_inputs,
                                                  ecs_zero_wire_input_bytes)
verify_group(ROOT, [ecs_zero_wire_input_path, ecs_zero_wire_report_path],
             'ee2ea9aae256d432b6d57ec662e3b87a02a9e364b2a68a6680d4886b02b192d1',
             'S05 original ECS source-zero/global client-wire reference')
print('S05 original client-wire source-zero queries bypassed the primed cache; ordinary /24 queries reused its collapsed /0 entry.')
ecs_chrono_input_path = s05 / 'resolver-ecs-chronological-inputs.json'
ecs_chrono_report_path = s05 / 'resolver-ecs-chronological-reference.json'
ecs_chrono_input_bytes = ecs_chrono_input_path.read_bytes()
ecs_chrono_inputs = json.loads(ecs_chrono_input_bytes)
ecs_chrono_report = json.loads(ecs_chrono_report_path.read_bytes())
validate_resolver_ecs_chronological_reference(ecs_chrono_report,
                                              ecs_chrono_inputs,
                                              ecs_chrono_input_bytes)
verify_group(ROOT, [ecs_chrono_input_path, ecs_chrono_report_path],
             '21e0976f6b9a6779d543945857daeace032d947d17dafae8acfe0d64c4644203',
             'S05 original chronological ECS source-zero/global cache reference')
print('S05 original chronological peer fill retained untagged source-zero and global /0 entries; source-zero warm reply omitted ECS.')
ecs_overlap_input_path = s05 / 'resolver-ecs-overlap-live-inputs.json'
ecs_overlap_report_path = s05 / 'resolver-ecs-overlap-live-reference.json'
ecs_overlap_input_bytes = ecs_overlap_input_path.read_bytes()
ecs_overlap_inputs = json.loads(ecs_overlap_input_bytes)
ecs_overlap_report = json.loads(ecs_overlap_report_path.read_bytes())
validate_resolver_ecs_overlap_live_reference(ecs_overlap_report, ecs_overlap_inputs,
                                             ecs_overlap_input_bytes)
verify_group(ROOT, [ecs_overlap_input_path, ecs_overlap_report_path],
             '2e5e33b1a1526ea22d71cdad9d4e89c3ec1f95d520f1d268e70220dae9dbb4d7',
             'S05 original live ECS overlap resolver reference')
print('S05 original live resolver retained /16 and /24 ECS answers, then served /16 to a /24 client without a peer request.')
ecs_covering_client_input_path = s05 / 'resolver-ecs-covering-client-inputs.json'
ecs_covering_client_report_path = s05 / 'resolver-ecs-covering-client-reference.json'
ecs_covering_client_input_bytes = ecs_covering_client_input_path.read_bytes()
ecs_covering_client_inputs = json.loads(ecs_covering_client_input_bytes)
ecs_covering_client_report = json.loads(ecs_covering_client_report_path.read_bytes())
validate_resolver_ecs_covering_client_reference(ecs_covering_client_report,
                                                ecs_covering_client_inputs,
                                                ecs_covering_client_input_bytes)
verify_group(ROOT, [ecs_covering_client_input_path, ecs_covering_client_report_path],
             '713118596fa478d9fa646b09721f3e585cf3ebcdd7de7a52bdf3f9412d866355',
             'S05 original ECS covering-client reference')
print('S05 original covering-client lookup missed the live narrow /25 for an upper-half client, then reused the broad /24 for a lower-half client.')
ecs_v6_covering_client_input_path = s05 / 'resolver-ecs-v6-covering-client-inputs.json'
ecs_v6_covering_client_report_path = s05 / 'resolver-ecs-v6-covering-client-reference.json'
ecs_v6_covering_client_input_bytes = ecs_v6_covering_client_input_path.read_bytes()
ecs_v6_covering_client_inputs = json.loads(ecs_v6_covering_client_input_bytes)
ecs_v6_covering_client_report = json.loads(ecs_v6_covering_client_report_path.read_bytes())
validate_resolver_ecs_covering_client_reference(ecs_v6_covering_client_report,
                                                ecs_v6_covering_client_inputs,
                                                ecs_v6_covering_client_input_bytes)
verify_group(ROOT, [ecs_v6_covering_client_input_path, ecs_v6_covering_client_report_path],
             '23ecca930886a021178b4bda70ec0c16941e1afcbbc788b5541ca7c118115c43',
             'S05 original IPv6 ECS covering-client reference')
print('S05 original IPv6 covered-client lookup missed the live narrow /64 for the upper client, then served the broad /56 to the lower client.')
ecs_covering_lower_input_path = s05 / 'resolver-ecs-covering-lower-inputs.json'
ecs_covering_lower_report_path = s05 / 'resolver-ecs-covering-lower-reference.json'
ecs_covering_lower_input_bytes = ecs_covering_lower_input_path.read_bytes()
ecs_covering_lower_inputs = json.loads(ecs_covering_lower_input_bytes)
ecs_covering_lower_report = json.loads(ecs_covering_lower_report_path.read_bytes())
validate_resolver_ecs_covering_lower_reference(ecs_covering_lower_report,
                                               ecs_covering_lower_inputs,
                                               ecs_covering_lower_input_bytes)
verify_group(ROOT, [ecs_covering_lower_input_path, ecs_covering_lower_report_path],
             '1baa06e1a572e2eac5f71e20e8a756c8f17c89ef158e03af16d8ce4f6ad3feff',
             'S05 original ECS lower-client shorter-source reference')
print('S05 original lower-half client missed its only live /25 when querying with /24 ECS, despite the socket address being inside /25.')
ecs_v6_covering_lower_input_path = s05 / 'resolver-ecs-v6-covering-lower-inputs.json'
ecs_v6_covering_lower_report_path = s05 / 'resolver-ecs-v6-covering-lower-reference.json'
ecs_v6_covering_lower_input_bytes = ecs_v6_covering_lower_input_path.read_bytes()
ecs_v6_covering_lower_inputs = json.loads(ecs_v6_covering_lower_input_bytes)
ecs_v6_covering_lower_report = json.loads(ecs_v6_covering_lower_report_path.read_bytes())
validate_resolver_ecs_covering_lower_reference(ecs_v6_covering_lower_report,
                                               ecs_v6_covering_lower_inputs,
                                               ecs_v6_covering_lower_input_bytes)
verify_group(ROOT, [ecs_v6_covering_lower_input_path, ecs_v6_covering_lower_report_path],
             '549bbf7709eab5456046fe68910acfbce1a4de2a4c2a62626f4b3f72928f4a34',
             'S05 original IPv6 ECS lower-client shorter-source reference')
print('S05 original IPv6 lower client missed its only live /64 when querying with /56 ECS, despite its socket address lying inside /64.')
ecs_v6_daemon_path = s05 / 'resolver-ecs-v6-daemon-replay.json'
validate_ecs_v6_daemon_replay(json.loads(ecs_v6_daemon_path.read_bytes()))
verify_group(ROOT, [ecs_v6_daemon_path],
             'fee3cedd4fe72669d7c42ac4453ab785ce8ed1ce36bb199f9408f59a3e7e7196',
             'S05 matched Rust IPv6 ECS daemon replay')
print('S05 Rust IPv6 daemon replay selected live /64 for the covered lower client in both frozen schedules with zero measured warm peer requests.')
ecs_v6_stale_input_path = s05 / 'resolver-ecs-v6-stale-covering-inputs.json'
ecs_v6_stale_reference_path = s05 / 'resolver-ecs-v6-stale-covering-reference.json'
ecs_v6_stale_input_bytes = ecs_v6_stale_input_path.read_bytes()
ecs_v6_stale_inputs = json.loads(ecs_v6_stale_input_bytes)
validate_ecs_v6_stale_covering_reference(
    json.loads(ecs_v6_stale_reference_path.read_bytes()),
    ecs_v6_stale_inputs, ecs_v6_stale_input_bytes)
verify_group(ROOT, [ecs_v6_stale_input_path, ecs_v6_stale_reference_path],
             'da6df8771a7acc4b05fe120a830bfc274baf0a66034e46305b333716e3e9418a',
             'S05 original IPv6 stale covering-client reference')
ecs_v6_stale_daemon_path = s05 / 'resolver-ecs-v6-stale-covering-daemon.json'
validate_ecs_v6_stale_daemon_replay(json.loads(ecs_v6_stale_daemon_path.read_bytes()))
verify_group(ROOT, [ecs_v6_stale_daemon_path],
             '5faa3172a012b8a9ce68b6c4353ff13fe419e7317a7bb857ed2bd0eaa2e0a5b3',
             'S05 matched Rust IPv6 stale covering-client replay')
print('S05 pinned original and Rust daemon withheld stale /64 from an upper IPv6 client while the peer answer was held past both stale wait limits.')
ecs_reverse_input_path = s05 / 'resolver-ecs-overlap-reverse-inputs.json'
ecs_reverse_report_path = s05 / 'resolver-ecs-overlap-reverse-reference.json'
ecs_reverse_input_bytes = ecs_reverse_input_path.read_bytes()
ecs_reverse_inputs = json.loads(ecs_reverse_input_bytes)
ecs_reverse_report = json.loads(ecs_reverse_report_path.read_bytes())
validate_resolver_ecs_overlap_reverse_reference(ecs_reverse_report, ecs_reverse_inputs,
                                                ecs_reverse_input_bytes)
verify_group(ROOT, [ecs_reverse_input_path, ecs_reverse_report_path],
             'cb80daed9d38dfc1a0480dc08ea171c2c7505c673f61819ee1039affcc91a251',
             'S05 original live reverse ECS overlap resolver reference')
print('S05 broad-first live resolver sent one peer request; later narrow-address reads reused the broad entry.')
ecs_concurrent_input_path = s05 / 'resolver-ecs-overlap-concurrent-inputs.json'
ecs_concurrent_report_path = s05 / 'resolver-ecs-overlap-concurrent-reference.json'
ecs_concurrent_input_bytes = ecs_concurrent_input_path.read_bytes()
ecs_concurrent_inputs = json.loads(ecs_concurrent_input_bytes)
ecs_concurrent_report = json.loads(ecs_concurrent_report_path.read_bytes())
validate_resolver_ecs_overlap_concurrent_reference(ecs_concurrent_report,
                                                   ecs_concurrent_inputs,
                                                   ecs_concurrent_input_bytes)
verify_group(ROOT, [ecs_concurrent_input_path, ecs_concurrent_report_path],
             '21498b30b5be6340cdaf1b268656afb1cee7eb72b18640abe3f32c7cd20d178b',
             'S05 original concurrent broad-first ECS overlap resolver reference')
print('S05 concurrent broad-first live resolver retained two scopes, then served /16 to a /24 client.')
ecs_v6_concurrent_input_path = s05 / 'resolver-ecs-v6-overlap-concurrent-inputs.json'
ecs_v6_concurrent_report_path = s05 / 'resolver-ecs-v6-overlap-concurrent-reference.json'
ecs_v6_concurrent_input_bytes = ecs_v6_concurrent_input_path.read_bytes()
ecs_v6_concurrent_inputs = json.loads(ecs_v6_concurrent_input_bytes)
ecs_v6_concurrent_report = json.loads(ecs_v6_concurrent_report_path.read_bytes())
validate_resolver_ecs_overlap_concurrent_reference(ecs_v6_concurrent_report,
                                                   ecs_v6_concurrent_inputs,
                                                   ecs_v6_concurrent_input_bytes)
verify_group(ROOT, [ecs_v6_concurrent_input_path, ecs_v6_concurrent_report_path],
             '2a4b8a4e80c0a2af6ef4fe074e90b874e7a3ef8b0f0bb5e4d50642afecf25933',
             'S05 original concurrent broad-first IPv6 ECS overlap resolver reference')
print('S05 concurrent broad-first live resolver retained IPv6 /48 and /56 scopes, then served /48 to a /56 client.')
ecs_v6_overlap_input_path = s05 / 'resolver-ecs-v6-overlap-live-inputs.json'
ecs_v6_overlap_report_path = s05 / 'resolver-ecs-v6-overlap-live-reference.json'
ecs_v6_overlap_input_bytes = ecs_v6_overlap_input_path.read_bytes()
ecs_v6_overlap_inputs = json.loads(ecs_v6_overlap_input_bytes)
ecs_v6_overlap_report = json.loads(ecs_v6_overlap_report_path.read_bytes())
validate_resolver_ecs_overlap_live_reference(ecs_v6_overlap_report, ecs_v6_overlap_inputs,
                                             ecs_v6_overlap_input_bytes)
verify_group(ROOT, [ecs_v6_overlap_input_path, ecs_v6_overlap_report_path],
             'bcbae6e0a608c645f43225b884d193fa21dfb877946edf4199c8eaa9f692e12e',
             'S05 original live IPv6 ECS overlap resolver reference')
print('S05 original live resolver retained IPv6 /48 and /56 ECS answers, then served /48 to a /56 client without a peer request.')
ecs_special_covering_input_path = s05 / 'resolver-ecs-special-covering-live-inputs.json'
ecs_special_covering_report_path = s05 / 'resolver-ecs-special-covering-live-reference.json'
ecs_special_covering_input_bytes = ecs_special_covering_input_path.read_bytes()
ecs_special_covering_inputs = json.loads(ecs_special_covering_input_bytes)
ecs_special_covering_report = json.loads(ecs_special_covering_report_path.read_bytes())
validate_resolver_ecs_overlap_live_reference(ecs_special_covering_report,
                                             ecs_special_covering_inputs,
                                             ecs_special_covering_input_bytes)
verify_group(ROOT, [ecs_special_covering_input_path, ecs_special_covering_report_path],
             '89362a19d86e42695b4c05292dc1ad99563a2eb7177930068bddb0056fd5544b',
             'S05 original live exact-source and covering ECS reference')
print('S05 original resolver retained an exact-source /24 and covering /16, then served /16 without a third peer request.')
ecs_overlap_expiry_input_path = s05 / 'resolver-ecs-overlap-expiry-inputs.json'
ecs_overlap_expiry_report_path = s05 / 'resolver-ecs-overlap-expiry-reference.json'
ecs_overlap_expiry_input_bytes = ecs_overlap_expiry_input_path.read_bytes()
ecs_overlap_expiry_inputs = json.loads(ecs_overlap_expiry_input_bytes)
ecs_overlap_expiry_report = json.loads(ecs_overlap_expiry_report_path.read_bytes())
validate_resolver_ecs_overlap_expiry_reference(ecs_overlap_expiry_report, ecs_overlap_expiry_inputs,
                                               ecs_overlap_expiry_input_bytes)
verify_group(ROOT, [ecs_overlap_expiry_input_path, ecs_overlap_expiry_report_path],
             'ded99850f4ab1f0168a33e9f442a3ccadd50aaea239f27d38c1dc9b92987c948',
             'S05 original natural ECS overlap expiry resolver reference')
print('S05 original resolver missed a live /24 after natural /16 expiry and sent one peer request.')
ecs_narrow_expiry_input_path = s05 / 'resolver-ecs-overlap-narrow-expiry-inputs.json'
ecs_narrow_expiry_report_path = s05 / 'resolver-ecs-overlap-narrow-expiry-reference.json'
ecs_narrow_expiry_input_bytes = ecs_narrow_expiry_input_path.read_bytes()
ecs_narrow_expiry_inputs = json.loads(ecs_narrow_expiry_input_bytes)
ecs_narrow_expiry_report = json.loads(ecs_narrow_expiry_report_path.read_bytes())
validate_resolver_ecs_overlap_narrow_expiry_reference(ecs_narrow_expiry_report,
                                                      ecs_narrow_expiry_inputs,
                                                      ecs_narrow_expiry_input_bytes)
verify_group(ROOT, [ecs_narrow_expiry_input_path, ecs_narrow_expiry_report_path],
             'db9b7addd0bfee8529b17d5480b5bb71cd2de893c93cd3787ec10a7c07d88be1',
             'S05 original natural narrow ECS expiry resolver reference')
print('S05 original resolver served the live /16 after natural /24 expiry without a third peer request.')
ecs_special_input_path = s05 / 'resolver-ecs-special-inputs.json'
ecs_special_report_path = s05 / 'resolver-ecs-special-reference.json'
ecs_special_inputs = json.loads(ecs_special_input_path.read_bytes())
ecs_special_report = json.loads(ecs_special_report_path.read_bytes())
validate_resolver_ecs_special_reference(ecs_special_report, ecs_special_inputs)
verify_group(ROOT, [ecs_special_input_path, ecs_special_report_path],
             '397fc98489342e3d9568fbc4c270fb8ecf36754dea00e04538729c3c3eb90efe',
             'S05 original ECS exact-source reference')
print('S05 direct cache path serves an exact-source /24 entry to a /25 query and reports storage /24 as response scope.')
ecs_special_wire_input_path = s05 / 'resolver-ecs-special-wire-inputs.json'
ecs_special_wire_report_path = s05 / 'resolver-ecs-special-wire-reference.json'
ecs_special_wire_inputs = json.loads(ecs_special_wire_input_path.read_bytes())
ecs_special_wire_report = json.loads(ecs_special_wire_report_path.read_bytes())
validate_resolver_ecs_special_wire_reference(ecs_special_wire_report, ecs_special_wire_inputs)
verify_group(ROOT, [ecs_special_wire_input_path, ecs_special_wire_report_path],
             'ad8aabdead7f8618fab242e401ea8f44a04ed26c23889568eea9e911e6ae964f',
             'S05 original ECS exact-source client-wire reference')
print('S05 original UDP ECS /25 query reused a /24 exact-source entry with zero peer queries; /23 missed and reached the peer once.')
ecs_refused_input_path = s05 / 'resolver-ecs-refused-inputs.json'
ecs_refused_report_path = s05 / 'resolver-ecs-refused-reference.json'
ecs_refused_input_bytes = ecs_refused_input_path.read_bytes()
ecs_refused_inputs = json.loads(ecs_refused_input_bytes)
ecs_refused_report = json.loads(ecs_refused_report_path.read_bytes())
validate_resolver_ecs_refused_reference(ecs_refused_report, ecs_refused_inputs,
                                        ecs_refused_input_bytes)
verify_group(ROOT, [ecs_refused_input_path, ecs_refused_report_path],
             '7bbecd2ff358a662bd3b182cb8742efcc32f56f1053a537e7a7f57ad3b72a2ea',
             'S05 original ECS REFUSED fallback reference')
print('S05 original resolver retried ECS REFUSED without ECS, returned A and served the warm query without a peer request.')
ecs_unsolicited_input_path = s05 / 'resolver-ecs-unsolicited-inputs.json'
ecs_unsolicited_report_path = s05 / 'resolver-ecs-unsolicited-reference.json'
ecs_unsolicited_input_bytes = ecs_unsolicited_input_path.read_bytes()
ecs_unsolicited_inputs = json.loads(ecs_unsolicited_input_bytes)
ecs_unsolicited_report = json.loads(ecs_unsolicited_report_path.read_bytes())
validate_resolver_ecs_unsolicited_reference(ecs_unsolicited_report,
                                            ecs_unsolicited_inputs,
                                            ecs_unsolicited_input_bytes)
verify_group(ROOT, [ecs_unsolicited_input_path, ecs_unsolicited_report_path],
             'c3e0af1f09db5d8284eec4c270742bb6412f857dff7c285778804e7371407e20',
             'S05 original unsolicited ECS reference')
print('S05 original served an unsolicited scoped A to another client with zero second peer requests; direct cache lookup retained the A without ECS.')
ecs_unsolicited_tcp_input_path = s05 / 'resolver-ecs-unsolicited-tcp-inputs.json'
ecs_unsolicited_tcp_report_path = s05 / 'resolver-ecs-unsolicited-tcp-reference.json'
ecs_unsolicited_tcp_input_bytes = ecs_unsolicited_tcp_input_path.read_bytes()
ecs_unsolicited_tcp_inputs = json.loads(ecs_unsolicited_tcp_input_bytes)
ecs_unsolicited_tcp_report = json.loads(ecs_unsolicited_tcp_report_path.read_bytes())
validate_resolver_ecs_unsolicited_reference(ecs_unsolicited_tcp_report,
                                            ecs_unsolicited_tcp_inputs,
                                            ecs_unsolicited_tcp_input_bytes,
                                            'DnsServer UDP/TCP Forwarder')
verify_group(ROOT, [ecs_unsolicited_tcp_input_path, ecs_unsolicited_tcp_report_path],
             '43566fde998ca2428ad377ed19983a2051b919edead7ed1d8b646d0f89bff4e8',
             'S05 original TCP unsolicited ECS reference')
print('S05 original TCP forwarder also served an unsolicited scoped A warm across clients and retained the A without ECS metadata.')
capped_dot_inputs, capped_dot_reference, capped_dot_candidate = [
    s05 / f'resolver-ecs-capped-dot-{suffix}.json' for suffix in ('inputs', 'reference', 'rust')]
verify_group(ROOT, [capped_dot_inputs, capped_dot_reference, capped_dot_candidate],
             'eea8d17df6df9f095982a86ca328b2519bd73bff7092a76fffff0354d4d571cb',
             'S05 paired capped DoT ECS reference and candidate')
capped_original = json.loads(capped_dot_reference.read_bytes())
capped_rust = json.loads(capped_dot_candidate.read_bytes())
capped_spec = json.loads(capped_dot_inputs.read_bytes())
verify_ecs_provenance(capped_original['provenance'], capped_spec, 'DnsServer UDP/DoT Forwarder')
if (len(capped_original['process_ids']) != 2 or len(set(capped_original['process_ids'])) != 2
        or capped_original['input_sha256'] != hashlib.sha256(capped_dot_inputs.read_bytes()).hexdigest()
        or capped_rust['reference_sha256'] != hashlib.sha256(capped_dot_reference.read_bytes()).hexdigest()
        or capped_rust['source_commit'] != capped_original['source_commit']
        or capped_original['runner_tree'] != subprocess.check_output(
            ['git', 'rev-parse', capped_original['source_commit'] + ':tools/reference/ResolverReply'],
            cwd=ROOT, text=True).strip()):
    raise ValueError('S05 capped DoT ECS reference identity changed')
verify_capped_dot_pair(capped_rust, capped_original, require_current=False)
for commit, expected_digest in [
        ('9f3b9e2c08d2d25170bf9dabfc80b93dece90994', '827e8fb0110f689a0cfee459be6cb8ddfd5cbbd96db70e53506e904fa8cc8217'),
        ('023c40b98fc71eb84ece13aa4c55ee61815a7937', '516a3b90b94ccd5b61d2200741588317ebe9c7cf977babd266dfb7c63ea5454e'),
        ('72ac421cc4d83fc9fe751c2326ca7c82b382ebd6', 'bbe60b865e31b812c3cb5308a20d7918a3eafa9ca224242d47195fa48d674b57'),
        (ARCHIVED_S05_RUNTIME, 'ab710955fd0b83c8029f6ea7c72675dde0858604a24d6df1913282e1e82597f1')]:
    path = s05 / f'resolver-ecs-capped-dot-rust-{commit[:7]}.json'
    verify_group(ROOT, [path], expected_digest, 'S05 capped DoT ECS candidate')
    new_dot = json.loads(path.read_bytes())
    if new_dot['reference_sha256'] != capped_rust['reference_sha256'] or new_dot['source_commit'] != commit:
        raise ValueError('S05 refreshed DoT ECS run or original oracle differs')
    verify_capped_dot_pair(new_dot, capped_original, require_current=False)
print('S05 capped DoT ECS matched one cold request and warm reuse. Cold source prefix and upstream DO differ.')

capped_doh_path = s05 / 'resolver-ecs-capped-doh2-reference.json'
verify_group(ROOT, [capped_doh_path], 'e8ea7afcc5e59e9d6a9abaa38989f944f4c5866290fbffe01f3f2a9094797389',
             'S05 original HTTP/2 scoped ECS pair')
capped_doh = json.loads(capped_doh_path.read_bytes())
verify_ecs_provenance(capped_doh['provenance'], capped_spec, 'DnsServer UDP/DoH Forwarder')
require_doh(capped_doh['observation'])
if (capped_doh['input_sha256'] != capped_original['input_sha256']
        or len(capped_doh['process_ids']) != 2 or len(set(capped_doh['process_ids'])) != 2
        or capped_doh['provenance']['peer_observer_control'] is not True
        or capped_doh['provenance']['ecs_enabled'] is not True
        or subprocess.run(['git', 'merge-base', '--is-ancestor', capped_doh['source_commit'], 'HEAD'],
                          cwd=ROOT, check=False).returncode
        or capped_doh['runner_tree'] != subprocess.check_output(
            ['git', 'rev-parse', capped_doh['source_commit'] + ':tools/reference/ResolverReply'],
            cwd=ROOT, text=True).strip()
        or {k: v for k, v in capped_doh['observation'].items() if k != 'http'}
        != {k: v for k, v in capped_original['observation'].items() if k != 'tls_names'}):
    raise ValueError('S05 original HTTP/2 capped ECS provenance or DNS outcomes changed')
print('S05 original HTTPS ECS pair matched DoT cold and warm cache results over HTTP/2 POST.')

signed_doh_path = s05 / 'resolver-validation-ecs-doh2.json'
verify_group(ROOT, [signed_doh_path], '6ef505fbb7ff840e4594c8c57c5961cfedef645f274d9205e518f3589684ef88',
             'S05 signed IPv4 ECS over HTTP/2')
verify_signed_doh_ecs(json.loads(signed_doh_path.read_bytes()), require_current=False)
print('S05 signed HTTP/2 ECS verified 48 client observations and ordered peer traces in two isolated captures.')

for revision, expected_digest in [
        ('b8f2a51', '8fc28d1a54282659ee63a14bef83796fae9f137715442caad0565ba252ed0d28'),
        ('023c40b', 'c2944c131a82a8921920f6c1a30c74ad90fa70ccdca5a95f93456e1906bd80b0'),
        ('72ac421', 'edbfafe6d4845c882df0e78b052456b4a6ebaf99c332f8dd93bd92f2610354f7'),
        ('23bea84', 'c99124881b321abd8425512301200f4d2cb2355e4a54347e5a0f630ca0711770')]:
    paths = [s05 / f'resolver-validation-ecs-doh2-v{family}-{revision}.json' for family in (4, 6)]
    verify_group(ROOT, paths, expected_digest, 'S05 signed IPv4 and IPv6 ECS over HTTP/2')
    records = [json.loads(path.read_bytes()) for path in paths]
    for family, report in zip((4, 6), records, strict=True):
        if report['ecs_family'] != family or report['binary_sha256'] != records[0]['binary_sha256']:
            raise ValueError('S05 signed ECS family or shared binaries differ')
        verify_signed_doh_ecs(report, require_current=False)

for revision, stock_role, expected_digest in [
        ('e763487', 'stock-', 'a5ab3748588eca8bf37d13b9c9d29723dbc4b2b2cf2b70002b985acbf93eb3bc'),
        ('72ac421', '', '95cd8b73cc34ede128337b570991eef3d6997bb40410316773a959b3db5d863a'),
        ('23bea84', '', 'e5365d31f52bb7b6980e2a56ad52f298bdda71615ea1b159c7a35326046e45ac')]:
    paths = [s05 / f'resolver-validation-ecs-doh2-{role}v{family}-{revision}.json'
             for family in (4, 6) for role in (stock_role, 'cache-')]
    verify_group(ROOT, paths, expected_digest, 'S05 signed DoH stock and cache observer')
    for family, stock_path, cache_path in zip((4, 6), paths[::2], paths[1::2], strict=True):
        stock = json.loads(stock_path.read_bytes())
        if stock['ecs_family'] != family:
            raise ValueError('signed DoH cache control family differs')
        verify_signed_doh_cache(json.loads(cache_path.read_bytes()), stock, require_current=False)

signed_paths = []
stock_binaries = None
for transport_family in (4, 6):
    for ecs_family in (4, 6):
        stock_path, cache_path = [
            s05 / f'resolver-validation-ecs-doh2-ip{transport_family}-ecs{ecs_family}-{role}-{ARCHIVED_SIGNED_DOH[:7]}.json'
            for role in ('stock', 'cache')]
        signed_paths.extend((stock_path, cache_path))
        stock = json.loads(stock_path.read_bytes())
        cache = json.loads(cache_path.read_bytes())
        if (stock['transport_family'] != transport_family or stock['ecs_family'] != ecs_family
                or stock['source_commit'] != ARCHIVED_SIGNED_DOH or cache['replay']['source_commit'] != ARCHIVED_SIGNED_DOH
                or stock_binaries is not None and stock['binary_sha256'] != stock_binaries):
            raise ValueError('signed DoH socket family, ECS family, build or source differs')
        verify_signed_doh_cache(cache, stock, require_current=False)
        stock_binaries = stock['binary_sha256']
verify_group(ROOT, signed_paths, 'a79edb380e2d81441ca1f32d5684aaf58bdc3d3dfca0d6eceb49448fb5431656',
             'S05 signed DoH transport and ECS address family matrix')
print('S05 signed DoH verified 192 stock client replies and 96 selected Rust cache entries over four family combinations.')

ecs_unsolicited_dot_input_path = s05 / 'resolver-ecs-unsolicited-dot-inputs.json'
ecs_unsolicited_dot_report_path = s05 / 'resolver-ecs-unsolicited-dot-reference.json'
ecs_unsolicited_dot_input_bytes = ecs_unsolicited_dot_input_path.read_bytes()
ecs_unsolicited_dot_inputs = json.loads(ecs_unsolicited_dot_input_bytes)
ecs_unsolicited_dot_report = json.loads(ecs_unsolicited_dot_report_path.read_bytes())
validate_resolver_ecs_unsolicited_reference(ecs_unsolicited_dot_report,
                                            ecs_unsolicited_dot_inputs,
                                            ecs_unsolicited_dot_input_bytes,
                                            'DnsServer UDP/DoT Forwarder',
                                            ('removed TLS handshake', 'changed TLS name'))
verify_group(ROOT, [ecs_unsolicited_dot_input_path, ecs_unsolicited_dot_report_path],
             '7143aba965d3dc56e2eecb2234383ac883d425e3d52c5607d4e56ecb99633d4e',
             'S05 original DoT unsolicited ECS reference')
print('S05 original DoT forwarder accepted the unsolicited scoped A, reused it across clients and retained it without ECS metadata; TLS name localhost was observed.')
ecs_unsolicited_doh_input_path = s05 / 'resolver-ecs-unsolicited-doh2-inputs.json'
ecs_unsolicited_doh_report_path = s05 / 'resolver-ecs-unsolicited-doh2-reference.json'
ecs_unsolicited_doh_input_bytes = ecs_unsolicited_doh_input_path.read_bytes()
ecs_unsolicited_doh_inputs = json.loads(ecs_unsolicited_doh_input_bytes)
ecs_unsolicited_doh_report = json.loads(ecs_unsolicited_doh_report_path.read_bytes())
validate_resolver_ecs_unsolicited_reference(ecs_unsolicited_doh_report,
                                            ecs_unsolicited_doh_inputs,
                                            ecs_unsolicited_doh_input_bytes,
                                            'DnsServer UDP/DoH Forwarder',
                                            ('changed HTTP version', 'changed HTTP path'))
verify_group(ROOT, [ecs_unsolicited_doh_input_path, ecs_unsolicited_doh_report_path],
             '274902f792e6643f840c599a158d2c4d824a951e5fc459c648ba8d0584dbb40d',
             'S05 original DoH unsolicited ECS reference')
print('S05 original DoH/2 forwarder served an unsolicited scoped A warm across clients and retained it without ECS metadata.')
ecs_unsolicited_doq_input_path = s05 / 'resolver-ecs-unsolicited-doq-inputs.json'
ecs_unsolicited_doq_report_path = s05 / 'resolver-ecs-unsolicited-doq-reference.json'
ecs_unsolicited_doq_input_bytes = ecs_unsolicited_doq_input_path.read_bytes()
ecs_unsolicited_doq_inputs = json.loads(ecs_unsolicited_doq_input_bytes)
ecs_unsolicited_doq_report = json.loads(ecs_unsolicited_doq_report_path.read_bytes())
validate_resolver_ecs_unsolicited_reference(ecs_unsolicited_doq_report,
                                            ecs_unsolicited_doq_inputs,
                                            ecs_unsolicited_doq_input_bytes,
                                            'DnsServer UDP/DoQ Forwarder',
                                            ('removed QUIC connection', 'changed QUIC ALPN'))
verify_group(ROOT, [ecs_unsolicited_doq_input_path, ecs_unsolicited_doq_report_path],
             'e573b255059135473210c12ab7e741bf222bb0bac3a4348fd3233229311627e2',
             'S05 original DoQ unsolicited ECS reference')
print('S05 original DoQ forwarder served an unsolicited scoped A warm across clients on one authenticated doq connection and retained it without ECS metadata.')
ecs_unsolicited_multi_input_path = s05 / 'resolver-ecs-unsolicited-multi-inputs.json'
ecs_unsolicited_multi_report_path = s05 / 'resolver-ecs-unsolicited-multi-reference.json'
ecs_unsolicited_multi_input_bytes = ecs_unsolicited_multi_input_path.read_bytes()
validate_resolver_ecs_unsolicited_multi_reference(
    json.loads(ecs_unsolicited_multi_report_path.read_bytes()),
    json.loads(ecs_unsolicited_multi_input_bytes),
    ecs_unsolicited_multi_input_bytes)
verify_group(ROOT, [ecs_unsolicited_multi_input_path, ecs_unsolicited_multi_report_path],
             'a4ee8eb9e1d6aab1df57af07341f90fc99e74256bf61d0bf735b88abb55d1e2a',
             'S05 original two-target unsolicited ECS reference')
print('S05 original two-target route accepted unsolicited ECS before the other peer replied, then served it warm with zero new peer requests; the direct core cache lookup had no entry.')
ecs_unsolicited_multi_invalid_input_path = s05 / 'resolver-ecs-unsolicited-multi-all-invalid-inputs.json'
ecs_unsolicited_multi_invalid_report_path = s05 / 'resolver-ecs-unsolicited-multi-all-invalid-reference.json'
ecs_unsolicited_multi_invalid_input_bytes = ecs_unsolicited_multi_invalid_input_path.read_bytes()
validate_resolver_ecs_unsolicited_multi_reference(
    json.loads(ecs_unsolicited_multi_invalid_report_path.read_bytes()),
    json.loads(ecs_unsolicited_multi_invalid_input_bytes),
    ecs_unsolicited_multi_invalid_input_bytes)
verify_group(ROOT, [ecs_unsolicited_multi_invalid_input_path, ecs_unsolicited_multi_invalid_report_path],
             '7dbe39a5228eca9f0283fa8d41f1d119fe36859923711e4657e51721cd704552',
             'S05 original all-invalid two-target unsolicited ECS reference')
print('S05 original all-invalid two-target route also served the first unsolicited scoped A warm before the second invalid peer replied; twelve controls were rejected.')
ecs_mixed_io_input_path = s05 / 'resolver-ecs-unsolicited-mixed-io-inputs.json'
ecs_mixed_io_report_path = s05 / 'resolver-ecs-unsolicited-mixed-io-reference.json'
ecs_mixed_io_input_bytes = ecs_mixed_io_input_path.read_bytes()
validate_resolver_ecs_mixed_io_reference(
    json.loads(ecs_mixed_io_report_path.read_bytes()),
    json.loads(ecs_mixed_io_input_bytes),
    ecs_mixed_io_input_bytes)
verify_group(ROOT, [ecs_mixed_io_input_path, ecs_mixed_io_report_path],
             '4b9ade6e5395d8f8b2ee9b4ae3a0b45edef00a1e988163a6ef8aac4c35925910',
             'S05 original mixed-I/O unsolicited ECS reference')
print('S05 original mixed TCP reset and invalid UDP ECS route served the scoped A warm after one request to each peer; thirteen controls were rejected.')
ecs_cap_input_path = s05 / 'resolver-ecs-cap-wire-inputs.json'
ecs_cap_report_path = s05 / 'resolver-ecs-cap-wire-reference.json'
ecs_cap_input_bytes = ecs_cap_input_path.read_bytes()
ecs_cap_inputs = json.loads(ecs_cap_input_bytes)
ecs_cap_report = json.loads(ecs_cap_report_path.read_bytes())
validate_resolver_ecs_cap_wire_reference(ecs_cap_report, ecs_cap_inputs, ecs_cap_input_bytes)
verify_group(ROOT, [ecs_cap_input_path, ecs_cap_report_path],
             '1370dd1a1c5277ab21ace373bc9e8d5e9d9260944b33a13e9b91dca408391dc2',
             'S05 original ECS source-cap client-wire reference')
print('S05 original /25 ECS query reached its peer at /24; cold scope /32 became warm scope /24 with one peer request.')
ecs_max_input_path = s05 / 'resolver-ecs-max-source-wire-inputs.json'
ecs_max_report_path = s05 / 'resolver-ecs-max-source-wire-reference.json'
ecs_max_input_bytes = ecs_max_input_path.read_bytes()
ecs_max_inputs = json.loads(ecs_max_input_bytes)
ecs_max_report = json.loads(ecs_max_report_path.read_bytes())
validate_resolver_ecs_cap_wire_reference(ecs_max_report, ecs_max_inputs,
                                         ecs_max_input_bytes)
verify_group(ROOT, [ecs_max_input_path, ecs_max_report_path],
             '17a64fa189f405adb1828a42d1e535148daffe6d5190edfa8654141ebcd5a824',
             'S05 original maximum-source client-wire reference')
print('S05 original /32 ECS query at maximum /32 kept source and scope /32 cold and warm with one peer request.')
ecs_v6_cap_input_path = s05 / 'resolver-ecs-v6-cap-wire-inputs.json'
ecs_v6_cap_report_path = s05 / 'resolver-ecs-v6-cap-wire-reference.json'
ecs_v6_cap_input_bytes = ecs_v6_cap_input_path.read_bytes()
ecs_v6_cap_inputs = json.loads(ecs_v6_cap_input_bytes)
ecs_v6_cap_report = json.loads(ecs_v6_cap_report_path.read_bytes())
validate_resolver_ecs_v6_cap_wire_reference(ecs_v6_cap_report, ecs_v6_cap_inputs,
                                            ecs_v6_cap_input_bytes)
verify_group(ROOT, [ecs_v6_cap_input_path, ecs_v6_cap_report_path],
             '7522daa5ae8d3cd8cc7dd9f24814aadbf308f6ae4f91c77e4f4a62559fcb1258',
             'S05 original IPv6 ECS source-cap client-wire reference')
print('S05 original /64 IPv6 ECS query reached its peer at /56; cold scope /128 became warm scope /56 with one peer request.')
historical_native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-candidate-9e0d1ad-a.json',
    s05 / 'resolver-ecs-v6-cap-native-candidate-9e0d1ad-b.json',
]
historical_native_ecs_v6_cap = [json.loads(path.read_bytes())
                                for path in historical_native_ecs_v6_cap_paths]
for report in historical_native_ecs_v6_cap:
    verify_historical_source(report['provenance'], 'S05 historical IPv6 ECS')
if set(historical_native_ecs_v6_cap[0]['process_ids']) & set(
        historical_native_ecs_v6_cap[1]['process_ids']):
    raise ValueError('S05 historical IPv6 ECS daemon process identity reused')
verify_group(ROOT, historical_native_ecs_v6_cap_paths,
             '5aca27f72ca34317c48d7f9254a7758fc0b3216be2a63497dc2ee5cbe037daa1',
             'S05 historical native IPv6 ECS source-cap Rust daemon replay')
pre_udp_native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-candidate-6eda51f-a.json',
    s05 / 'resolver-ecs-v6-cap-native-candidate-6eda51f-b.json',
]
pre_udp_native_ecs_v6_cap = [json.loads(path.read_bytes())
                             for path in pre_udp_native_ecs_v6_cap_paths]
for report in pre_udp_native_ecs_v6_cap:
    validate_native_ecs_v6_cap_report(report, require_current=False)
    if any((report[field] != historical_native_ecs_v6_cap[0][field])
           for field in ('result', 'reference_comparison', 'controls_rejected')):
        raise ValueError('S05 pre-native-UDP IPv6 ECS source-cap outcomes differ')
if set(pre_udp_native_ecs_v6_cap[0]['process_ids']) & set(
        pre_udp_native_ecs_v6_cap[1]['process_ids']):
    raise ValueError('S05 pre-native-UDP IPv6 ECS daemon process identity reused')
verify_group(ROOT, pre_udp_native_ecs_v6_cap_paths,
             '23eaf7247afca0326ec78a6578a8f11345cfa786b1ecd0223e74f124bd67b03e',
             'S05 pre-native-UDP IPv6 ECS source-cap Rust daemon replay')
pre_ede_native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-candidate-a515079-a.json',
    s05 / 'resolver-ecs-v6-cap-native-candidate-a515079-b.json',
]
pre_ede_native_ecs_v6_cap = [json.loads(path.read_bytes())
                             for path in pre_ede_native_ecs_v6_cap_paths]
for report in pre_ede_native_ecs_v6_cap:
    validate_native_ecs_v6_cap_report(report, require_current=False)
    if report['result'] != historical_native_ecs_v6_cap[0]['result']:
        raise ValueError('S05 pre-EDE IPv6 ECS source-cap outcomes differ')
if set(pre_ede_native_ecs_v6_cap[0]['process_ids']) & set(
        pre_ede_native_ecs_v6_cap[1]['process_ids']):
    raise ValueError('S05 pre-EDE IPv6 ECS process identity reused')
verify_group(ROOT, pre_ede_native_ecs_v6_cap_paths,
             'c35e18c1c0c02c6d25be4f9f935b984c16c02fc8864c937f2a58c012fde6ec10',
             'S05 pre-EDE IPv6 ECS source-cap daemon replay')
pre_final_native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-candidate-e3db628-a.json',
    s05 / 'resolver-ecs-v6-cap-native-candidate-e3db628-b.json',
]
pre_final_native_ecs_v6_cap = [json.loads(path.read_bytes())
                               for path in pre_final_native_ecs_v6_cap_paths]
for report in pre_final_native_ecs_v6_cap:
    validate_native_ecs_v6_cap_report(report, require_current=False)
    if report['result'] != historical_native_ecs_v6_cap[0]['result']:
        raise ValueError('S05 pre-positive-EDE IPv6 ECS source-cap outcomes differ')
if set(pre_final_native_ecs_v6_cap[0]['process_ids']) & set(
        pre_final_native_ecs_v6_cap[1]['process_ids']):
    raise ValueError('S05 pre-positive-EDE IPv6 ECS process identity reused')
verify_group(ROOT, pre_final_native_ecs_v6_cap_paths,
             '92efb44abefa2877b9fb046b56b51788bf6dca834b4f48f83a05cc73a4339308',
             'S05 pre-positive-EDE IPv6 ECS source-cap daemon replay')
pre_scope_native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-pre-scope-a.json',
    s05 / 'resolver-ecs-v6-cap-native-pre-scope-b.json',
]
pre_scope_native_ecs_v6_cap = [json.loads(path.read_bytes())
                               for path in pre_scope_native_ecs_v6_cap_paths]
for report in pre_scope_native_ecs_v6_cap:
    validate_native_ecs_v6_cap_report(report, require_current=False)
if (set(pre_scope_native_ecs_v6_cap[0]['process_ids'])
        & set(pre_scope_native_ecs_v6_cap[1]['process_ids'])):
    raise ValueError('S05 pre-scope IPv6 ECS process identity reused')
verify_group(ROOT, pre_scope_native_ecs_v6_cap_paths,
             'c9a711587c9aa21c192b8f20d9dac534664836ed5dff442805b593ef5de4bd0a',
             'S05 pre-scope native IPv6 ECS source-cap daemon replay')
native_ecs_v6_cap_paths = [
    s05 / 'resolver-ecs-v6-cap-native-candidate-a.json',
    s05 / 'resolver-ecs-v6-cap-native-candidate-b.json',
]
compare_native_ecs_v6_cap(*native_ecs_v6_cap_paths, require_current=False)
current_native_ecs_v6_cap = json.loads(native_ecs_v6_cap_paths[0].read_bytes())
if any((report['result'] != current_native_ecs_v6_cap['result']
        or report['reference_comparison'] != current_native_ecs_v6_cap['reference_comparison']
        or report['controls_rejected'] != current_native_ecs_v6_cap['controls_rejected'])
       for report in historical_native_ecs_v6_cap):
    raise ValueError('S05 historical IPv6 ECS source-cap outcomes differ from earlier replay')
verify_group(ROOT, native_ecs_v6_cap_paths,
             '4ac172cc4b09fce6c2dc512f17f186bce2ebd703965ed7e867393f34a5dee47f',
             'S05 historical native IPv6 ECS source-cap Rust daemon replay')
print('S05 historical native IPv6 ECS source-cap daemon replay matched historical outcomes in two independent processes; current direct cache observations are checked separately below.')
ecs_zero_input_path = s05 / 'resolver-ecs-zero-wire-inputs.json'
ecs_zero_report_path = s05 / 'resolver-ecs-zero-wire-reference.json'
ecs_zero_input_bytes = ecs_zero_input_path.read_bytes()
ecs_zero_inputs = json.loads(ecs_zero_input_bytes)
ecs_zero_report = json.loads(ecs_zero_report_path.read_bytes())
validate_resolver_ecs_zero_wire_reference(ecs_zero_report, ecs_zero_inputs, ecs_zero_input_bytes)
verify_group(ROOT, [ecs_zero_input_path, ecs_zero_report_path],
             '925a780298b5163adb996751504dd91789f5250aa30980183bed979062a487ef',
             'S05 original source-zero ECS client-wire reference')
print('S05 original source-zero ECS client request omitted ECS upstream; cold reply had ECS /0 and warm reply omitted ECS with one peer request.')
ecs_expiry_input_path = s05 / 'resolver-ecs-expiry-inputs.json'
ecs_expiry_report_path = s05 / 'resolver-ecs-expiry-reference.json'
ecs_expiry_inputs = json.loads(ecs_expiry_input_path.read_bytes())
ecs_expiry_report = json.loads(ecs_expiry_report_path.read_bytes())
validate_resolver_ecs_expiry_reference(ecs_expiry_report, ecs_expiry_inputs)
verify_group(ROOT, [ecs_expiry_input_path, ecs_expiry_report_path],
             'e7eafb7844f22049a8da5fc1ea81c327870b8a4c3d2468b992946948a741e09e',
             'S05 original ECS cache expiry reference')
print('S05 direct cache path misses a live narrow ECS entry when its broader entry is expired.')
ecs_expiry_wire_input_path = s05 / 'resolver-ecs-expiry-wire-inputs.json'
ecs_expiry_wire_report_path = s05 / 'resolver-ecs-expiry-wire-reference.json'
ecs_expiry_wire_inputs = json.loads(ecs_expiry_wire_input_path.read_bytes())
ecs_expiry_wire_report = json.loads(ecs_expiry_wire_report_path.read_bytes())
validate_resolver_ecs_expiry_wire_reference(ecs_expiry_wire_report, ecs_expiry_wire_inputs)
verify_group(ROOT, [ecs_expiry_wire_input_path, ecs_expiry_wire_report_path],
             '7a2e880d2427b797386c71724468139536f3e9f42af19572c8d0706c91a1a974',
             'S05 original ECS expiry client-wire reference')
print('S05 expired broad ECS entry caused one forwarded query; the live broad control caused none.')
ecs_views_input_path = s05 / 'resolver-ecs-views-inputs.json'
ecs_views_report_path = s05 / 'resolver-ecs-views-reference.json'
ecs_views_inputs = json.loads(ecs_views_input_path.read_bytes())
ecs_views_report = json.loads(ecs_views_report_path.read_bytes())
validate_resolver_ecs_views_reference(ecs_views_report, ecs_views_inputs)
verify_group(ROOT, [ecs_views_input_path, ecs_views_report_path],
             '108c935b2a4344d48f2f07802b7944067064ecdcccd9d17d3997559802b769fd',
             'S05 original ECS shadow-view cache reference')
print('S05 original shadow-ECS cache keeps two primed views distinct and misses unprimed or unmarked views.')
ecs_joint_input_path = s05 / 'resolver-ecs-joint-inputs.json'
ecs_joint_report_path = s05 / 'resolver-ecs-joint-reference.json'
ecs_joint_inputs = json.loads(ecs_joint_input_path.read_bytes())
ecs_joint_report = json.loads(ecs_joint_report_path.read_bytes())
validate_resolver_ecs_joint_reference(ecs_joint_report, ecs_joint_inputs)
verify_group(ROOT, [ecs_joint_input_path, ecs_joint_report_path],
             '6b78fac2a555753dd4e040917d2fe77a378c8a3fc3f9dae00f167103085d4989',
             'S05 original public ECS plus private view reference')
print('S05 original public ECS stayed on client replies, but warm scope reflected the private /32 view marker.')
ecs_wire_report_path = s05 / 'resolver-ecs-wire-reference.json'
ecs_wire_report = json.loads(ecs_wire_report_path.read_bytes())
validate_resolver_ecs_wire_reference(ecs_wire_report, ecs_inputs)
verify_group(ROOT, [ecs_input_path, ecs_wire_report_path],
             'bb6c280f8ea585e5b9e9f91e257e706058c46de4dbbad930ec9f1577a03563dc',
             'S05 original ECS client-wire reference')
print('S05 original UDP replies returned the broader ECS scope with zero observed upstream requests; policy-view parity remains open.')

multi_input_path = s05 / 'resolver-multi-target-inputs.json'
multi_report_path = s05 / 'resolver-multi-target-reference.json'
multi_inputs = json.loads(multi_input_path.read_bytes())
multi_report = json.loads(multi_report_path.read_bytes())
validate_multi_target_report(multi_report, multi_inputs)
verify_group(ROOT, [multi_input_path, multi_report_path],
             '706c435f703f930080f06283570288ff9b60ad324fffc8451e2a973f81424b89',
             'S05 original concurrent multi-target forwarder reference')
print('S05 original same-priority forwarders both received the query; first success and all-failure EDE order match the pinned schedules.')

multi_ede_paths = [
    s05 / 'resolver-multi-ede-bound-inputs.json',
    s05 / 'resolver-multi-ede-bound-reference.json',
]
multi_ede_inputs = json.loads(multi_ede_paths[0].read_bytes())
multi_ede_original = json.loads(multi_ede_paths[1].read_bytes())
validate_multi_ede_bound_reference(multi_ede_original, multi_ede_inputs)
verify_group(ROOT, multi_ede_paths,
             'f7fefe94433856a17a381ea8b296672dbf89937476efdc580b5063a16b11800a',
             'S05 original oversized two-peer EDE timeout and overflow')
multi_ede_pre_final = [
    s05 / 'resolver-multi-ede-bound-native-a-pre-final.json',
    s05 / 'resolver-multi-ede-bound-native-b-pre-final.json',
    s05 / 'resolver-multi-ede-bound-native-pair-pre-final.json',
]
for path in multi_ede_pre_final[:2]:
    validate_native_multi_ede_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, multi_ede_pre_final,
             '463f35837b041393b3c74d1f85faf00afefc5d8b9b4130d00a56df43bb6d1276',
             'S05 pre-final exact-input native oversized EDE replay')
multi_ede_pre_scope = [
    s05 / 'resolver-multi-ede-bound-native-a-pre-scope.json',
    s05 / 'resolver-multi-ede-bound-native-b-pre-scope.json',
    s05 / 'resolver-multi-ede-bound-native-pair-pre-scope.json',
]
for path in multi_ede_pre_scope[:2]:
    validate_native_multi_ede_report(json.loads(path.read_bytes()), require_current=False)
verify_group(ROOT, multi_ede_pre_scope,
             '84d136d2115f0ac4936edb7e5d47df91efc94663343f1332494d9a3a9ad2497c',
             'S05 pre-scope exact-input native oversized EDE replay')
multi_ede_native = [
    s05 / 'resolver-multi-ede-bound-native-a.json',
    s05 / 'resolver-multi-ede-bound-native-b.json',
]
multi_ede_pair = s05 / 'resolver-multi-ede-bound-native-pair.json'
if (compare_native_multi_ede_bound(*multi_ede_native, require_current=False)
        != json.loads(multi_ede_pair.read_bytes())):
    raise ValueError('S05 native oversized EDE paired comparison changed')
oldest_ede = multi_ede_original['comparison']['peer'][0]['ede'][0]
newest_ede = multi_ede_original['comparison']['peer'][1]['ede'][0]
for path in multi_ede_native:
    native = json.loads(path.read_bytes())
    client = native['result']['client']
    if (native['intended_bound_observed'] is not True
            or client['kind'] != 'response' or client['rcode'] != 2
            or client['wire_bytes'] != 41136
            or newest_ede not in client['ede'] or oldest_ede in client['ede']):
        raise ValueError('S05 native oversized EDE result or retained tail differs')
verify_group(ROOT, [*multi_ede_native, multi_ede_pair],
             '35735cb4e4fd4285be53e46690be5c3a0d7bfecef80987d6bbfdc2f4aa4cb1bf',
             'S05 exact-input native oversized EDE daemon replay')
print('S05 pinned original oversized EDE timed out after TCP serialization overflow; two Rust daemons returned bounded 41,136-byte SERVFAIL with newest peer EDE and no older peer EDE.')

multi_cap_input_path = s05 / 'resolver-multi-cap-inputs.json'
multi_cap_report_path = s05 / 'resolver-multi-cap-reference.json'
multi_cap_inputs = json.loads(multi_cap_input_path.read_bytes())
multi_cap_report = json.loads(multi_cap_report_path.read_bytes())
validate_multi_cap_reference(multi_cap_report, multi_cap_inputs)
verify_group(ROOT, [multi_cap_input_path, multi_cap_report_path],
             'f001bdb0d7e317832287cee7c80c3e6641d5e69946e1068afd02e262205a8345',
             'S05 original 64 and 65 forward-target boundary reference')
print('S05 original admitted 64 and 65 same-priority targets, queried every configured peer and returned the first answer.')

multi_stale_input_path = s05 / 'resolver-multi-stale-inputs.json'
multi_stale_report_path = s05 / 'resolver-multi-stale-reference.json'
multi_stale_inputs = json.loads(multi_stale_input_path.read_bytes())
multi_stale_report = json.loads(multi_stale_report_path.read_bytes())
validate_multi_stale_reference(multi_stale_report, multi_stale_inputs)
verify_group(ROOT, [multi_stale_input_path, multi_stale_report_path],
             'ac5de7396037f9d7df418540c644b9072bd322709bcba2c9d50dac5b6c2fe7f5',
             'S05 original two-target stale refresh reference')
print('S05 original two-target stale refresh kept the old answer while both peers were held, then published either selected peer answer.')

multi_stale_failure_input_path = s05 / 'resolver-multi-stale-failure-inputs.json'
multi_stale_failure_report_path = s05 / 'resolver-multi-stale-failure-reference.json'
multi_stale_failure_inputs = json.loads(multi_stale_failure_input_path.read_bytes())
multi_stale_failure_report = json.loads(multi_stale_failure_report_path.read_bytes())
validate_multi_stale_failure_reference(multi_stale_failure_report, multi_stale_failure_inputs)
verify_group(ROOT, [multi_stale_failure_input_path, multi_stale_failure_report_path],
             '2564a098644e5adec4447b48e5ddb27bc01233fc3e054df957a0df2331c405c5',
             'S05 original two-target stale early failure reference')
print('S05 original two-target early SERVFAIL returned stale TTL 10 and EDE 3, then reused it without peer work.')

multi_stale_negative_input_path = s05 / 'resolver-multi-stale-negative-inputs.json'
multi_stale_negative_report_path = s05 / 'resolver-multi-stale-negative-reference.json'
multi_stale_negative_inputs = json.loads(multi_stale_negative_input_path.read_bytes())
multi_stale_negative_report = json.loads(multi_stale_negative_report_path.read_bytes())
validate_multi_stale_negative_reference(multi_stale_negative_report, multi_stale_negative_inputs)
verify_group(ROOT, [multi_stale_negative_input_path, multi_stale_negative_report_path],
             'f78f682c90271871eeb34e78a2b25b193363acc9e1af847d3cd2ec6eb2fa2621',
             'S05 original two-target stale negative refresh reference')
print('S05 original two-target late NXDOMAIN replaced the stale A with warm NXDOMAIN and no new peer work.')

multi_stale_views_input_path = s05 / 'resolver-multi-stale-views-inputs.json'
multi_stale_views_report_path = s05 / 'resolver-multi-stale-views-reference.json'
multi_stale_views_inputs = json.loads(multi_stale_views_input_path.read_bytes())
multi_stale_views_report = json.loads(multi_stale_views_report_path.read_bytes())
validate_multi_stale_views_reference(multi_stale_views_report, multi_stale_views_inputs)
verify_group(ROOT, [multi_stale_views_input_path, multi_stale_views_report_path],
             '57205748f4b8b4171aa9661d47d5214a49797dcc34816c074984e6004f0ea2ed',
             'S05 original two-view multi-target stale refresh reference')
print('S05 original two private stale route views kept distinct prime, stale and warm answers in both orders.')

multi_stale_disconnect_input_path = s05 / 'resolver-multi-stale-disconnect-inputs.json'
multi_stale_disconnect_report_path = s05 / 'resolver-multi-stale-disconnect-reference.json'
multi_stale_disconnect_inputs = json.loads(multi_stale_disconnect_input_path.read_bytes())
multi_stale_disconnect_report = json.loads(multi_stale_disconnect_report_path.read_bytes())
validate_multi_stale_disconnect_reference(multi_stale_disconnect_report, multi_stale_disconnect_inputs)
verify_group(ROOT, [multi_stale_disconnect_input_path, multi_stale_disconnect_report_path],
             '4a0cafa6ad7ecb1bdd945c889920222948c473a5ed7198fb73264fdb5af3fbd7',
             'S05 original multi-target stale TCP disconnect reference')
print('S05 original kept multi-target stale refresh work after its sole TCP client closed and published a warm answer.')

multi_stale_joined_input_path = s05 / 'resolver-multi-stale-joined-disconnect-inputs.json'
multi_stale_joined_report_path = s05 / 'resolver-multi-stale-joined-disconnect-reference.json'
multi_stale_joined_inputs = json.loads(multi_stale_joined_input_path.read_bytes())
multi_stale_joined_report = json.loads(multi_stale_joined_report_path.read_bytes())
validate_multi_stale_joined_disconnect_reference(multi_stale_joined_report, multi_stale_joined_inputs)
verify_group(ROOT, [multi_stale_joined_input_path, multi_stale_joined_report_path],
             '487e205d0ccfc63fc3bd8051023efd1e9285461fe80de90694d0e3a36cb9ca86',
             'S05 original joined caller multi-target stale disconnect reference')
print('S05 original served a joined UDP caller stale after TCP disconnect and retained refresh for a warm answer.')

multi_share_input_path = s05 / 'resolver-multi-target-sharing-inputs.json'
multi_share_report_path = s05 / 'resolver-multi-target-sharing-reference.json'
multi_share_input_bytes = multi_share_input_path.read_bytes()
multi_share_inputs = json.loads(multi_share_input_bytes)
multi_share_report = json.loads(multi_share_report_path.read_bytes())
validate_multi_target_sharing_report(multi_share_report, multi_share_inputs, multi_share_input_bytes)
verify_group(ROOT, [multi_share_input_path, multi_share_report_path],
             '2182ca74f234be7d2ef12c7091a46c8e2e8e5de141790335a4480a878ebf1841',
             'S05 original multi-target client sharing reference')
print('S05 same-address clients shared one two-peer worker; different private client addresses kept two workers. Different-address warm state was not captured.')

mixed_case_inputs = (s05 / 'resolver-mixed-case-inputs.json').read_bytes()
validate_multi_target_sharing_report(json.loads((s05 / 'resolver-mixed-case-reference.json').read_bytes()),
                                    json.loads(mixed_case_inputs), mixed_case_inputs)

trial_reference = [s05 / f'forwarder-trials-reference-{part}.json' for part in ('a', 'b')]
validate_forwarder_trial_reference(*(json.loads(path.read_bytes()) for path in trial_reference))
verify_group(ROOT, [s05 / 'resolver-mixed-case-inputs.json', s05 / 'resolver-mixed-case-reference.json', *trial_reference],
             '593c931f42692b52195afcac4705cd87503f0e30a1a34bc921d46005305402d7', 'S05 mixed-case, cache pressure and scoped backoff references')
verify_group(ROOT, [s05 / 'forwarder-trials-1847d55.json', s05 / 'forwarder-trials-1847d55-same-binary.json', s05 / 'forwarder-trials-f81a7e3-same-binary.json'],
             '4f8a73d39cef561370839e92797bc80f56621ae002d50b82d1d68675602acb03', 'S05 baseline and same-binary forwarder trials')

multi_edns_input_path = s05 / 'resolver-multi-target-edns-sharing-inputs.json'
multi_edns_report_path = s05 / 'resolver-multi-target-edns-sharing-reference.json'
multi_edns_input_bytes = multi_edns_input_path.read_bytes()
multi_edns_inputs = json.loads(multi_edns_input_bytes)
multi_edns_report = json.loads(multi_edns_report_path.read_bytes())
validate_multi_target_edns_sharing_reference(multi_edns_report, multi_edns_inputs, multi_edns_input_bytes)
verify_group(ROOT, [multi_edns_input_path, multi_edns_report_path],
             '8aabc2c6aafc779c441eff4196e944ac06c803934d65d92bf481c8b6fe11662f',
             'S05 original multi-target mixed EDNS payload sharing reference')
print('S05 original shared one two-peer worker across 1232- and 1400-byte client EDNS payloads.')

multi_option_input_path = s05 / 'resolver-multi-target-option-sharing-inputs.json'
multi_option_report_path = s05 / 'resolver-multi-target-option-sharing-reference.json'
multi_option_input_bytes = multi_option_input_path.read_bytes()
multi_option_inputs = json.loads(multi_option_input_bytes)
multi_option_report = json.loads(multi_option_report_path.read_bytes())
validate_multi_target_option_sharing_reference(multi_option_report, multi_option_inputs, multi_option_input_bytes)
verify_group(ROOT, [multi_option_input_path, multi_option_report_path],
             'd6cd251509d66fe2215ac2b7109e1a533330e192e587f7ede98938ce4c65714a',
             'S05 original multi-target distinct EDNS option sharing reference')
print('S05 original shared one worker across different unknown EDNS options and stripped those options upstream.')
multi_option_candidate_path = s05 / 'resolver-multi-target-option-sharing-candidate.json'
verify_group(ROOT, [multi_option_candidate_path], 'f4b5ac2e013fa2d46840a33851b011efe9a0e93059daa0f0ae753c21cc74a599',
             'S05 historical multi-target distinct EDNS option sharing regression')
for revision, digest, current in (
        ('502ece5a', 'c7d30905642b68d61e1146fcb18dc3f3ec215cf28bde68de67606f207b3d59bf', False),
        ('current-0901609b', '0846a9fa31dc637c101703124931383e52d9b185c9f8b543897fa2be11adfd6b', False),
        ('current-a6c4c725', '2a494282387a2dc053b128baac00a9fdfb670ca9959729784c612020794e9e45', False),
        ('current-458cdc94', 'af7e23ead8ac306994a0ae102e5e73038fe41cefc4ba3165af85cf4b04629dab', False),
        ('current-47a34919', '4a7ada37dbe7e15038ecb1957a3b7a2fc6115a8be444f9cfab91266094eb7d99', False),
        ('current-09b11c12', '594b3b5ae4ffd6b9b29e79a33dd17dae1d704eec6d7b7bdd4b3db1184a883366', False),
        ('current-beb8f437', '89cd29f7436adb247b21b34c6a378f6dd48f80e6bdb249a22db314c661703fb4', False),
        ('current-bf58869f', '3fc6d659958ef2a89ad10455563a1c080571b77e4e490a578d4868af706ee4f9', False),
        ('current-c354f47f', 'ee67c5939c66744fcd252d24df65edbca2b236b2d9df12c91a19422ee58a62ae', False),
        ('current-df0cf46b', '377af0a8c91c5ee6917cefe6a040a618bd07fe34d2cea579537f07a5258f4d5c', False),
        ('current-bc8be5d9', '54350ffef081c6de19cd8eb589f5995709e802ef8f57a4632e49417d94116459', False),
        ('current-bb7b3d53', '56d953e6dceb49e6e3fb4f23cf12723ae3b809d78b9fb7ca44b18afbdbe87282', False),
        ('current-83de0832', '8500799f75c57c3da3f8ac0cd2243d7d71d09d9502cac3e19a45cde8f9cf241c', False),
        ('current-b142287c', 'eb24200cbbbe9278568808e0471948ddf5b155b9af9d51dec64803b1d89dc854', True)):
    multi_option_candidate_path = s05 / f'resolver-multi-target-option-sharing-candidate-{revision}.json'
    verify_group(ROOT, [multi_option_candidate_path], digest,
                 f'S05 multi-target distinct EDNS option sharing regression at {revision}')
    multi_option_candidate = json.loads(multi_option_candidate_path.read_bytes())
    require(multi_option_candidate['schema'] == 'technitiumdns-rs.s05-sharing-option-candidate.v1'
            and multi_option_candidate['case_id'] == multi_option_inputs['case_id']
            and multi_option_candidate['route_case_id'] == multi_option_inputs['route_case_id']
            and multi_option_candidate['scenario'] == multi_option_inputs['scenario']
            and multi_option_candidate['result'] == 'passed'
            and multi_option_candidate['toolchain'] == 'Rust 1.99.1'
            and multi_option_candidate['command'] == (
                'cargo +1.99.1 test --locked --offline -p tdnsd --test forwarding_config '
                's05_sharing_001_multi_target_daemon_keeps_distinct_edns_options_separate '
                '-- --exact --test-threads=1')
            and multi_option_candidate['reference_input_sha256'] == hashlib.sha256(multi_option_input_bytes).hexdigest()
            and multi_option_candidate['reference_report_sha256'] == hashlib.sha256(multi_option_report_path.read_bytes()).hexdigest()
            and multi_option_candidate['observed_candidate_contract'] == {
                'client_unknown_options': [[65001, '01'], [65002, '02']],
                'queries_per_peer': 2,
                'upstream_options_preserved': True,
                'first_client': {'rcode': 'SERVFAIL', 'ede_code': 0},
                'second_client': {'id_offset': 1, 'rcode': 'NOERROR', 'answer': '192.0.2.62'},
                'additional_peer_queries_after_release': 0,
            }, 'S05 candidate EDNS option sharing regression differs')
    validate_runtime_source(multi_option_candidate['runtime_source'], ROOT,
                            multi_option_candidate['source_commit'], require_current=current)
print('S05 Rust candidate kept distinct EDNS options and answers on separate multi-target workers.')

doh_input_path = s05 / 'resolver-doh-forwarding-inputs.json'
doh_report_path = s05 / 'resolver-doh-forwarding-reference.json'
doh_inputs = json.loads(doh_input_path.read_bytes())
doh_report = json.loads(doh_report_path.read_bytes())
validate_doh_forwarding_report(doh_report, doh_inputs)
verify_group(ROOT, [doh_input_path, doh_report_path],
             '18472f3433d45d5d779867d3e7c5e80da3f4fbf926e6c644a9deca3c0b13a6a0',
             'S05 original outbound DoH version, certificate-name and Age reference')
print('S05 original outbound HTTPS selected HTTP/2 or HTTP/1.1, accepted DNS under text/plain, followed a redirect and ignored Age 30 and 70 on a TTL-60 answer.')

doh_hostname_input_path = s05 / 'resolver-doh-hostname-inputs.json'
doh_hostname_report_path = s05 / 'resolver-doh-hostname-reference.json'
doh_hostname_input_bytes = doh_hostname_input_path.read_bytes()
doh_hostname_inputs = json.loads(doh_hostname_input_bytes)
doh_hostname_report = json.loads(doh_hostname_report_path.read_bytes())
validate_doh_hostname_report(doh_hostname_report, doh_hostname_inputs, doh_hostname_input_bytes)
verify_group(ROOT, [doh_hostname_input_path, doh_hostname_report_path],
             '9cb35a475dc422c442cd77d756c1d93c6d80c3ae4398189f9c33766dda73e377',
             'S05 original loopback DoH hostname-only reference')
print('S05 original resolved localhost without an explicit DoH bootstrap IP, made one authenticated HTTP/2 peer request and served a warm answer.')

dot_input_path = s05 / 'resolver-dot-forwarding-inputs.json'
dot_report_path = s05 / 'resolver-dot-forwarding-reference.json'
dot_inputs = json.loads(dot_input_path.read_bytes())
dot_report = json.loads(dot_report_path.read_bytes())
validate_dot_forwarding_report(dot_report, dot_inputs)
verify_group(ROOT, [dot_input_path, dot_report_path],
             'd7d50e1e0557e8abb47832e55dcb362d0a8fd3917a1144e3b34bee57701e5399',
             'S05 original outbound DoT certificate-name reference')
print('S05 original outbound DoT selected one TLS peer request for a valid name, but zero DNS requests and EDE 0 and 13 for a wrong certificate name.')

dot_sni_report_path = s05 / 'resolver-dot-sni-reference.json'
dot_sni_report = json.loads(dot_sni_report_path.read_bytes())
validate_dot_sni_report(dot_sni_report, dot_inputs)
verify_group(ROOT, [dot_input_path, dot_sni_report_path],
             '92d80345855c9af37df15769e3defd57daf595a6abd05e2187ea8aef9e8213f6',
             'S05 original outbound DoT ClientHello SNI reference')
print('S05 original outbound DoT sent the configured TLS name in each ClientHello; five SNI controls were rejected.')

pq_dual_path = s05 / 'pq-dnssec-dual-chain-63f278f.json'
pq_dual_bytes = pq_dual_path.read_bytes()
if hashlib.sha256(pq_dual_bytes).hexdigest() != '525983294632cd02277d33d1db5f901e742318ebe0c0659e888d6911e2ec2785':
    raise ValueError('S05 dual classical/ML-DSA-44 candidate summary changed')
pq_dual = json.loads(pq_dual_bytes)
if (pq_dual['case'] != 'S05-PQ-DNSSEC-001'
        or pq_dual['source_commit'] != '63f278fdaea3a10b371564a17facf620a2fff121'
        or subprocess.run(['git', 'merge-base', '--is-ancestor', pq_dual['source_commit'], 'HEAD'],
                          cwd=ROOT, check=False).returncode != 0
        or len(pq_dual['cases']) != 32):
    raise ValueError('S05 dual-chain source or case count changed')
dual_expectations = {
    'dnssec_dual_valid': (0, True),
    'dnssec_dual_classical_leaf_bad': (0, True),
    'dnssec_dual_pq_leaf_bad': (0, True),
    'dnssec_dual_both_leaf_bad': (2, False),
    'dnssec_dual_pq_only_valid': (0, True),
    'dnssec_dual_pq_only_bad_dnskey': (2, False),
}
dual_rows = {row['workload']: row for row in pq_dual['cases']
             if row['workload'].startswith('dnssec_dual_')}
if dual_rows.keys() != dual_expectations.keys():
    raise ValueError('S05 dual-chain workload membership changed')
for workload, (rcode, ad) in dual_expectations.items():
    checked, cd = dual_rows[workload]['observations']
    if (checked['cd'] is not False or checked['rcode'] != rcode
            or checked['ad'] is not ad or checked['peer_queries'] != 10
            or cd['cd'] is not True or cd['rcode'] != 0 or cd['peer_queries'] != 10
            or (ad and checked['answer_types'] != [1, 46, 46])
            or (not ad and not any(error['code'] == 6 for error in checked['ede']))):
        raise ValueError(f'S05 dual-chain disposition changed: {workload}')
print('S05 dual classical/ML-DSA-44 candidate summary retains 32 workloads and six dual-chain dispositions.')

pq_current_path = s05 / 'pq-dnssec-current-66f2fb9.json'
pq_current_bytes = pq_current_path.read_bytes()
if hashlib.sha256(pq_current_bytes).hexdigest() != '30243d3e05deb4a2d6221d4c804303a29bc71d0626205caec798f43ca34df9f6':
    raise ValueError('S05 current DNSSEC algorithm summary changed')
pq_current = json.loads(pq_current_bytes)
if (pq_current['case'] != 'S05-PQ-DNSSEC-001'
        or pq_current['source_commit'] != '66f2fb9a577a15c495036b3676cab1726889f2bf'
        or subprocess.run(['git', 'merge-base', '--is-ancestor', pq_current['source_commit'], 'HEAD'],
                          cwd=ROOT, check=False).returncode != 0
        or subprocess.check_output(['git', 'rev-parse', f"{pq_current['source_commit']}:crates"],
                                   cwd=ROOT, text=True).strip()
        != '62f5504c556c683f20b8e859657a34996bfdd47d'
        or pq_current['cases'] != pq_dual['cases']):
    raise ValueError('S05 current DNSSEC algorithm outcomes or source changed')
print('S05 historical DNSSEC route rerun retained all 32 earlier typed outcomes, including ML-DSA-44 dual chains.')
pq_mtl_summary = verify_algorithm_record(s05 / 'pq-dnssec-mtl-e55fb8f.json',
    'f27fb16ed352a7105313432397e2635e4fa26ad7177c5ce7708ba53bebc32b99',
    'e55fb8fae8ef9e2f49adfa59f2a50b4f8d065545', require_current=False)
pq_mtl_previous = verify_algorithm_record(s05 / 'pq-dnssec-mtl-edd819d.json',
    '694b046604a95ebd707fc7161548f48e1a44c9605a9e175afa4e278f7b08912d',
    'edd819dc716d5d7f496744fa6ce6dd732bf5cac6', require_current=False)
pq_mtl_policy_source = verify_algorithm_record(s05 / 'pq-dnssec-mtl-497990e.json',
    'cf6384ab694d136cce542cafc98d2fef1f01369d485022f7c475829c31ab6262',
    '497990e9132e636b27b4ada4f81919611168bb76', require_current=False)
pq_mtl_previous_runtime = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-a869b00.json',
    '8fe558c06649fda1835c75b7bb631da941f568c68dbb8989c7f6b37dc6746752',
    'a869b00c22282860b25243a932e0fb28a54dc47a', require_current=False)
pq_mtl_retry = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-4dfe4c3.json',
    '84c0b9b72f5be7db74e0bbb85e71e830f0dc4f990419ab7befc94d1599bead04',
    '4dfe4c3c3658d93c29a9956b66d0af8d518e782b', require_current=False)
pq_mtl_ede = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-baad7c8.json',
    'd0200cd881760732ce01639400bc51dab6a2afaa4ca8972dc77a396e263dd00d',
    'baad7c87a603b45c7318b3439f49068271b13645', require_current=False)
pq_previous_peer = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-9f3b9e2.json',
    'e74ecd463b8c8f77158aa3b839a5c4c291f45705bbd38d69646ecf695995714b',
    '9f3b9e2c08d2d25170bf9dabfc80b93dece90994', require_current=False)
pq_ipv6_peer = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-b8f2a51.json',
    '2c6d9b54bb15d293f4a46aa67a6f3a13721a39413f884cae8e8da6e58da23cfa',
    'b8f2a51864ac46bcae5afdfa824e31b41ce3e58e', require_current=False)
mtl_forks = s05 / 'pq-dnssec-mtl-forks-5dc1b6f.json'
verify_group(ROOT, [mtl_forks], '3895fb0815fe701f847cd0e41a16c0a6b8f254be0c52472b80237b699b264c3f',
             'S05 live VeriSign algorithm-19 forks')
verify_mtl_forks(json.loads(mtl_forks.read_bytes()), require_current=False)
for revision, expected_digest in [
        ('72ac421', 'ce556e1929db42751210dd8f1f74d49e4aa0dc3e63c044227dd149d43cdaa783'),
        (archived_s05_short, 'af8b44ec1d6dccfe78e9091f4c399bfbdbe626cfdcc57fbb95c63bc41327cdc7')]:
    path = s05 / f'pq-dnssec-mtl-forks-{revision}.json'
    verify_group(ROOT, [path], expected_digest, 'S05 algorithm-19 downstream responses')
    verify_mtl_forks(json.loads(path.read_bytes()), compact=True, require_current=False)

mtl_forks_current_path = s05 / 'pq-dnssec-mtl-forks-f79c439.json'
verify_group(ROOT, [mtl_forks_current_path],
             '04f40633dcbf36e5dc17bde1c69d236cf2acaa710c3cf2727b52fde37874cd99',
             'S05 historical-source VeriSign MTL fork interoperability')
verify_mtl_forks(json.loads(mtl_forks_current_path.read_bytes()), compact=True, require_current=False)
print('S05 historical-source algorithm-19 MTL-NSD and MTL-Unbound replay passed 12 trials, 60 direct and 24 downstream replies.')

mtl_forks_current_path = s05 / 'pq-dnssec-mtl-forks-295f8ad.json'
verify_group(ROOT, [mtl_forks_current_path],
             'dc270d85bad518e506af39af1f619d10a69d516166afc24fef6a7f121de83250',
             'S05 historical-source VeriSign MTL fork interoperability')
verify_mtl_forks(json.loads(mtl_forks_current_path.read_bytes()), compact=True, require_current=False)
print('S05 historical-source algorithm-19 MTL-NSD and MTL-Unbound replay passed 12 trials, 60 direct and 24 downstream replies.')

mtl_forks_current_path = s05 / 'pq-dnssec-mtl-forks-a3d859a.json'
verify_group(ROOT, [mtl_forks_current_path],
             'd00117dbd54f05824aa282ef730fd0107c578d75060e26fbef2f5d536959bc4b',
             'S05 historical-source VeriSign MTL fork interoperability')
verify_mtl_forks(json.loads(mtl_forks_current_path.read_bytes()), compact=True, require_current=False)
print('S05 historical-source algorithm-19 MTL-NSD and MTL-Unbound replay passed 12 trials, 60 direct and 24 downstream replies.')

for revision, digest, current in (
        ('f81a7e3', 'a3205095a6b3edadf2eb0838f5e4b40454ea1d28b48f764444daf20f7f46327b', False),
        ('68700e9', '58b58eff1a0284067b7c7ea43ee1eba0e2f7a009dd008e07cbf2af6254702e80', False),
        ('06127c1', '7636f8f1b5861dcd27bc94310dec727eb4a67851481b4d095662f19e836ed6d3', False),
        ('608c18b', '3f78509a6e6731c920c6194fc5a72feaad267dc038e7be3710d984789386c5e7', False),
        ('d91aae8', '28ddb7e3152d6e07fbf960c5af01b5b8e38f8c20ca8382eeeeb7cf0aa442502b', False),
        ('a7330b6', '7254df894a3a7152c6e5c27e25c62775fc434e0903ac21725f88f72bd695f73f', False),
        ('48af38e', 'ff875da6d0cd0be62fbb528456f47b56aa3a8c7ae87a39044bf969ed33b51dbf', False),
        ('0ffdc97', '024b61baecc81b1e38a6f1a354bb595bc2229766fcc27aee43605d18a358445b', False),
        ('c1ee97d', '85e6252b809399592ae06532b6f10a387ecf6b83c317cbdc611851f70f6fb989', False),
        ('bc8be5d', '6b357e2320972b37bb742c0b760351e0fda8bac88efb4b3aba27bc0d8cd23dbf', False),
        ('6e772bd', 'a8370a8606181dcbbf5b44030aed05c889891e0f22365516988011180c749485', False),
        ('97b09ef', '9446de43c8040e592d5cf76a7fc9e5124efc07483d0a295c66e918fdea965af4', False),
        ('83de083', '8b4942651ea0999b089c470be239af7c4c404a5fbfed69fbfdb80f3c3a12cbba', False),
        ('b142287', 'a9bef5976d0ad3f3b0de00e8c2c8077011b0f855a482567db805153c2a54f86f', True)):
    mtl_forks_current_path = s05 / f'pq-dnssec-mtl-forks-{revision}.json'
    verify_group(ROOT, [mtl_forks_current_path],
                 digest,
                 'S05 source-bound VeriSign MTL fork interoperability')
    verify_mtl_forks(json.loads(mtl_forks_current_path.read_bytes()), compact=True, require_current=current)
    print('S05 source-bound algorithm-19 MTL-NSD and MTL-Unbound replay passed 12 trials, 60 direct and 24 downstream replies.')

rollover_paths = [s05 / 'pq-dnssec-mtl-rollover-7e1a6c7.json',
                  s05 / f'pq-dnssec-mtl-rollover-{archived_s05_short}.json']
verify_group(ROOT, rollover_paths, 'd9f4852dd4067b9ac37d3304d4796cb5fef73508f25be62ddba1e1bd73fa2a52',
             'S05 algorithm-19 ZSK rollover before and after the signed-child fix')
before, after = [json.loads(path.read_bytes()) for path in rollover_paths]
verify_rollover(before, baseline=True)
verify_rollover(after, require_current=False)
if (before['fixtures'] != after['fixtures'] or before['forks'] != after['forks']
        or before['tools_tree'] != after['tools_tree']
        or any(before['binaries'][role] != after['binaries'][role] for role in ('nsd', 'unbound'))
        or before['binaries']['daemon'] == after['binaries']['daemon']):
    raise ValueError('rollover comparison did not isolate the Rust runtime change')
print('S05 ZSK rollover reproduced the signed-child denial failure and verified the corrected five phases twice.')
print('S05 MTL-NSD and resolver comparison passed 12 trials, 60 direct and 24 downstream client outcomes.')

mtl_rollover_current_path = s05 / 'pq-dnssec-mtl-rollover-64939a4.json'
verify_group(ROOT, [mtl_rollover_current_path],
             '0c3b8104360671b69e8ef561ce554dc0635f5a86bdcc29dfb5d85bfe3e74f642',
             'S05 historical-source algorithm-19 ZSK rollover')
mtl_rollover_current = json.loads(mtl_rollover_current_path.read_bytes())
verify_rollover(mtl_rollover_current, require_current=False)
print('S05 historical-source algorithm-19 ZSK rollover replay verified both isolated five-phase runs.')

mtl_rollover_current_path = s05 / 'pq-dnssec-mtl-rollover-295f8ad.json'
verify_group(ROOT, [mtl_rollover_current_path],
             '6a05d2afc475d55df676271b98fd49c8a243b488fea3ad967ab5ce1de4fe4564',
             'S05 historical-source algorithm-19 ZSK rollover')
mtl_rollover_current = json.loads(mtl_rollover_current_path.read_bytes())
verify_rollover(mtl_rollover_current, require_current=False)
print('S05 historical-source algorithm-19 ZSK rollover replay verified both isolated five-phase runs.')

mtl_rollover_current_path = s05 / 'pq-dnssec-mtl-rollover-a3d859a.json'
verify_group(ROOT, [mtl_rollover_current_path],
             '6c35a3bf81d441347038bdd3bc09a64dbc3f560f9a52f67b1ff02d7f4e9892b9',
             'S05 historical-source algorithm-19 ZSK rollover')
mtl_rollover_current = json.loads(mtl_rollover_current_path.read_bytes())
verify_rollover(mtl_rollover_current, require_current=False)
print('S05 historical-source algorithm-19 ZSK rollover replay verified both isolated five-phase runs.')

for revision, digest, current in (
        ('f81a7e3', '338736abf543b1709adc1d155881cef6ada9c76e6a5f06e3d2fb55cc9d510595', False),
        ('68700e9', '7ca3b210e5564ef0e3510feab27311dc246b416b1b4a3d1a36d9cbe9a93ce890', False),
        ('06127c1', '9b227470a84041b2037bfa003d3cecadfcdc3d25c58741d9768ca5a67c1f4af4', False),
        ('608c18b', '295083da7e40fc57ac48dd5e338b58f5151ec6bb860513c22e75e5614fd70e34', False),
        ('d91aae8', '7f8478b669b7e147e8f28655c8af9b4c43f6e2f2cca3c57fc6cb96dc23826166', False),
        ('a7330b6', '2bbc3b548f4d734edd4fb9a21d861cc340378507e0a15cebde14e1ad6d0d0cd1', False),
        ('0ffdc97', '637ddb3c7a4bbb2d87c6e573cafa75d6a5cd85144aa47be9b2639da95fb41075', False),
        ('c1ee97d', '95ad465e990e7e502d0709eb64654250f43dbd8c9df0a20e27fd8851723b53cf', False),
        ('bc8be5d', '1724f8674058c5e865ef92575028e766049c5b5e244f95481e901e879ba262eb', False),
        ('6e772bd', 'a07c991daafd0c1a77f9e20ca95ef15a814f0e9f97423dea7fb1297797105e17', False),
        ('97b09ef', '4fcb65c8a198c4c3fc4cd46d994e5c3c3dcb621b3a0c8019f2e646794da05ec0', False),
        ('83de083', 'd7d294fe171a32638670870522057ee87459e81db6d81f5550bb46a19eed744e', False),
        ('b142287', '2c58be718159f01d9ba4ddf829c277f496c2b3facf44cc9698c288649e47f9ee', True)):
    mtl_rollover_current_path = s05 / f'pq-dnssec-mtl-rollover-{revision}.json'
    verify_group(ROOT, [mtl_rollover_current_path],
                 digest,
                 'S05 source-bound algorithm-19 ZSK rollover')
    mtl_rollover_current = json.loads(mtl_rollover_current_path.read_bytes())
    verify_rollover(mtl_rollover_current, require_current=current)
    print('S05 source-bound algorithm-19 ZSK rollover replay verified both isolated five-phase runs.')

mtl_dot_path = s05 / 'pq-dnssec-mtl-dot-50d220c.json'
verify_group(ROOT, [mtl_dot_path], '9d15c33e0ddb4e329cde44b0ef7d8c6ab01cd2fd2e293e549616f5c78e801e3e',
             'S05 native MTL-NSD DoT with ECS and parent DS controls')
mtl_dot = json.loads(mtl_dot_path.read_bytes())
verify_mtl_dot(mtl_dot, require_current=False)
print('S05 algorithm-19 DoT matched 96 client replies across stock and instrumented authorities, with 24 silent warm intervals.')

parent_change_path = s05 / 'pq-dnssec-mtl-parent-change-a1dd2c7.json'
verify_group(ROOT, [parent_change_path], '16baff6771b91f5ea1e9cb4893439c8d469276b1774edaf65b2ec684a254b5ba',
             'S05 live parent DS mismatch and recovery')
parent_change = json.loads(parent_change_path.read_bytes())
verify_parent_change(parent_change, require_current=False)
if (parent_change['daemon_sha256'] != mtl_dot['binary_sha256']['daemon']
        or parent_change['nsd_sha256'] != mtl_dot['binary_sha256']['stock']):
    raise ValueError('archived fixed and changing DS trials used different executables')
print('S05 algorithm-19 parent DS change matched 28 warm, cold and post-expiry replies through three publications.')

ksk_path = s05 / 'pq-dnssec-mtl-ksk-3851edd.json'
verify_group(ROOT, [ksk_path], 'c38503471217df4b459455e79fda02d15eb5260a21d828018de22308ad4c34c4', 'S05 algorithm-19 KSK rollover with overlap restart')
ksk = json.loads(ksk_path.read_bytes())
verify_mtl_ksk(ksk, require_current=False)
if any(ksk[k] != parent_change[k] for k in ('daemon_sha256', 'nsd_sha256', 'runtime_source')):
    raise ValueError('archived KSK rollover and DS transition builds differ')
print('S05 algorithm-19 KSK rollover verified 144 replies across six publications, including four overlap restarts.')

ksk_current_path = s05 / 'pq-dnssec-mtl-ksk-82b0d6b.json'
verify_group(ROOT, [ksk_current_path],
             'b7c8161b007d7f077e1dd921f95987b6a935101f81dc5e7e520f57895b6f7df6',
             'S05 historical-source algorithm-19 KSK rollover')
verify_mtl_ksk(json.loads(ksk_current_path.read_bytes()), require_current=False)
print('S05 historical-source algorithm-19 KSK/parent-DS transition replay verified 144 replies across four isolated trials.')

ksk_current_path = s05 / 'pq-dnssec-mtl-ksk-295f8ad.json'
verify_group(ROOT, [ksk_current_path],
             'b0e69d29a654eed2437c6a0c6d48a6156ddeda13d2f64680a4d29a5d61bcd591',
             'S05 historical-source algorithm-19 KSK rollover')
verify_mtl_ksk(json.loads(ksk_current_path.read_bytes()), require_current=False)
print('S05 historical-source algorithm-19 KSK/parent-DS transition replay verified 144 replies across four isolated trials.')

ksk_current_path = s05 / 'pq-dnssec-mtl-ksk-a3d859a.json'
verify_group(ROOT, [ksk_current_path],
             '661971ca7ac10641b77579bd052fb924ab4f5b753ce72c2034f2d6265dd41aab',
             'S05 historical-source algorithm-19 KSK rollover')
verify_mtl_ksk(json.loads(ksk_current_path.read_bytes()), require_current=False)
print('S05 historical-source algorithm-19 KSK/parent-DS transition replay verified 144 replies across four isolated trials.')

for revision, digest, current in (
        ('f81a7e3', '010c61377dae384d192ae19eb29b98599d923e4f5311689b1527edbd66b78f3d', False),
        ('68700e9', '27d2640e2478adf18f0386a39638b400d7bb3ac0382a20510e7b1e05320d5b96', False),
        ('06127c1', '78285334b08b4bdfeabfe5126d857f18a2df75820fd0a3d02cdf4f7f75499cca', False),
        ('608c18b', '0c1fad274d7be39c6107b802b53d582e6792ffe81548e936b457b8eb8277405e', False),
        ('d91aae8', '325501a1eb9d126a1ff639760123c7e89855cc90180f20929df6339954a99471', False),
        ('a7330b6', '4964939abf91beaeac7f139de623a673aa46fbe71e7c1c4334cd1a5f6fa915d0', False),
        ('0ffdc97', '14389525521faf424949e074079e410889e2820f0def76ae088ab63e4a1ee004', False),
        ('c1ee97d', '6f5ffd532877b7fab0b3961215f7c892da0b0a5923e4ef3aa74c0db0b556a2fe', False),
        ('bc8be5d', 'c0e56971bf1d994cfbe691f01e59aeff3b39a457ad58180fb4f2972338500e86', False),
        ('6e772bd', 'b36e35b77ec39af67a379b7371c860ef3e7c3e229c2c0c1a3b196701ac7fdc62', False),
        ('97b09ef', '6f66f03f5ea54e26d2348f2aa866336f030323bb8fadaec9664d50dbb0bb9e45', False),
        ('83de083', '2c300caa20d73480d209176b4b2036c1cb0424c0b568aa275b96892092c8e331', False),
        ('b142287', '55b1dce76791735b827588a7ebab34fa134797c800b942285104d8d83ed2f09e', True)):
    ksk_current_path = s05 / f'pq-dnssec-mtl-ksk-{revision}.json'
    verify_group(ROOT, [ksk_current_path],
                 digest,
                 'S05 source-bound algorithm-19 KSK rollover')
    verify_mtl_ksk(json.loads(ksk_current_path.read_bytes()), require_current=current)
    print('S05 source-bound algorithm-19 KSK/parent-DS transition replay verified 144 replies across four isolated trials.')

pdns_path = s05 / 'pq-dnssec-powerdns-authority-efa2883.json'
verify_group(ROOT, [pdns_path], 'b2122264b7d83a8ea2958d19f50ae9c6cab8b8b93f8644b1992b34e91d63036d', 'S05 PowerDNS algorithm-18 authority interoperability')
verify_powerdns_authority(json.loads(pdns_path.read_bytes()), require_current=False)
print('S05 PowerDNS signed and presigned zone service verified 90 authority and 180 resolver replies over UDP/TCP.')
pdns_current_path = s05 / 'pq-dnssec-powerdns-authority-89f5ef8.json'
verify_group(ROOT, [pdns_current_path],
             'c0041337f344663095aa800e6867118b26f7077c8820c6e30106fea32021b424',
             'S05 historical-source PowerDNS algorithm-18 authority interoperability')
verify_powerdns_authority(json.loads(pdns_current_path.read_bytes()), require_current=False)
print('S05 historical-source PowerDNS Authoritative algorithm-18 replay verified 18 trials across online and presigned zones.')

pdns_current_path = s05 / 'pq-dnssec-powerdns-authority-295f8ad.json'
verify_group(ROOT, [pdns_current_path],
             'f3d27e824b09c7409a0260949cf9c49cbdcd05f6bb524ee0ee44a152777c32ad',
             'S05 historical-source PowerDNS algorithm-18 authority interoperability')
verify_powerdns_authority(json.loads(pdns_current_path.read_bytes()), require_current=False)
print('S05 historical-source PowerDNS Authoritative algorithm-18 replay verified 18 trials across online and presigned zones.')

pdns_current_path = s05 / 'pq-dnssec-powerdns-authority-a3d859a.json'
verify_group(ROOT, [pdns_current_path],
             '26b93577935348ea549b13b434105d73af66c88488356ca794262ace8e9e5268',
             'S05 historical-source PowerDNS algorithm-18 authority interoperability')
verify_powerdns_authority(json.loads(pdns_current_path.read_bytes()), require_current=False)
print('S05 historical-source PowerDNS Authoritative algorithm-18 replay verified 18 trials across online and presigned zones.')

for revision, digest, current in (
        ('f81a7e3', '7682f91947635218d9e1f30592ef1cacd143f7d2b1079717fe74e5715173fce3', False),
        ('68700e9', '1417651be7c523a06ce085d95ae9fee0c37647aa44eb9fa7a8c29cb3862a1ff0', False),
        ('06127c1', 'b4574c779c16856696c601fd1608efe02eb32d92460872f8b0acf28531e11f7c', False),
        ('608c18b', 'e52f326d7e5e8ba5cab36f5715445a92846d1784002769cb424e9da85774e2a0', False),
        ('d91aae8', '6eef3cb95c430e99cf5a1872c600fa18f2aec0081cbfc0fcf33737bf9fac8ab3', False),
        ('a7330b6', '1426e14e19d412ff21e04d23fe749eb61d132c08d4bb2dd12e663c472f8b88fa', False),
        ('0ffdc97', '7e9024f1d67e92ff5b1e7c9025bc3fd3975bc503b65675a354398e856abb41ac', False),
        ('c1ee97d', '62422af0f256e874699836e68ffa209f40e7d61b2dd8d9c37dfe0d539c1608ee', False),
        ('bc8be5d', '308604e1558b13d4904560f0eb1387f55da615c1645ab99a7b247e8339613c05', False),
        ('6e772bd', '31ff128b37e16e1e881bb24368395832ffa8c7fb533fa33ba806d0eca85b83c6', False),
        ('97b09ef', '1a90d03afdf92a974ae5691f70250bf7f869400fefdb991aa325f83f48b4e9a2', False),
        ('83de083', 'd478ec9652c0090f8301d2a0f363cd4ee97d01a7282ae49c43b36cc14f47230e', False),
        ('b142287', 'ed1b8e0fa74a9c9ab4f173db6a61de191086e0df49425ba9aad132148c8d2183', True)):
    pdns_current_path = s05 / f'pq-dnssec-powerdns-authority-{revision}.json'
    verify_group(ROOT, [pdns_current_path],
                 digest,
                 'S05 source-bound PowerDNS algorithm-18 authority interoperability')
    verify_powerdns_authority(json.loads(pdns_current_path.read_bytes()), require_current=current)
    print('S05 source-bound PowerDNS Authoritative algorithm-18 replay verified 18 trials across online and presigned zones.')

recursor_paths = [s05 / f'pq-dnssec-powerdns-recursor-{rev}.json' for rev in ('bbbc4b1', '244aff0')]
verify_group(ROOT, recursor_paths, 'c08bedac96365318c51c031aec750f8ad9cf5b4a56c0c6cf17484f84fa4e33ff',
             'PowerDNS Recursor alias regression and resolver comparison')
verify_powerdns_recursor(json.loads(recursor_paths[0].read_bytes()), before=True)
verify_powerdns_recursor(json.loads(recursor_paths[1].read_bytes()))
for revision, expected_digest, current in [
        ('999407e', '91a633341f2ae97c9051bd2a8d2846eed23f663d765b87c0820b5ef280f4c3c5', False),
        ('f8a8459', '6a483fe3bcc64d31931459a66d2b1c5f261a5dc7106c73d71f09bcd9c473dbe7', False),
        ('295f8ad', 'bf6da794dfca725fd6a2ed5a7794d073fee5fca6fbcb1626c8e933125054531b', False),
        ('a3d859a', 'cc32fc2d3c2ca86bebaebd03e16e5c3d724d6a6650fc3ef37907bfa70714e613', False),
        ('f81a7e3', 'f00bab9c989b3e0877db07451252976bcf3df0f80a2b76bb19d4ca7a6d5e1e13', False),
        ('68700e9', '50f177646e62cc76ea6deb6036b40708dbfb99e70d65380ec54d79aa8ff878d2', False),
        ('06127c1', '0352cd461d560fa5aa7c381e8dc5edb82298eff80dd4970a7b2f0206c14b27f6', False),
        ('608c18b', '5ce916a35ba556e37a2ea06331510a7288110d97b56230bfbd405aaa7947f1ee', False),
        ('d91aae8', '9d04c3c183f76ee0a313b814462c3da1af095736d48486493a51aebac986e541', False),
        ('a7330b6', '903e023113474617da9719d4062171963621197eb006b36f789f94fb1f920583', False),
        ('0ffdc97', 'dd3935760201e09525fe551def492b2b7a6b0d63f8b3bd86d6ce1e605268796e', False),
        ('c1ee97d', '1b23902523076043f98a8c45e3bb8039691b0632642b9033268f7d0191dd5b60', False),
        ('bc8be5d', 'dd29eedb9ab0639817431bcaba7a94a86089e93f65a0a34c094c6809e1542582', False),
        ('6e772bd', '24b923c2309fc789377a2a0650db85bd5bc2bd5ab1cada0f54ae2bfda79b7ad2', False),
        ('97b09ef', '9bffe939d35316c93932e4c309480e41bb4a36606a4e3ab9844f2b356327d942', False),
        ('83de083', '38177d7f4676a625bc37df08198abda91420f37a72cc77a6af6196d6f7dc723c', False),
        ('b142287', '9cdd04da29da62aa48f8e57960dfa79a95c6aa6822d69c76320126032592cdb9', True)]:
    recursor_path = s05 / f'pq-dnssec-powerdns-recursor-{revision}.json'
    verify_group(ROOT, [recursor_path], expected_digest,
                 f'S05 PowerDNS Recursor and Rust algorithm-18 comparison at {revision}')
    recursor_record = json.loads(recursor_path.read_bytes())
    verify_powerdns_recursor(recursor_record, require_current=current)
    pairs = recursor_record['pairs']
    replies = sum(len(trial['rows']) for pair in pairs for trial in pair)
    print(f'S05 PowerDNS Recursor and both Rust views at {revision} verified '
          f'{replies} replies across {len(pairs)} paired scenarios.')

for revision, expected_digest, current in [
        ('4b36462', '206aaabf71f6d4580f4f397d376de3343894640d77df3f0b59a7297b2320cf3c', False),
        ('72ac421', 'd7acd8cb7edbde5612a806540eeb079106d7987b1ea66e74b6604f4cdc8245cd', False),
        (archived_s05_short, '3709e111b3d0d46f340f1d8c4d3c4578eb52b4068a7366cccc364584f3f6da98', False),
        ('c579eb8', 'c9eb01b9682c6eda7aee26ea9ddf0c7652a6313c19cd249e08ea400a946bbcee', False),
        ('295f8ad', 'e256a337411d608893fc8314772e8bfa5813b79292b7433e676b7d800f42b492', False),
        ('a3d859a', 'a3927ec0116d0a23a1b09da4ed7e2b77d64c23976fa1b9dfa7609193cff54e40', False),
        ('f81a7e3', '2424b1c04b4447d8e69be1103a3d220251d36f7620c5b69f60f0098bd7944146', False),
        ('68700e9', '12668d6ce67657514c25e85edceb15ae33c7d4e22167c528cfe7284d2a8dca93', False),
        ('06127c1', '73fba99486af1a4c5849e63b9d614e0a4d7b18c7aceab804fe929ab298a4befe', False),
        ('608c18b', 'fba8937004052d48ac0584bd7f4ce99a72a040ff594054cd0380e13032abfcd1', False),
        ('d91aae8', 'ac90cb7cac46b4d6d8c28c12f541ea382e1eb9b187d8a0fd3b9c7fe167442054', False),
        ('a7330b6', '3ff0cc2e594508a33cc3d438fe8e96732deee53260cafd4d96a5d7c1ee926828', False),
        ('0ffdc97', 'a46a9820dc2b91f4950c845eb4102a2258658c763755a1abb07b2756929dde04', False),
        ('c1ee97d', 'd7911387af2aaec3771c1858f5d01a9100866bc7123d96551ef675201e4f7495', False),
        ('bc8be5d', 'a5578f4813fa4811eadfff12521a2244e7964da2379a4967fd20d5c035aa9e1d', False),
        ('6e772bd', '2f50c746e358a02b1483ac781eff928a527d095c6f381c7cb2d96631cabfced5', False),
        ('97b09ef', '92edc72d93573c0974311203ac1b2a643c6fe5550cd241fece791216c192ba51', False),
        ('83de083', 'f38efc17ab784cbd294965ca319d790c7566bf1ddf3c39277297ff2f87578a17', False),
        ('b142287', '0f35828b8cb87d125fd7e45402659134d60bed3921cab2559ed3d80e9a3c78b4', True)]:
    bind_paths = [s05 / f'pq-dnssec-bind-{route}-{revision}.json' for route in ('ipv6', 'iterative')]
    verify_group(ROOT, bind_paths, expected_digest,
                 'S05 BIND encrypted IPv6 and iterative reruns')
    bind_ipv6, bind_iterative = [json.loads(p.read_bytes()) for p in bind_paths]
    verify_bind_ipv6(bind_ipv6, require_current=current)
    bind_previous = json.loads((s05 / bind_iterative['matching_trials_from']).read_bytes())
    if (any(bind_iterative[k] != bind_ipv6[k] for k in ('daemon_sha256', 'named_sha256', 'source_commit'))
            or bind_iterative['fixture_sha256'] != bind_previous['fixture_sha256']
            or bind_iterative['cargo_lock_sha256'] != hashlib.sha256(subprocess.check_output(
                ['git', 'show', f"{bind_iterative['source_commit']}:Cargo.lock"], cwd=ROOT)).hexdigest()
            or bind_iterative['trials_sha256'] != hashlib.sha256(json.dumps(
                bind_previous['trials'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()):
        raise ValueError('BIND iterative repetition differs from the original schedule or build pair')
    for row in bind_previous['trials']:
        for run in ('first', 'repeat'):
            verify_bind_iterative_trial(row[run])
print('S05 BIND IPv6 DoT and DoH passed 64 trials. The 14 iterative trials reproduced the earlier outcomes.')

bind_ecs_paths = [s05 / f'pq-dnssec-bind-family-{family}-09e2f5f.json' for family in (0, 4, 6)]
bind_ecs_paths += [s05 / f'pq-dnssec-bind-views-{family}-415bd15.json' for family in (4, 6)]
verify_group(ROOT, bind_ecs_paths, 'bbb5498818cc0cde4b892297ba5be78e718e20af63fb420c8045bcbba66714f8',
             'S05 BIND signed ECS and shared policy views')
bind_ecs = [json.loads(path.read_bytes()) for path in bind_ecs_paths]
verify_ecs_matrix(bind_ecs[0], bind_ecs[1:3], bind_ecs[3:], json.loads((s05 / 'pq-dnssec-bind-ipv6-23bea84.json').read_bytes()), require_current=False)
print('S05 BIND matched 384 single-view replies and 192 shared-view reads for algorithm 18 over IPv6 DoT and DoH.')

bind_cache_path = s05 / 'resolver-bind-ecs-cache-7ea55cb.json'
verify_group(ROOT, [bind_cache_path], 'ae01dce4723ed28a80f840d6083c33ae8a498b1b62d01be8b7c77bdca69cd67f',
             'S05 BIND ECS cache entry selection across policy views')
verify_bind_ecs_cache(json.loads(bind_cache_path.read_bytes()), require_current=False)
print('S05 BIND cache observer verified route-local selection for 192 signed ECS lookups.')

bind_ksk_path = s05 / 'pq-dnssec-bind-ksk-cb3c5cc.json'
verify_group(ROOT, [bind_ksk_path], '63e78388c8d8ba530efdbbc5cb191d589a4fe8eeb4d9c17009e881f77300a9ff',
             'S05 BIND ML-DSA-44 KSK rollover')
verify_bind_ksk(json.loads(bind_ksk_path.read_bytes()))
print('S05 BIND ML-DSA-44 KSK rollover verified overlap, retirement, failure expiry and repair in two daemon runs.')

bind_ksk_encrypted_path = s05 / 'pq-dnssec-bind-ksk-encrypted-5fe8c5f.json'
verify_group(ROOT, [bind_ksk_encrypted_path], '5bd8fc1b83ad9442b58d664f04ff169bc9b59d91fc0a9f8f0f148c4f016a09e5',
             'S05 BIND encrypted ML-DSA-44 rollover and signed denial')
verify_bind_ksk(json.loads(bind_ksk_encrypted_path.read_bytes()))
print('S05 BIND encrypted KSK rollover verified positive and signed denial replies over DoT and HTTP/2 DoH.')

bind_ksk_nsec3_path = s05 / 'pq-dnssec-bind-ksk-nsec3-0ead5a3.json'
verify_group(ROOT, [bind_ksk_nsec3_path], '145070dfd2e95a21a4f9728a3fff1cf6fbd9bc30d33cb7bf6c97d7c7b3da5810',
             'S05 BIND NSEC3 during encrypted ML-DSA-44 rollover')
verify_bind_ksk(json.loads(bind_ksk_nsec3_path.read_bytes()))
print('S05 BIND NSEC3 rollover verified 180 positive, denial and failure replies over DoT and HTTP/2 DoH.')

bind_ksk_views_path = s05 / 'pq-dnssec-bind-ksk-views-921e83b.json'
verify_group(ROOT, [bind_ksk_views_path], 'b01eb360f2bd43ced4ae2820d028063f666b3e7ac781b5c2a8c24df16d79e3df',
             'S05 BIND encrypted ML-DSA-44 rollover across ordinary and strict views')
verify_bind_ksk(json.loads(bind_ksk_views_path.read_bytes()))
print('S05 BIND mixed-view rollover verified 360 replies and isolated cold peer work in both priming orders.')

bind_ksk_reuse_path = s05 / 'pq-dnssec-bind-ksk-reuse-881e73b.json'
verify_group(ROOT, [bind_ksk_reuse_path], '4dd1560452e1a552ffdd253616ec1b1aea4d39aeaef45be6ae2ef3aa077394da',
             'S05 BIND NSEC3 rollover with response-local DNSKEY reuse')
verify_bind_ksk(json.loads(bind_ksk_reuse_path.read_bytes()))
print('S05 BIND authenticated-DNSKEY reuse replay verified 360 replies through mixed-view rollover.')

cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-0ead5a3-{run}.json' for run in ('a', 'b')]
verify_group(ROOT, cross_zone_paths, '3bda2a61794d859b14ab65df3acb23484b84f27fa6eff9cef89709aa6fd44424',
             'S05 PowerDNS and Rust cross-zone DNSSEC aliases')
verify_cross_zone(*(json.loads(path.read_bytes()) for path in cross_zone_paths))
print('S05 PowerDNS and Rust cross-zone runs matched 120 typed replies and repeated the peer observations.')

current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-c1de0ef-{run}.json' for run in ('a', 'b')]
verify_group(ROOT, current_cross_zone_paths, '144fdd46edea343a601db29a3b71d692feeadd1a111d908083b8256d7b0129aa',
             'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')

current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-295f8ad-{run}.json' for run in ('a', 'b')]
verify_group(ROOT, current_cross_zone_paths, 'e0f92db6819b45b6e4f87e1d5300ca7015e4707d129da8b0fc76cb94aafc85d4',
             'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')

current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-a3d859a-{run}.json' for run in ('a', 'b')]
verify_group(ROOT, current_cross_zone_paths, '960201085a8d83905ae1b02d3953595570a4c607fb6d89c3d8f16e3e0c16250b',
             'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')
for path in current_cross_zone_paths:
    replay = json.loads(path.read_bytes())
    validate_runtime_source(replay['runtime_source'], ROOT, replay['source_commit'], require_current=False)

for revision, digest, current in (
        ('f81a7e3', 'f6844b35863af2aed07457c8d69ebb1963c78749c7e739dc557356ee2d2e88c7', False),
        ('68700e9', 'efdc339167c6e4f6dc0b117ec9874a786e6f31d15823fcbcdbc68a77c6041ac5', False),
        ('06127c1', '50cbfb02491986a3308ca8d7be7de981eadea20c4bd49ab777b04fe7d92b34dd', False),
        ('608c18b', '1083f012892bda85da4aec98ef82c53ce2f251435299635ae773e37ed21d01f2', False),
        ('d91aae8', '26d1008e1c9b4f46329bf166031f2a6003e1f56da660cc0867c5974afa50c2bb', False),
        ('a7330b6', '8c01782f381a1311c62a8950f54d319e4ba3a7056d6dd9c65678a1e0facbefe5', False),
        ('0ffdc97', '6a716136547c18a668549a7f4870789f9c46c78a8f8888d74be7aa0e71c6d89a', False),
        ('c1ee97d', '3f55cd3a8a91c2318f8fe4673ba9d106e58df83c6e11fedac36f2d70c3415428', False),
        ('bc8be5d', '2c09e6d006fa5443d95e6f7bcd7ca81c429ca90b2d1481056874b25d35db3ec3', False),
        ('6e772bd', '1c5de15105dee245198f331fb37a2e1868bcb9894c0186a7042c5d0c2e554911', False),
        ('97b09ef', '4272e6076aeff9e0f96cc377fa89c10545d4fd5385ea0f67cea815db33b3fdef', False),
        ('83de083', '586d9afdeaba9db786b697353f860d271fc6e6e563300ef0c26a743ca64bf96c', False),
        ('b142287', 'f9efd4d73ec378f54819af4d21bbfa1f563de5722302f0aff89aad62ca0fa831', True)):
    current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-{revision}-{run}.json' for run in ('a', 'b')]
    verify_group(ROOT, current_cross_zone_paths, digest,
                 'S05 source-bound PowerDNS and Rust cross-zone DNSSEC aliases')
    verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths),
                      require_refresh=current)
    print('S05 source-bound cross-zone runs matched 120 typed replies and repeated the peer observations.')
    for path in current_cross_zone_paths:
        replay = json.loads(path.read_bytes())
        validate_runtime_source(replay['runtime_source'], ROOT, replay['source_commit'], require_current=current)

signed_overlap_path = s05 / 'resolver-signed-ecs-overlap-58c9b2c.json'
verify_group(ROOT, [signed_overlap_path], '244cc28c0fa7b6e6f0c81577e5d378536e86e5f22737823dbadf3c63c85974cc',
             'S05 signed ECS overlap and expiry across two DoT views')
verify_signed_ecs_overlap(json.loads(signed_overlap_path.read_bytes()), require_current=False,
                          require_wire=False)
print('S05 signed DoT ECS overlap and expiry passed 128 reads and matched 64 cache observations.')

for profile, digest in [
        ('doh-overlap', '94d30590a673d7ec5f9f803e29b0494ab27bc3c4fe6e43055e25f405cbb1f8eb'),
        ('doh-exact', '2febbb1d03eb60fc82d49df04a8906ebd5930543bbcbc715c728f876f57c347a'),
        ('dot-exact', 'b68bb342c287dbd5bc522944535eb479aa6c18db8d2e722d5ade779286646fc2')]:
    path = s05 / f'resolver-signed-ecs-{profile}-84b98c6.json'
    verify_group(ROOT, [path], digest, f'S05 signed ECS {profile}')
    verify_signed_ecs_overlap(json.loads(path.read_bytes()), require_current=False, require_wire=False)
print('S05 signed DoH overlap and encrypted exact-source selection passed 288 reads and 144 cache observations.')

for transport, digest in [
        ('dot', '1934edad23d7b7ca0062664d0c00ea779e416bf7310e670dc408f2a94ae026d2'),
        ('doh', '5ee12c0c75a15bd8ed272262c37e86b1d8f2f464c0b97082c55e49df73549c26')]:
    path = s05 / f'resolver-signed-ecs-overlap-{transport}-999407e.json'
    verify_group(ROOT, [path], digest, f'S05 signed {transport} ECS overlap after DS signal reuse')
    replay = json.loads(path.read_bytes())
    verify_signed_ecs_overlap(replay, require_current=False)
    for role in ('stock', 'observer'):
        for trial in replay[role]['trials']:
            counts = [sum(row['source'] == source for row in trial['queries']) for source in SIGNED_ECS_SOURCES]
            if counts != [16, 16]:
                raise ValueError(f'S05 signed {transport} ECS peer work differs after DS signal reuse')
print('Historical S05 signed encrypted overlap retained both views and reduced the strict view to 16 cold peer queries.')

signed_ecs_profiles = (
    ('3db1b1af05ea6c570453508df5c8d0dbce92cd97', ('overlap', 'exact'),
     'd682b5c97c0661a846892e506b5dac540da9e566b2c93cfa74c2caa0e2b465e4', False),
    ('5747c3077eb33d3a647b26b34b5a77313354c454', ('zero-cap',),
     '5997788b4515ad4972cebd3773f65ea54413ec5a47c4cf14c35063bcbd452844', False),
    ('196b29747c1e6056520baef1568ce790f89f4462', ('zero-cap',),
     '23739de3bff442ea5f1e4ef6160fe8f6b0bc501b37f91ddcd623cd7fbf15b13a', False),
    ('6d93efffbdf1ceafe798bf1adc19cf802d8a46a1', ('overlap', 'exact', 'zero-cap'),
     '388cb8c9d9876f8ef9fbf6301d9d2ba643068eb5403a1684df9e24911e927822', False),
    ('d0e5bc0b72ead3807dd3221f1596df6d01d6ebc4', ('overlap', 'exact', 'zero-cap'),
     'd51a309f9f9b63751a77212a5b2a51bdd974aec4925b4e67dae032f42a0b93f9', False),
    ('295f8adb4128ef15a65f16091648c494416a7314', ('overlap', 'exact', 'zero-cap'),
     'e545ddce4a5c7e2029326aeddaacf2f377b580eb789fad84db37041e9e753285', False),
    ('a3d859a752b1707331e077768235030eb246d8b8', ('overlap', 'exact', 'zero-cap'),
     '20c840f3b11e5b59b713ecfa2a54ed34942c67fab47a08c95d4aaf783e5108ab', False),
    ('f81a7e32ed880c0b0cdca7ba3b3667b4126a1f05', ('overlap', 'exact', 'zero-cap'),
     'ac8b1ae7ba7faf4662b0c71b8605e0a093014e6a36b88440ffce5bb5cfe2313d', False),
    ('68700e9a678ef7210f8fe5c0a155d46631fb4cff', ('overlap', 'exact', 'zero-cap'),
     '5d2e974d0108d07bb68810f9e0ab2a4edd4fda7d077c6d02aadb1f1cf786809d', False),
)
for revision, schedules, digest, current in signed_ecs_profiles:
    profiles = [(transport, schedule) for transport in ('dot', 'doh') for schedule in schedules]
    paths = [s05 / f'resolver-signed-ecs-{transport}-{schedule}-{revision[:7]}.json'
             for transport, schedule in profiles]
    verify_group(ROOT, paths, digest, f'S05 signed encrypted ECS matrix at {revision[:7]}')
    daemons = {'stock': set(), 'observer': set()}
    processes = set()
    replies = snapshots = 0
    for path, (transport, schedule) in zip(paths, profiles, strict=True):
        replay = json.loads(path.read_bytes())
        if (replay['transport'], replay['schedule'], replay['source_commit']) != (transport, schedule, revision):
            raise ValueError('S05 signed encrypted ECS matrix profile or source differs')
        verify_signed_ecs_overlap(replay, require_current=current)
        expected = {'overlap': 16, 'exact': 24, 'zero-cap': 8}[schedule]
        for role, digests in daemons.items():
            digests.add(replay[role]['daemon_sha256'])
            for trial in replay[role]['trials']:
                pid = trial['daemon_pid']
                if pid in processes:
                    raise ValueError('S05 signed encrypted ECS reused a daemon process across profiles')
                processes.add(pid)
                replies += len(trial['replies'])
                snapshots += len(trial['cache'])
                if any(sum(row['source'] == source for row in trial['queries']) != expected
                       for source in SIGNED_ECS_SOURCES):
                    raise ValueError(f'S05 signed {transport} {schedule} ECS cold peer work differs')
    if any(len(digests) != 1 for digests in daemons.values()):
        raise ValueError('S05 signed encrypted ECS used multiple executables for the same role')
    print(f'S05 signed encrypted ECS at {revision[:7]} verified {replies} replies and {snapshots} cache observations.')

original_signed_ecs_path = s05 / 'resolver-original-signed-ecs-5de1604.json'
verify_group(ROOT, [original_signed_ecs_path], '05b8b72f26e4e04d9e1f13a8b9452e265dc3a2d372498318d5ac625f8de83dec',
             'S05 pinned Technitium signed encrypted ECS comparison')
verify_original_signed_ecs(json.loads(original_signed_ecs_path.read_bytes()))
print('S05 pinned Technitium signed DoT and DoH verified 208 replies and cache observations in 48 processes.')
original_signed_ecs_rerun = s05 / 'resolver-original-signed-ecs-3db1b1a.json'
verify_group(ROOT, [original_signed_ecs_rerun], '4fe217bc4d2fa3f98f2f1c584fd62e2ced8a54ee92ea792c953e83f4c251a00e',
             'S05 pinned Technitium signed encrypted ECS comparison rerun')
verify_original_signed_ecs(json.loads(original_signed_ecs_rerun.read_bytes()))
original_signed_ecs_zero_cap = s05 / 'resolver-original-signed-ecs-zero-cap-5747c30.json'
verify_group(ROOT, [original_signed_ecs_zero_cap], 'ef03ceb6f0e07795228fda4036300f467b409ab711d85cd8983aa191d0d8556d',
             'S05 pinned Technitium signed encrypted ECS zero-cap comparison')
verify_original_signed_ecs(json.loads(original_signed_ecs_zero_cap.read_bytes()))
print('S05 pinned Technitium verified 48 signed zero-cap replies and cache observations.')


pq_short = LATEST_PQ_REPLAY[:7]
named_anchor_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-023c40b.json',
    '9c67e0a5d4e421da92a7219780bfc51e857c9ddffd4f209a41bda9ecda6e27b0',
    '023c40b98fc71eb84ece13aa4c55ee61815a7937', require_current=False)
compact_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-72ac421.json',
    '88951547f288d4e85443a360d05f38e30fd0c1d50fc707b53fa21dab55cc9d21',
    '72ac421cc4d83fc9fe751c2326ca7c82b382ebd6', require_current=False)
rollover_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-23bea84.json',
    '863e2f9c8e7de1492c696667dde2ea1c0ab39686f4711fdfd799ae9629abb8f3',
    '23bea8491506a89e0a2f135f2fae78118318fb2b', require_current=False)
prior_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-32ebddc.json',
    '20f85f93c4069c1fe92a32c724248d6788ce477f117660a6fb942721ae482877',
    '32ebddce9b707354c0ad2e0b26066ac4e6278a1e', require_current=False)
alias_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-6b4d61c.json',
    '1648436bfe7aecf518e2e8aeb8a3ebd522769e008f28b9591870396ebbb8b790',
    '6b4d61c07872c420b2bf6675efeb245d521f8210', require_current=False)
pq_mtl_380dab5 = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-380dab5.json',
    '8225660cd9ec698485bac2a5b67bba4e786ebcde1ee0588bfef2a227024490f5',
    '380dab56066197fecb248bf0220d46370a676234', require_current=False)
if any(previous['cases'] != pq_mtl_380dab5['cases'] for previous in (
        alias_algorithms, prior_algorithms, rollover_algorithms, compact_algorithms, named_anchor_algorithms, pq_ipv6_peer, pq_previous_peer, pq_mtl_ede, pq_mtl_retry, pq_mtl_previous_runtime,
        pq_mtl_policy_source, pq_mtl_previous, pq_mtl_summary)):
    raise ValueError('S05 archived MTL DNSSEC outcomes differ from the earlier 42-workload record')
pq_mtl_a2292be = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-a2292be.json',
    'a1904b46165d7b5c05883ab61ca8e71f6f98822127b0ef3416d550d5109ebb18',
    'a2292be84a20d0d7495fc2b2f0718c7874e313e5', require_current=False)
pq_mtl_9cb17b4 = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-9cb17b4.json',
    '1f77e4b17c7b18be5d0cafe1ab91f2827271f3de4fb79cbfba912aa51f85b7ad',
    '9cb17b4d85a7fd7295bd040dd8ad86eb0cb5fb1f', require_current=False)
previous_pq_mtl_latest = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-a3d859a.json',
    'dde811247804de35da6e7a8c0d87df56e3f29bd3f2b40ab6fed1f4c9bf30b358',
    'a3d859a752b1707331e077768235030eb246d8b8', require_current=False)
integrated_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-726bd27.json',
    '4e6592de6212798282745e95d6fd9c13cf7c20d5019301d774fd6103085f1bfe',
    '726bd278bcd2f38da297ce3c439c5c57902a950c', require_current=False)
previous_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-68700e9.json',
    'c4bfa302f4f34a6c8063fecbbf44670db3e41bbe6f791bc025a20a13b9bd8d3e',
    '68700e9a678ef7210f8fe5c0a155d46631fb4cff', require_current=False)
pre_resource_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-06127c1.json',
    'd24f5f053b0ff59709ee40f7b14702a8709de2f54c4bf80c3eb0992625435c95',
    '06127c1f8ffc12301a0a99a2db8c25c86d6c2186', require_current=False)
pre_lifetime_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-608c18b.json',
    '4980ed7b4d87c03e986b0e98826189dfc72a8dc8a497d84c2c83b75eaa11057e',
    '608c18b52783ccaefe7a9df9995f0f2b38a7ff45', require_current=False)
pre_expiry_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-d91aae8.json',
    '21b22d6737f8ab5c79cd48bb43fc1a774057a99f186b32f010018731abe79e3c',
    'd91aae8d28e465e4d20e400a8df135fea4fc4939', require_current=False)
expiry_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-a7330b6.json',
    '632a957fa57eb6183670a581c461fa51da23b118956877178d3765827dfc98e2',
    'a7330b6f5d464a352272f6fbd762f3308f0cf8ea', require_current=False)
pre_reload_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-0ffdc97.json',
    '594ca8a3779c9eb52a33a68da925bb6505c19c677e90d4d014584be0e0a6d704',
    '0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee', require_current=False)
pre_accounting_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-c1ee97d.json',
    'd599d142057b788fe0d2e19ccfcd99d3fd338282a4b8bf14cf9d8c1f2897dcb6',
    'c1ee97d7c64fa59f0283b5e81ceeb27aa713f012', require_current=False)
pre_body_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-bc8be5d.json',
    'cb91c413318e747ac5967bd2730d8fc104eeca509ca2a477af667418e92253da',
    'bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408', require_current=False)
pre_ownership_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-6e772bd.json',
    'df0567e51731ec9b57e4ed417645f713c61b930e0ba2c79a3f2012977cbd12eb',
    '6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64', require_current=False)
pre_persistence_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-97b09ef.json',
    'ab5fcdb50330cafc7c1bd0e8b2aaf221daffa35bbf8b67d93e1bff486281ee42',
    '97b09ef5ea689d648a5a17714b6a0b88bf78fe5b', require_current=False)
pre_native_quic_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-83de083.json',
    '14c7ede6790a3072a4df8676637a089aaeea8540b3efac1456a137949a83f140',
    '83de0832491a1887a10777fe2516382bd3a1c1bc', require_current=False)
pq_mtl_latest = verify_algorithm_record(s05 / f'pq-dnssec-algorithms-{pq_short}.json',
    '8fb15640cf34e8ca8288a335cbcbb9c8fc36bd79d918c4839f79e9844b4eb467',
    LATEST_PQ_REPLAY, require_current=True)
if pre_body_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithm observations differ from the bc8be5d replay')
if pre_ownership_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithm observations differ from the 6e772bd replay')
if pre_persistence_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithm observations differ from the 97b09ef replay')
if pre_native_quic_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithm observations differ from the 83de083 replay')
if pre_accounting_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithm observations differ from the c1ee97d replay')
if pre_reload_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithms observations differ from the pre-reload replay')
if expiry_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 algorithms observations differ from the prior replay')
if pre_expiry_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 signature-expiry correction changed algorithms replay outcomes')
if pre_lifetime_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 validation lifetime correction changed algorithms replay outcomes')
if pre_resource_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 resource reporting changed algorithm replay outcomes')
if previous_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 ECS refresh changed algorithm replay outcomes')
if integrated_algorithms['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 DoQ and cache changes altered the algorithm replay outcomes')
if previous_pq_mtl_latest['cases'] != pq_mtl_latest['cases']:
    raise ValueError('S05 forwarder trials changed the algorithms replay outcomes')
expected_algorithm_cases = pq_mtl_380dab5['cases']
for case in expected_algorithm_cases:
    if (case['workload'].startswith(('dnssec_algorithm_18_', 'dnssec_algorithm_19_'))
            and case['expected'] in ('nodata', 'nxdomain', 'bogus_denial')):
        # One repeated DNSKEY lookup and its TCP retry are gone per client query.
        for observation in case['observations']:
            observation['peer_queries'] -= 2
if pq_mtl_latest['cases'] != expected_algorithm_cases:
    raise ValueError('S05 current algorithm replay differs from the archived replies or expected DNSKEY work')
if pq_mtl_latest['cases'] != pq_mtl_a2292be['cases']:
    raise ValueError('S05 minimized-negative correction changed the prior algorithm matrix')
pq_old_rows = {row['workload']: row for row in pq_current['cases']}
pq_mtl_rows = {row['workload']: row for row in pq_mtl_summary['cases']}
if (len(pq_mtl_rows) != 42
        or any(pq_mtl_rows.get(name) != row for name, row in pq_old_rows.items()
               if name != 'dnssec_unsupported_ds_19')
        or pq_mtl_rows['dnssec_unsupported_ds_19']['expected'] != 'bogus'
        or pq_mtl_rows['dnssec_unsupported_ds_19']['observations']
        != pq_old_rows['dnssec_unsupported_ds_18']['observations']):
    raise ValueError('S05 MTL DNSSEC historical dispositions changed')
pq_mtl_new = {name for name in pq_mtl_rows if name not in pq_old_rows}
pq_mtl_expected = {name.replace('dnssec_algorithm_18', 'dnssec_algorithm_19')
                   for name in pq_old_rows if name.startswith('dnssec_algorithm_18')}
if pq_mtl_new != pq_mtl_expected or len(pq_mtl_new) != 10:
    raise ValueError('S05 MTL DNSSEC workload membership changed')
for name in pq_mtl_new:
    normalized = json.loads(json.dumps(pq_mtl_rows[name]))
    normalized['workload'] = name.replace('dnssec_algorithm_19', 'dnssec_algorithm_18')
    for observation in normalized['observations']:
        observation['denial_algorithms'] = [18 if algorithm == 19 else algorithm
                                            for algorithm in observation['denial_algorithms']]
    if normalized != pq_old_rows[normalized['workload']]:
        raise ValueError(f'S05 MTL DNSSEC validation or peer-work disposition changed: {name}')
print(f'S05 current-source DNSSEC algorithm evidence at {pq_short} validates 42 workloads across algorithms 14–19.')

def checked_policy(filename, expected_digest, *, require_current):
    data = (s05 / filename).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError(f'S05 advertised-PQ policy evidence changed: {filename}')
    return verify_pq_policy_record(json.loads(data), ROOT, require_current=require_current)


previous_policy = checked_policy('pq-dnssec-policy-a869b00.json',
    'c1a00d19ae91042ffb933da938bcc6cd647fa1dd908c495ea52f6e18977dd512', require_current=False)
retry_policy = checked_policy('pq-dnssec-policy-4dfe4c3.json',
    'a86fb785e5aba51a16aafc8e1a0962a381e4b4470f282185fbd0c8c9af34b245', require_current=False)
ede_policy = checked_policy('pq-dnssec-policy-baad7c8.json',
    '56166cecae51897f9106ec8c700ca05774541e4c537637429c446f6b98e45018', require_current=False)
previous_peer_policy = checked_policy('pq-dnssec-policy-9f3b9e2.json',
    '9e1ad50181929672274fbe2d112aa5483b59e1f13318e690ba9f40bef7fa9822', require_current=False)
ipv6_policy = checked_policy('pq-dnssec-policy-b8f2a51.json',
    '89986e9d0516f7cfaf79ce8e9c3bd450041c046bcaadd4e80f76cefec90ccf8c', require_current=False)
named_anchor_policy = checked_policy('pq-dnssec-policy-023c40b.json',
    '84e7b2adb34716dd00c0513d41c5c0bb2a7d008be9a1937d8227a7be4a81f485', require_current=False)
compact_policy = checked_policy('pq-dnssec-policy-72ac421.json',
    'f3a68467982f948b5619ffa51de2cc01f31972085f086ef6a2927389e383dab0', require_current=False)
rollover_policy = checked_policy('pq-dnssec-policy-23bea84.json',
    'c4d022b3971a1f109613eb43e2337a7833f73d4a04623aeb5cb7ac534a335e3c', require_current=False)
prior_policy = checked_policy('pq-dnssec-policy-32ebddc.json',
    '955874280c5f57252cb3639f6307c0a87f6c4387ca50038e720c806cbd30afde', require_current=False)
alias_policy = checked_policy('pq-dnssec-policy-6b4d61c.json',
    'b24140dd7f455a4ae0638638c5d126fe68a45d626c62f044512d4caf775a50f3', require_current=False)
padding_policy = checked_policy('pq-dnssec-policy-380dab5.json',
    'df0a7ab43755021cd4d47e273a23b24157f8b312d73b2391a571983ba07a1803', require_current=False)
policy_a2292be = checked_policy('pq-dnssec-policy-a2292be.json',
    '4ed6779ef69e2931a670c328a32cc612ca48d7e208aaa805a17f6ee978fd51d8', require_current=False)
policy_9cb17b4 = checked_policy('pq-dnssec-policy-9cb17b4.json',
    'deae699b5427782fb13e783d798ffb4c8e4ddc054bf563ffc51ade6741b37777', require_current=False)
previous_latest_policy = checked_policy('pq-dnssec-policy-a3d859a.json',
    'b0d98c50b4666fd0a199dea2387c806ad56c912d837dfd540126461ee1ee66f9', require_current=False)
integrated_policy = checked_policy('pq-dnssec-policy-726bd27.json',
    '176c42745383dc97f25910e5906f7d98e7d55aca5306c298484a26beac6fa7f7', require_current=False)
previous_ecs_policy = checked_policy('pq-dnssec-policy-68700e9.json',
    '063bc452a63627ecfed9e838249ca293cf2a7305101061fce17a0a46ea84e8c6', require_current=False)
pre_resource_policy = checked_policy('pq-dnssec-policy-06127c1.json',
    '6d2571ee71a87104db7f5e1f7ba15d4b13db764e4c834c8c9720e89f13091cce', require_current=False)
pre_lifetime_policy = checked_policy('pq-dnssec-policy-608c18b.json',
    '43f05d2636794bfba2255294bf6e34ae9b11e6021b653164a6c1bf7d389a59bd', require_current=False)
pre_expiry_policy = checked_policy('pq-dnssec-policy-d91aae8.json',
    '8d73c09dbb03f185fd43c3d794486974d5646a9643fe51af6a4a869ede803026', require_current=False)
expiry_policy = checked_policy('pq-dnssec-policy-a7330b6.json',
    'd681528bb16cea8a3a0bdd836c3fa2b738a74c54407909e03ccbf098c0b6ea07', require_current=False)
pre_reload_policy = checked_policy('pq-dnssec-policy-0ffdc97.json',
    '69c28cd736290b0802f2180c9ab8c15bab923c3591adad4a984803a03315f31b', require_current=False)
pre_accounting_policy = checked_policy('pq-dnssec-policy-c1ee97d.json',
    '9d7e7a011877cd6799f6e215e01e46dd3024c2e50e9727ffbf40ee6b972edcba', require_current=False)
pre_body_policy = checked_policy('pq-dnssec-policy-bc8be5d.json',
    '5999c927a032f3a84e40ee44b0828c841bc35172de1d530adb5ca99ad9403def', require_current=False)
pre_ownership_policy = checked_policy('pq-dnssec-policy-6e772bd.json',
    '4e5382ed692bf30043c4a45c21c1853df2662229c664c9fa2ef0662f9cbaa342', require_current=False)
pre_persistence_policy = checked_policy('pq-dnssec-policy-97b09ef.json',
    'c3fd1ab4b6d31f307a7994e1baf27129b553dd4cb334a4617bd5de24ef1c6542', require_current=False)
pre_native_quic_policy = checked_policy('pq-dnssec-policy-83de083.json',
    '1b28fd9ef0dbec08eb8f9197868477d1c21f6bd6ded6aa59d6e07b141c5061ed', require_current=False)
latest_policy = checked_policy(f'pq-dnssec-policy-{pq_short}.json',
    '77032bca0de3e4c525c6141f50820ee7c384afe0ab36188d231c9b33b1f22bdb', require_current=True)
if pre_body_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the bc8be5d replay')
if pre_ownership_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the 6e772bd replay')
if pre_persistence_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the 97b09ef replay')
if pre_native_quic_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the 83de083 replay')
if pre_accounting_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the c1ee97d replay')
if pre_reload_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the pre-reload replay')
if expiry_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 policy observations differ from the prior replay')
if pre_expiry_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 signature-expiry correction changed policy replay outcomes')
if pre_lifetime_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 validation lifetime correction changed policy replay outcomes')
if pre_resource_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 resource reporting changed advertised-PQ policy outcomes')
if previous_ecs_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 ECS refresh changed advertised-PQ policy outcomes')
if integrated_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 DoQ and cache changes altered the policy replay outcomes')
if previous_latest_policy['cases'] != latest_policy['cases']:
    raise ValueError('S05 forwarder trials changed the policy replay outcomes')
if latest_policy['cases'] != padding_policy['cases']:
    raise ValueError('S05 advertised-PQ replay changed a reply or the archived cold peer counts')
if latest_policy['cases'] != policy_a2292be['cases']:
    raise ValueError('S05 minimized-negative correction changed the prior policy matrix')
if any(previous['cases'] != alias_policy['cases'] for previous in (
        prior_policy, rollover_policy, compact_policy, named_anchor_policy, ipv6_policy, previous_peer_policy, ede_policy, retry_policy, previous_policy)):
    raise ValueError('S05 archived advertised-PQ policy outcomes differ from the earlier 55-scenario record')
cold_queries = 'cold_peer_queries'
for before, after in zip(alias_policy['cases'], latest_policy['cases'], strict=True):
    if ({key: value for key, value in before.items() if key != cold_queries}
            != {key: value for key, value in after.items() if key != cold_queries}
            or not 0 < after[cold_queries] < before[cold_queries]):
        raise ValueError('S05 advertised-PQ replay changed a non-count outcome or did not reduce cold peer work')
print(f'S05 current-source advertised-PQ policy at {pq_short} validates 55 scenarios and their recorded peer-work reductions.')

count = check_compat_deviations(ROOT)
print(f'{count} registered intended or potential differences have traceable evidence, Rust implementation and regression paths; this check does not grant review approval.')
print(f'{check_adjudication(ROOT)} registered differences have individual engineering dispositions; this check does not grant review approval.')

if __name__ != '__main__':
    comparator_tests = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
    if not unittest.TextTestRunner().run(comparator_tests).wasSuccessful():
        raise SystemExit(1)

authority_cases = verify_authority()
print(f'S06 verified {len(authority_cases)} original observations and rejected seven comparison controls.')

zone_cases = verify_zones()
print(f"S06 verified {len(zone_cases['publication'])} publication states and "
      f"{len(zone_cases['delegation'])} delegation phases against the pinned capture.")

decode_cases = verify_decode()
print(f"S06 verified {len(decode_cases)} original decoder layouts and 16 allocation measurements.")

verify_encrypted()
print("S06 verified 40 handshake observations and eight short encrypted listener runs.")

native = verify_native_routes()
admission = verify_native_admission()
referrals = verify_referral()
print(f"S06 verified the fallback control and {len(native['pairs']) - 1} cold/warm pairs, "
      f"{len(admission['steps'])} admission outcomes and {len(referrals)} referral observations.")

native_route_do_path = ROOT / 'evidence/s05/resolver-native-route-do-candidate.json'
native_route_do = json.loads(native_route_do_path.read_bytes())
native_route_do_candidate = native_route_do['candidate']
native_route_do_source = native_route_do_candidate['source_commit']
if (native_route_do.get('case') != 'S05-UPSTREAM-DO'
        or native_route_do.get('original_observation', {}).get('status')
        != 'paired original captured'
        or native_route_do.get('review_status')
        != 'pending independent compatibility review; no deviation approval is implied'
        or subprocess.run(['git', 'merge-base', '--is-ancestor', native_route_do_source, 'HEAD'],
                          cwd=ROOT, check=False, capture_output=True).returncode != 0
        or subprocess.check_output(['git', 'rev-parse', native_route_do_source + ':crates'],
                                   cwd=ROOT, text=True).strip()
        != native_route_do_candidate['crates_tree_oid']
        or native_route_do_candidate['frozen_case'] != 'S05-FORWARD-001'
        or native_route_do_candidate['observed_exchange_rows'] != 161
        or native_route_do_candidate['outbound_peer_queries'] != 73
        or native_route_do_candidate['outbound_queries_with_do'] != 73
        or set(native_route_do_candidate['peer_query_counts'].values())
        != {1, 2, 12, 16, 28}
        or len(native_route_do_candidate['capture_sha256']) != 64
        or len(native_route_do_candidate['daemon_sha256']) != 64):
    raise ValueError('S05 upstream DO candidate evidence summary differs')
verify_upstream_do(native_route_do)
print('S05 paired original DO=0 and recorded Rust DO=1 on all 73 native route requests. Review pending.')

historical_integration_path = s05 / 'INTEGRATION-2026-12-18-8E0773D.json'
historical_integration = json.loads(historical_integration_path.read_bytes())
historical_checks = historical_integration.get('checks', [])
historical_supplemental = historical_integration.get('supplemental_checks', [])
historical_source = historical_integration.get('source_commit', '')
if (historical_integration.get('purpose') != 'S05/S06 integrated candidate rerun; evidence freshness and regression check, not slice acceptance'
        or historical_integration.get('completed') is not False
        or historical_integration.get('approval') != {'s05': 'open', 's06': 'open', 'deviations_approved': 0}
        or subprocess.run(['git', 'merge-base', '--is-ancestor', historical_source, 'HEAD'],
                          cwd=ROOT, check=False, capture_output=True).returncode != 0
        or subprocess.check_output(['git', 'rev-parse', historical_source + ':crates'],
                                   cwd=ROOT, text=True).strip()
        != historical_integration.get('crates_tree_oid')
        or len(historical_checks) != 19
        or [row['name'] for row in historical_checks if row['exit_code'] != 0] != ['dnssec-1']
        or len(historical_supplemental) != 4
        or any(row['exit_code'] != 0 or len(row['log_sha256']) != 64
               for row in historical_supplemental)
        or any(len(row['log_sha256']) != 64 for row in historical_checks)):
    raise ValueError('S05/S06 historical integration candidate manifest differs')

integration_path = s05 / 'INTEGRATION-2026-12-19-AB72674.json'
integration = json.loads(integration_path.read_bytes())
integration_source = integration.get('candidate_commit', '')
integration_checks = integration.get('checks', [])
if (integration.get('schema') != 'technitiumdns-rs.s05-s06-integration.v1'
        or integration.get('status') != 'passed_candidate_rerun_not_acceptance'
        or integration.get('approval') != {'s05': 'open', 's06': 'open',
                                           'compatibility_deviations_approved': 0,
                                           'q027': 'open', 'q040': 'open', 'q043': 'open',
                                           's07': 'not_started'}
        or subprocess.run(['git', 'merge-base', '--is-ancestor', integration_source, 'HEAD'],
                          cwd=ROOT, check=False, capture_output=True).returncode != 0
        or subprocess.check_output(['git', 'rev-parse', integration_source + ':crates'],
                                   cwd=ROOT, text=True).strip()
        != integration.get('crates_tree_oid')
        or len(integration_checks) != 24
        or any(row.get('exit_code') != 0 or len(row.get('log_sha256', '')) != 64
               for row in integration_checks)
        or integration.get('dnssec_matrix', {}).get('runs') != 2
        or integration.get('dnssec_matrix', {}).get('paired_cases_per_run') != 33
        or integration.get('workspace_test_summary', {}).get('default', {}).get('failed') != 0
        or integration.get('workspace_test_summary', {}).get('dnscrypt', {}).get('failed') != 0):
    raise ValueError('S05/S06 latest integration candidate manifest differs')
print('S05/S06 latest integration candidate manifest records 24 passing checks and two passing DNSSEC runs; approval remains open.')

s07 = ROOT / 'evidence/s07'
verify_group(ROOT, [s07 / 'update-permission-inputs.json', s07 / 'update-permission-reference.json'],
             'b4459992ff01e61d6fc85d17c82edd7c94faacafcc67ac43a420d970357162a8',
             'S07 original UPDATE permission and prerequisite reference')
verify_update_permission()
print('S07 original UPDATE permission, TTL-only and TSIG policy evidence verified; Q038 remains open.')
verify_group(ROOT, [s07 / 'zone-transfer-inputs.json', s07 / 'zone-transfer-reference.json'],
             'b9ef686be105fc730d746b2d7968e2a4ec2732742ae83a075ebbdb41bd1ff2bd',
             'S07 original AXFR and IXFR reference')
zone_transfer_input = json.loads((s07 / 'zone-transfer-inputs.json').read_bytes())
zone_transfer_report = json.loads((s07 / 'zone-transfer-reference.json').read_bytes())
verify_zone_transfer_report(zone_transfer_report, zone_transfer_input)
zone_transfer_controls(zone_transfer_report, zone_transfer_input)
print('S07 original AXFR/IXFR, TSIG policy, custom SOA, multi-frame and secondary upstream observations and twenty-nine controls verified; Q038 remains open.')

# Run independent S06 and S07 comparisons even when S05 needs new captures.
# Stale follow-ups still fail the combined evidence check.
verify_s05_followups()
