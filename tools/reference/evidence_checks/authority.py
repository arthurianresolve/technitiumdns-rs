"""Compatibility dispositions, S06 authority and S07 transfer observations."""

import json
import subprocess
from compare import ROOT
from compare_authority import verify as verify_authority
from compare_decode import verify as verify_decode
from compare_native_admission import verify as verify_native_admission
from compare_native_routes import verify as verify_native_routes, verify_upstream_do
from compare_referral import verify as verify_referral
from compare_update_permission import verify as verify_update_permission
from compare_zone_transfer import (
    check_report as verify_zone_transfer_report,
    controls as zone_transfer_controls,
)
from verify_encrypted import verify as verify_encrypted
from compare_zones import verify as verify_zones
from reviewed_evidence import verify_group
from compat_deviations import check as check_compat_deviations, check_adjudication


def verify():
    s05 = ROOT / 'evidence/s05'
    count = check_compat_deviations(ROOT)
    print(f'{count} registered intended or potential differences have traceable evidence, Rust implementation and regression paths; this check does not grant review approval.')
    print(f'{check_adjudication(ROOT)} registered differences have individual engineering dispositions; this check does not grant review approval.')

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
