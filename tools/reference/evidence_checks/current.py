"""Current-source resource, transport and resolver lifecycle checks."""

import subprocess
import sys
from compare import ROOT
from s03_cohort import ORDINARY as s03_ordinary
from verify_s03_refresh_inventory import verify as verify_s03_refresh_inventory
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
from ecs_maximum_copies import verify as verify_ecs_maximum_copies
from verify_quiescence_copies import verify as verify_quiescence_copies
from verify_forwarding_index import verify as verify_forwarding_index
from verify_admission_cache_refresh import verify as verify_admission_cache_refresh
from verify_cache_state_refresh import verify as verify_cache_state_refresh
from verify_integrated_forwarder import verify as verify_integrated_forwarder
from verify_q046_current import verify as verify_q046_current
from verify_q046_quiescence_record import verify as verify_q046_quiescence_record


def verify():
    # Reopen the integrated replay on any change to the measured runtime.
    print(verify_q046_current(), 'current Q046 pair replayed from committed captures; independent review remains open.')
    print(
        verify_q046_quiescence_record(),
        'retained Q046 compiled-map record checked; raw-profile replay and independent review remain open.',
    )
    subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/check_paired_interface_udp.py')], check=True)
    print('Q045 two-interface pinned-original/Rust capture verified; independent review and acceptance remain open.')
    integrated = verify_integrated_forwarder()
    print(integrated,
          'historical integrated forwarder plus current-source scope requalification verified. Independent review remains open.')
    requalification_required = not integrated['source_requalification']['full_process_matrix_replayed']
    print(verify_s03_refresh_inventory(), 'current-source S03 inventory verified; no pair or denominator credit; independent review remains open.')
    print(verify_s03_mapping_dispositions(), 'S03 mapping metadata reconciled; duplicate physical copies remain open; no accepted coverage credit.')
    print(verify_ecs_maximum_copies(), 'S03 ECS physical copy attribution verified; no pair or denominator credit; independent review remains open.')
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
    return 3 if requalification_required else 0
