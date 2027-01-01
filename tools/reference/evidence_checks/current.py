"""Current-source resource, transport and resolver lifecycle checks."""

import json
import subprocess
import sys
from compare import ROOT
from s03_cohort import ORDINARY as s03_ordinary
from verify_s03_refresh_inventory import verify as verify_s03_refresh_inventory
from verify_s03_release_scope_mapping import verify as verify_s03_release_scope_mapping
from verify_native_waiter_lifecycle import verify as verify_native_waiter_lifecycle
from verify_waiter_deadlines import verify as verify_waiter_deadlines
from doq_views_evidence import verify as verify_doq_views_lifecycle
from cache_maintenance_evidence import verify as verify_cache_maintenance_lifecycle
from native_integration_evidence import verify as verify_native_integration_lifecycle
import verify_waiter_retry_deadlines
from verify_s03_client_admission_cli import verify as verify_s03_client_admission_cli
from verify_s03_listener_socket import verify as verify_s03_listener_socket
from verify_s03_http_physical import verify as verify_s03_http_physical
from s03_mapping_dispositions import verify as verify_s03_mapping_dispositions
from ecs_maximum_copies import verify as verify_ecs_maximum_copies
from verify_quiescence_copies import verify as verify_quiescence_copies
from verify_forwarding_index import verify as verify_forwarding_index
from verify_admission_cache_refresh import verify as verify_admission_cache_refresh
from verify_cache_state_refresh import verify as verify_cache_state_refresh
from verify_integrated_forwarder import verify as verify_integrated_forwarder
from verify_q046_current import verify as verify_q046_current
from verify_q046_quiescence_record import verify as verify_q046_quiescence_record
from runtime_source import same_runtime_source
import verify_s03_release_harness
import verify_s03_receive_harness
import verify_s03_listener_tls_harness


def verify_s03_harness(module, label):
    """Verify pinned harness evidence and return whether its source is current."""
    report = json.loads((module.FOLDER / 'a.json').read_bytes())
    commit = report.get('runtime_commit', report.get('source_commit'))
    if not isinstance(commit, str):
        raise ValueError(f'{label} source revision is missing')
    current = same_runtime_source(ROOT, commit, 'HEAD')
    result = module.verify(require_current=current)
    print(result, f'{label} candidate evidence verified; '
          f'{"current source" if current else "source requalification required"}; independent review remains open.')
    return current


def verify_waiter_retry():
    """Keep retry evidence valid for its source while exposing stale runtime inputs."""
    report = json.loads((verify_waiter_retry_deadlines.FOLDER / 'report.json').read_bytes())
    commit = report['build']['source_commit']
    current = same_runtime_source(ROOT, commit, 'HEAD')
    result = verify_waiter_retry_deadlines.verify(require_current=current)
    print(result, 'default-worker retry deadline candidate evidence verified; '
          f'{"current source" if current else "source requalification required"}; independent review remains open.')
    return current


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
    print(verify_s03_release_scope_mapping(),
          'S03 six-scope release mapping bindings verified; classification and denominator remain open.')
    print(verify_s03_mapping_dispositions(), 'S03 mapping metadata reconciled; duplicate physical copies remain open; no accepted coverage credit.')
    print(verify_ecs_maximum_copies(), 'S03 ECS physical copy attribution verified; no pair or denominator credit; independent review remains open.')
    print(verify_s03_client_admission_cli(), 'current-source admission-option candidate pairs verified; no accepted coverage credit; independent review remains open.')
    print(verify_s03_listener_socket(), 'listener socket candidate pairs verified. Independent review remains open.')
    print(verify_quiescence_copies(), 'Quiescence idle path attribution verified; no accepted MC/DC pairs.')
    print(verify_s03_http_physical(), 'HTTP physical candidates verified. POST upper bound and review remain open.')
    s03_harnesses_current = [
        verify_s03_harness(verify_s03_release_harness, 'S03 egress/TLS harness'),
        verify_s03_harness(verify_s03_receive_harness, 'S03 UDP receive harness'),
        verify_s03_harness(verify_s03_listener_tls_harness, 'S03 listener TLS harness'),
    ]
    subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/verify_udp_history.py')], check=True)
    udp_folder = ROOT/'evidence/s03/multi-interface-udp'
    for report in (udp_folder/'report.json', udp_folder/'report-after-doq-lifecycle.json',
                   udp_folder/'report-after-client-admission.json', s03_ordinary):
        subprocess.run([sys.executable, '-B', str(ROOT / 'tools/transport/multi_interface_udp.py'),
                        'verify', str(report)], check=True)
    waiter_retry_current = verify_waiter_retry()
    print(verify_native_waiter_lifecycle(), 'current-source native library waiter limits/cancellation and the frozen prior matrix verified.')
    print(verify_waiter_deadlines(), 'current-source paired daemon deadlines and the frozen prior matrix verified.')
    print(verify_doq_views_lifecycle(), 'current-source DoQ view replay verified; independent review remains open.')
    print(verify_cache_maintenance_lifecycle(), 'current-source cache maintenance replay verified; independent review remains open.')
    print(verify_native_integration_lifecycle(), 'current-source native routing/referral replay verified; independent review remains open.')
    print(verify_forwarding_index(), 'current-source forwarding-index comparison verified; independent review remains open.')
    print(verify_admission_cache_refresh(), 'current-source positive/negative cache-admission replay verified; independent review remains open.')
    print(verify_cache_state_refresh(), 'current-source cache-state schedules verified; signed integration and independent review remain open.')
    return 3 if requalification_required or not all(s03_harnesses_current) or not waiter_retry_current else 0
