"""Current-source resource, transport and resolver lifecycle checks."""

import json
import subprocess
import sys
from compare import ROOT
from s03_cohort import ORDINARY as s03_ordinary
from verify_s03_refresh_inventory import verify as verify_s03_refresh_inventory
from verify_s03_release_scope_mapping import verify as verify_s03_release_scope_mapping
import verify_native_waiter_lifecycle as native_waiter_lifecycle_evidence
import verify_waiter_deadlines as waiter_deadlines_evidence
import doq_views_evidence
import cache_maintenance_evidence
import native_integration_evidence
import verify_forwarding_index
import verify_admission_cache_refresh
import verify_cache_state_refresh
import verify_waiter_retry_deadlines
from verify_s03_client_admission_cli import verify as verify_s03_client_admission_cli
from verify_s03_listener_socket import verify as verify_s03_listener_socket
from verify_s03_http_physical import verify as verify_s03_http_physical
from s03_mapping_dispositions import verify as verify_s03_mapping_dispositions
from ecs_maximum_copies import verify as verify_ecs_maximum_copies
from verify_quiescence_copies import verify as verify_quiescence_copies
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


def verify_runtime_campaign(module, label, *, qualification='require_current'):
    """Verify a pinned campaign and report stale runtime sources as requalification work."""
    report = json.loads((module.FOLDER / 'report.json').read_bytes())
    build = report['build']
    commit = build.get('source_commit', build.get('producer_commit'))
    if not isinstance(commit, str):
        raise ValueError(f'{label} source revision is missing')
    current = same_runtime_source(ROOT, commit, 'HEAD')
    result = module.verify(**{qualification: current})
    print(result, f'{label} candidate evidence verified; '
          f'{"current source" if current else "source requalification required"}; independent review remains open.')
    return current


def verify_native_waiter_lifecycle():
    return verify_runtime_campaign(native_waiter_lifecycle_evidence,
                                   'native library waiter limits/cancellation')


def verify_waiter_retry():
    return verify_runtime_campaign(verify_waiter_retry_deadlines,
                                   'default-worker retry deadline')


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
    native_waiter_current = verify_native_waiter_lifecycle()
    later_campaigns_current = [
        verify_runtime_campaign(waiter_deadlines_evidence, 'paired daemon deadlines'),
        verify_runtime_campaign(doq_views_evidence, 'DoQ view replay'),
        verify_runtime_campaign(cache_maintenance_evidence, 'cache maintenance replay'),
        verify_runtime_campaign(native_integration_evidence, 'native routing/referral replay'),
        verify_runtime_campaign(verify_forwarding_index, 'forwarding-index comparison',
                                qualification='current'),
        verify_runtime_campaign(verify_admission_cache_refresh, 'positive/negative cache-admission replay',
                                qualification='current'),
        verify_runtime_campaign(verify_cache_state_refresh, 'cache-state schedule replay',
                                qualification='current'),
    ]
    return 3 if (requalification_required or not all(s03_harnesses_current)
                 or not waiter_retry_current or not native_waiter_current
                 or not all(later_campaigns_current)) else 0
