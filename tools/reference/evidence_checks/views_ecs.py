"""S05 private views and ECS scope, wire and cache selection."""

import hashlib
import json
import subprocess
from compare import ROOT
from replay_capped_dot_ecs import verify_pair as verify_capped_dot_pair
from compare_resolver_ecs_unsolicited_doh2 import require_doh
from signed_doh_ecs_record import verify as verify_signed_doh_ecs
from observe_signed_doh_cache import check_cache as verify_signed_doh_cache
from reviewed_evidence import ARCHIVED_S05_RUNTIME, ARCHIVED_SIGNED_DOH, verify_group
from replay_native_view_atomic import (
    compare_independent as compare_native_view_independent,
    validate_report as validate_native_view_report,
)
from compare_resolver_ecs import (
    validate_provenance as verify_ecs_provenance,
    validate_reference as validate_resolver_ecs_reference,
)
from compare_resolver_ecs_zero_coexist import validate_reference as validate_resolver_ecs_zero_coexist_reference
from compare_resolver_ecs_zero_coexist_wire import validate_reference as validate_resolver_ecs_zero_coexist_wire_reference
from compare_resolver_ecs_chronological import validate_reference as validate_resolver_ecs_chronological_reference
from compare_resolver_ecs_overlap_live import validate_reference as validate_resolver_ecs_overlap_live_reference
from compare_resolver_ecs_covering_client import validate_reference as validate_resolver_ecs_covering_client_reference
from compare_resolver_ecs_covering_lower import validate_reference as validate_resolver_ecs_covering_lower_reference
from compare_resolver_ecs_v6_stale_covering import validate_reference as validate_ecs_v6_stale_covering_reference
from compare_resolver_ecs_overlap_reverse import validate_reference as validate_resolver_ecs_overlap_reverse_reference
from compare_resolver_ecs_overlap_concurrent import validate_reference as validate_resolver_ecs_overlap_concurrent_reference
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
from compare_resolver_views import (
    validate_candidate as validate_view_candidate,
    validate_report as validate_view_report,
)
from compare_resolver_view_admission import validate_report as validate_view_admission_report
from replay_ecs_v6_covering import validate_report as validate_ecs_v6_daemon_replay
from replay_ecs_v6_stale_covering import validate_report as validate_ecs_v6_stale_daemon_replay
from replay_native_ecs_v6_cap import (
    compare_independent as compare_native_ecs_v6_cap,
    validate_report as validate_native_ecs_v6_cap_report,
)
from .sources import verify_historical_source


def verify():
    s05 = ROOT / 'evidence/s05'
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
