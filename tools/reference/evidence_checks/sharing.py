"""S05 answer provenance, shared callers, disconnects and admission."""

import hashlib
import json
from compare import ROOT
from reviewed_evidence import verify_group
from compare_forwarding import validate_forwarding
from replay_native_stale_zero_ttl import compare_independent as compare_native_stale_zero_ttl
from replay_native_ecs_stale_zero_ttl import compare_independent as compare_native_ecs_stale_zero_ttl
from compare_resolver_admission import (
    CONTROLS as RESOLVER_ADMISSION_CONTROLS,
    validate_trial as validate_resolver_admission,
)
from compare_resolver_waiter_cap import validate_reference as validate_waiter_cap_reference
from replay_native_waiter_cap import compare_independent as compare_native_waiter_cap
from compare_resolver_disconnect import (
    CONTROLS as RESOLVER_DISCONNECT_CONTROLS,
    SHARED_CONTROLS,
    validate_trial as validate_resolver_disconnect,
)
from compare_resolver_cache_admission import validate_reference as validate_resolver_cache_admission_reference
from compare_resolver_cache_maintenance import validate_reference as validate_resolver_cache_maintenance_reference
from compare_resolver_stale_zero_ttl import validate_reference as validate_resolver_stale_zero_ttl_reference
from compare_resolver_ecs_stale_zero_ttl import validate_reference as validate_resolver_ecs_stale_zero_ttl_reference
from compare_resolver_sharing import (
    CONTROLS as RESOLVER_SHARING_CONTROLS,
    ALL_EXPIRED_CONTROLS,
    RECOVERY_CONTROLS,
    validate_trial as validate_resolver_sharing,
)
from compare_resolver_reply import (
    CONTROLS as RESOLVER_REPLY_CONTROLS,
    packets_match as validate_resolver_replies,
)
from compare_resolver_stale_sharing import (
    CONTROLS as RESOLVER_STALE_SHARING_CONTROLS,
    INELIGIBLE_CONTROLS,
    validate_trial as validate_resolver_stale_sharing,
)
from .sources import verify_historical_source, verify_pre_positive_pair


def verify(core, blocking_assemblies, forwarding_report):
    s05 = ROOT / 'evidence/s05'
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
    return expected, reply_provenance
