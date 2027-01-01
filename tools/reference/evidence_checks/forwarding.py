"""S05 concurrent forwarding, stale routes and encrypted peer observations."""

import hashlib
import json
from compare import ROOT
from compare_policy_lists import require
from runtime_source import same_runtime_source, validate_runtime_source
from reviewed_evidence import verify_group
from compare_resolver_multi_target import validate_report as validate_multi_target_report
from compare_resolver_multi_ede_bound import validate_report as validate_multi_ede_bound_reference
from replay_native_multi_ede_bound import (
    compare_independent as compare_native_multi_ede_bound,
    validate_report as validate_native_multi_ede_report,
)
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


def verify():
    s05 = ROOT / 'evidence/s05'
    requalification_required = False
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
    for revision, digest, expected_current in (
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
            ('current-b142287c', 'eb24200cbbbe9278568808e0471948ddf5b155b9af9d51dec64803b1d89dc854', False),
            ('current-47efc68f', 'aaacfe2074cee38d94042b393f2397d6c53b707889b2c22620db96ac31468e6c', False),
            ('current-8ec01095', 'bc76a82645e1c11695c36db623bce8a94c15bf30adb96cb402799f8375eaa6c4', True)):
        multi_option_candidate_path = s05 / f'resolver-multi-target-option-sharing-candidate-{revision}.json'
        verify_group(ROOT, [multi_option_candidate_path], digest,
                     f'S05 multi-target distinct EDNS option sharing regression at {revision}')
        multi_option_candidate = json.loads(multi_option_candidate_path.read_bytes())
        current = expected_current and same_runtime_source(
            ROOT, multi_option_candidate['source_commit'], 'HEAD')
        requalification_required |= expected_current and not current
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
    return requalification_required
