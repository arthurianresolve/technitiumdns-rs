"""S05 CNAME, truncated UDP, late replies and iterative fallback observations."""

import hashlib
import json
from compare import ROOT
from compare_resolver_pressure_reuse import verify_record as verify_pressure_reuse
from check_iterative_nxdomain import (
    verify_pair as verify_iterative_negative_pair,
    controls as iterative_negative_controls,
    verify_before as verify_iterative_negative_before,
)
from reviewed_evidence import verify_group
from compare_resolver_cname_negative import validate_report as validate_cname_negative_reference
from compare_resolver_tc_incomplete import validate_report as validate_tc_incomplete_reference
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
from compare_resolver_stale_cname_scope import validate_report as validate_stale_cname_scope_reference
from replay_native_stale_cname_scope import compare_independent as compare_native_stale_cname_scope
from check_iterative_ecs_candidate import (
    compare_independent as compare_iterative_ecs_independent,
    validate as validate_iterative_ecs_candidate,
)


def verify():
    s05 = ROOT / 'evidence/s05'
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
