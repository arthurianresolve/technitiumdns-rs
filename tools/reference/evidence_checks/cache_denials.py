"""S05 source settings, cache admission and denial replay histories."""

import hashlib
import json
import subprocess
from committed_sources import source_digests
from compare import ROOT
from observe_cache import verify_pair as verify_cache_pair
from reviewed_evidence import verify_group, verify_s05_summaries
from compare_resolver_negative_malformed import validate_report as validate_negative_malformed_reference
from compare_resolver_positive_ede import validate_report as validate_positive_ede_reference
from compare_resolver_source_settings import validate_report as validate_source_settings_reference
from compare_resolver_stale_broad_fallback import validate_report as validate_stale_broad_reference
from replay_native_negative_malformed import compare_independent as compare_native_negative_malformed
from replay_native_positive_ede import compare_independent as compare_native_positive_ede
from observe_admission_cache import (
    verify as verify_admission_cache,
    controls as admission_cache_controls,
)
from replay_native_stale_broad_fallback import (
    compare_results as compare_native_stale_broad,
    validate_report as validate_native_stale_broad,
)
from replay_native_ecs_zero_denial import (
    inputs_and_reference as zero_denial_inputs,
    verify_export as verify_native_zero_denial_export,
)
from compare_resolver_negative_candidate import validate_report as validate_resolver_negative_candidate_report
from check_resolver_negative_semantic_reference import main as check_negative_semantic_reference
from .sources import verify_historical_source, verify_pre_positive_pair


def verify():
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
