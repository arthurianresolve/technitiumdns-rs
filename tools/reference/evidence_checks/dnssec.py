"""S05 DNSSEC backend interoperability, algorithm and policy histories."""

import hashlib
import json
import subprocess
from compare import ROOT
from check_bind_ipv6_forwarding import verify as verify_bind_ipv6
from check_mtl_forks import verify as verify_mtl_forks
from check_mtl_dot import verify as verify_mtl_dot
from check_mtl_ksk import verify as verify_mtl_ksk
from check_powerdns_authority import verify as verify_powerdns_authority
from check_powerdns_recursor import verify as verify_powerdns_recursor
from mtl_dot_parent_change import verify as verify_parent_change
from check_mtl_rollover import verify as verify_rollover
from check_bind_parent_ds import check_trial as verify_bind_iterative_trial
from compare_pq_policy import LATEST_PQ_REPLAY, verify_record as verify_pq_policy_record
from export_pq_dnssec_replays import verify_algorithm_record
from reviewed_evidence import ARCHIVED_S05_RUNTIME, verify_group
from runtime_source import same_runtime_source
from .signed_ecs import verify as verify_signed_ecs


def verify():
    s05 = ROOT / 'evidence/s05'
    pq_source_current = same_runtime_source(ROOT, LATEST_PQ_REPLAY, 'HEAD')
    archived_s05_short = ARCHIVED_S05_RUNTIME[:7]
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
            ('b142287', 'a9bef5976d0ad3f3b0de00e8c2c8077011b0f855a482567db805153c2a54f86f', False),
            ('ee75756', '2c1bcdc706e176cb344031b7c10d9a6d6a9d96eeb742e3965db9fd2eda98596a', False),
            ('846eb95', '60d6f963f3062270e13c5c3fe048b2410a280fb88a8d6038e812a7479b74c0f3', pq_source_current)):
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
            ('b142287', '2c58be718159f01d9ba4ddf829c277f496c2b3facf44cc9698c288649e47f9ee', False),
            ('ee75756', 'a6bfb6bc917389afb9d67c7c4175dc687e2b83051d2cefa5620d221de69d942c', False),
            ('846eb95', '6e64dc487d78c102224ca018b9ae14ce20e121d32fbfddbc58c564669be7f5d1', pq_source_current)):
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
            ('b142287', '55b1dce76791735b827588a7ebab34fa134797c800b942285104d8d83ed2f09e', False),
            ('ee75756', '074054de2187abfab99831f262641d360c1680187fe59ad7d834e614c4fcf11a', False),
            ('846eb95', 'e40e411c88893121bdfc2b562956af2c9939c575bde4733cbc2e62633f73ea0c', pq_source_current)):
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
            ('b142287', 'ed1b8e0fa74a9c9ab4f173db6a61de191086e0df49425ba9aad132148c8d2183', False),
            ('ee75756', '259c6175a6de1bab6793ad12f381255c3cf7dc06e29133ec7c5b16b307c766af', False),
            ('846eb95', 'c2001170952c6471fc518aaecebb110b6f0aa2d08c4a5fae3e304af60fb653dc', pq_source_current)):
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
            ('b142287', '9cdd04da29da62aa48f8e57960dfa79a95c6aa6822d69c76320126032592cdb9', False),
            ('ee75756', 'd6908cd2768ae52f45c92a7c58747a26255900677a58a1fee8b0b84329e7f446', False),
            ('846eb95', 'e1f266f18bcad1b21f87838cf03160064e2399a2190be6990ab5b5fdf89d7465', pq_source_current)]:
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
            ('b142287', '0f35828b8cb87d125fd7e45402659134d60bed3921cab2559ed3d80e9a3c78b4', False),
            ('ee75756', '376ef39377ec3b3358c35dd4f9eb2d66fb2d10ae500bb8175161d5879e420849', False),
            ('846eb95', '26b0825123481d367797b48adbb0a834f93a8405723b32506026160a1549a926', pq_source_current)]:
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


    signed_ecs_requalification_required = verify_signed_ecs()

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
    pre_indexed_cache_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-b142287.json',
        '8fb15640cf34e8ca8288a335cbcbb9c8fc36bd79d918c4839f79e9844b4eb467',
        'b142287c1796e412e798a9d43461815f23a2f7a1', require_current=False)
    pre_signed_route_algorithms = verify_algorithm_record(s05 / 'pq-dnssec-algorithms-ee75756.json',
        '20cd96b33b0091c8a6c7ecf6c6a35ac386ef13ff9e248205a46f12484a966d48',
        'ee75756b0037979550be25808de0cdd56a0be802', require_current=False)
    pq_mtl_latest = verify_algorithm_record(s05 / f'pq-dnssec-algorithms-{pq_short}.json',
        'f41548e9167299762fe9faf84341fc019f4cbaa64c0c2cae205e80bc0d4aa1c1',
        LATEST_PQ_REPLAY, require_current=pq_source_current)
    if pre_body_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 algorithm observations differ from the bc8be5d replay')
    if pre_ownership_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 algorithm observations differ from the 6e772bd replay')
    if pre_persistence_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 algorithm observations differ from the 97b09ef replay')
    if pre_native_quic_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 algorithm observations differ from the 83de083 replay')
    if pre_indexed_cache_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 algorithm observations differ from the b142287 replay')
    if pre_signed_route_algorithms['cases'] != pq_mtl_latest['cases']:
        raise ValueError('S05 signed-route refresh changed algorithm replay outcomes')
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
    status = 'current-source' if pq_source_current else 'historical; current-source requalification required'
    print(f'S05 {status} DNSSEC algorithm evidence at {pq_short} validates 42 workloads across algorithms 14–19.')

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
    pre_indexed_cache_policy = checked_policy('pq-dnssec-policy-b142287.json',
        '77032bca0de3e4c525c6141f50820ee7c384afe0ab36188d231c9b33b1f22bdb', require_current=False)
    pre_signed_route_policy = checked_policy('pq-dnssec-policy-ee75756.json',
        '71e42cfef8b77cf15ddd4791d24d20b369d03616970f30a51bf9c8434041dbf5', require_current=False)
    latest_policy = checked_policy(f'pq-dnssec-policy-{pq_short}.json',
        'f718c4ed9e7adb9bd156fc74a3056e15422ea7f54d993e9840c56359eba99aa4',
        require_current=pq_source_current)
    if pre_body_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 policy observations differ from the bc8be5d replay')
    if pre_ownership_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 policy observations differ from the 6e772bd replay')
    if pre_persistence_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 policy observations differ from the 97b09ef replay')
    if pre_native_quic_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 policy observations differ from the 83de083 replay')
    if pre_indexed_cache_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 policy observations differ from the b142287 replay')
    if pre_signed_route_policy['cases'] != latest_policy['cases']:
        raise ValueError('S05 signed-route refresh changed advertised-PQ policy outcomes')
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
    print(f'S05 {status} advertised-PQ policy at {pq_short} validates 55 scenarios and their recorded peer-work reductions.')
    return not pq_source_current or signed_ecs_requalification_required
