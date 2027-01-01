"""S05 signed ECS, rollover, cross-zone and encrypted scope observations."""

import json
from compare import ROOT
from check_bind_ipv6_forwarding import verify_ecs_matrix
from check_bind_ksk import verify_record as verify_bind_ksk
from verify_cross_zone_dnssec import verify as verify_cross_zone
from observe_bind_ecs_views import verify as verify_bind_ecs_cache
from check_signed_ecs_overlap import (
    SOURCES as SIGNED_ECS_SOURCES,
    verify as verify_signed_ecs_overlap,
)
from check_original_signed_ecs import verify as verify_original_signed_ecs
from runtime_source import same_runtime_source, validate_runtime_source
from reviewed_evidence import verify_group


def verify():
    s05 = ROOT / 'evidence/s05'
    latest_source_commit = json.loads(
        (s05 / 'pq-dnssec-cross-zone-846eb95-a.json').read_bytes())['source_commit']
    latest_source_current = same_runtime_source(ROOT, latest_source_commit, 'HEAD')
    bind_ecs_paths = [s05 / f'pq-dnssec-bind-family-{family}-09e2f5f.json' for family in (0, 4, 6)]
    bind_ecs_paths += [s05 / f'pq-dnssec-bind-views-{family}-415bd15.json' for family in (4, 6)]
    verify_group(ROOT, bind_ecs_paths, 'bbb5498818cc0cde4b892297ba5be78e718e20af63fb420c8045bcbba66714f8',
                 'S05 BIND signed ECS and shared policy views')
    bind_ecs = [json.loads(path.read_bytes()) for path in bind_ecs_paths]
    verify_ecs_matrix(bind_ecs[0], bind_ecs[1:3], bind_ecs[3:], json.loads((s05 / 'pq-dnssec-bind-ipv6-23bea84.json').read_bytes()), require_current=False)
    print('S05 BIND matched 384 single-view replies and 192 shared-view reads for algorithm 18 over IPv6 DoT and DoH.')

    bind_cache_path = s05 / 'resolver-bind-ecs-cache-7ea55cb.json'
    verify_group(ROOT, [bind_cache_path], 'ae01dce4723ed28a80f840d6083c33ae8a498b1b62d01be8b7c77bdca69cd67f',
                 'S05 BIND ECS cache entry selection across policy views')
    verify_bind_ecs_cache(json.loads(bind_cache_path.read_bytes()), require_current=False)
    print('S05 BIND cache observer verified route-local selection for 192 signed ECS lookups.')

    bind_ksk_path = s05 / 'pq-dnssec-bind-ksk-cb3c5cc.json'
    verify_group(ROOT, [bind_ksk_path], '63e78388c8d8ba530efdbbc5cb191d589a4fe8eeb4d9c17009e881f77300a9ff',
                 'S05 BIND ML-DSA-44 KSK rollover')
    verify_bind_ksk(json.loads(bind_ksk_path.read_bytes()))
    print('S05 BIND ML-DSA-44 KSK rollover verified overlap, retirement, failure expiry and repair in two daemon runs.')

    bind_ksk_encrypted_path = s05 / 'pq-dnssec-bind-ksk-encrypted-5fe8c5f.json'
    verify_group(ROOT, [bind_ksk_encrypted_path], '5bd8fc1b83ad9442b58d664f04ff169bc9b59d91fc0a9f8f0f148c4f016a09e5',
                 'S05 BIND encrypted ML-DSA-44 rollover and signed denial')
    verify_bind_ksk(json.loads(bind_ksk_encrypted_path.read_bytes()))
    print('S05 BIND encrypted KSK rollover verified positive and signed denial replies over DoT and HTTP/2 DoH.')

    bind_ksk_nsec3_path = s05 / 'pq-dnssec-bind-ksk-nsec3-0ead5a3.json'
    verify_group(ROOT, [bind_ksk_nsec3_path], '145070dfd2e95a21a4f9728a3fff1cf6fbd9bc30d33cb7bf6c97d7c7b3da5810',
                 'S05 BIND NSEC3 during encrypted ML-DSA-44 rollover')
    verify_bind_ksk(json.loads(bind_ksk_nsec3_path.read_bytes()))
    print('S05 BIND NSEC3 rollover verified 180 positive, denial and failure replies over DoT and HTTP/2 DoH.')

    bind_ksk_views_path = s05 / 'pq-dnssec-bind-ksk-views-921e83b.json'
    verify_group(ROOT, [bind_ksk_views_path], 'b01eb360f2bd43ced4ae2820d028063f666b3e7ac781b5c2a8c24df16d79e3df',
                 'S05 BIND encrypted ML-DSA-44 rollover across ordinary and strict views')
    verify_bind_ksk(json.loads(bind_ksk_views_path.read_bytes()))
    print('S05 BIND mixed-view rollover verified 360 replies and isolated cold peer work in both priming orders.')

    bind_ksk_reuse_path = s05 / 'pq-dnssec-bind-ksk-reuse-881e73b.json'
    verify_group(ROOT, [bind_ksk_reuse_path], '4dd1560452e1a552ffdd253616ec1b1aea4d39aeaef45be6ae2ef3aa077394da',
                 'S05 BIND NSEC3 rollover with response-local DNSKEY reuse')
    verify_bind_ksk(json.loads(bind_ksk_reuse_path.read_bytes()))
    print('S05 BIND authenticated-DNSKEY reuse replay verified 360 replies through mixed-view rollover.')

    cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-0ead5a3-{run}.json' for run in ('a', 'b')]
    verify_group(ROOT, cross_zone_paths, '3bda2a61794d859b14ab65df3acb23484b84f27fa6eff9cef89709aa6fd44424',
                 'S05 PowerDNS and Rust cross-zone DNSSEC aliases')
    verify_cross_zone(*(json.loads(path.read_bytes()) for path in cross_zone_paths))
    print('S05 PowerDNS and Rust cross-zone runs matched 120 typed replies and repeated the peer observations.')

    current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-c1de0ef-{run}.json' for run in ('a', 'b')]
    verify_group(ROOT, current_cross_zone_paths, '144fdd46edea343a601db29a3b71d692feeadd1a111d908083b8256d7b0129aa',
                 'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
    verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
    print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')

    current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-295f8ad-{run}.json' for run in ('a', 'b')]
    verify_group(ROOT, current_cross_zone_paths, 'e0f92db6819b45b6e4f87e1d5300ca7015e4707d129da8b0fc76cb94aafc85d4',
                 'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
    verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
    print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')

    current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-a3d859a-{run}.json' for run in ('a', 'b')]
    verify_group(ROOT, current_cross_zone_paths, '960201085a8d83905ae1b02d3953595570a4c607fb6d89c3d8f16e3e0c16250b',
                 'S05 historical-source PowerDNS and Rust cross-zone DNSSEC aliases')
    verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths))
    print('S05 historical-source cross-zone runs matched 120 typed replies and repeated the peer observations.')
    for path in current_cross_zone_paths:
        replay = json.loads(path.read_bytes())
        validate_runtime_source(replay['runtime_source'], ROOT, replay['source_commit'], require_current=False)

    requalification_required = False
    for revision, digest, expected_current in (
            ('f81a7e3', 'f6844b35863af2aed07457c8d69ebb1963c78749c7e739dc557356ee2d2e88c7', False),
            ('68700e9', 'efdc339167c6e4f6dc0b117ec9874a786e6f31d15823fcbcdbc68a77c6041ac5', False),
            ('06127c1', '50cbfb02491986a3308ca8d7be7de981eadea20c4bd49ab777b04fe7d92b34dd', False),
            ('608c18b', '1083f012892bda85da4aec98ef82c53ce2f251435299635ae773e37ed21d01f2', False),
            ('d91aae8', '26d1008e1c9b4f46329bf166031f2a6003e1f56da660cc0867c5974afa50c2bb', False),
            ('a7330b6', '8c01782f381a1311c62a8950f54d319e4ba3a7056d6dd9c65678a1e0facbefe5', False),
            ('0ffdc97', '6a716136547c18a668549a7f4870789f9c46c78a8f8888d74be7aa0e71c6d89a', False),
            ('c1ee97d', '3f55cd3a8a91c2318f8fe4673ba9d106e58df83c6e11fedac36f2d70c3415428', False),
            ('bc8be5d', '2c09e6d006fa5443d95e6f7bcd7ca81c429ca90b2d1481056874b25d35db3ec3', False),
            ('6e772bd', '1c5de15105dee245198f331fb37a2e1868bcb9894c0186a7042c5d0c2e554911', False),
            ('97b09ef', '4272e6076aeff9e0f96cc377fa89c10545d4fd5385ea0f67cea815db33b3fdef', False),
            ('83de083', '586d9afdeaba9db786b697353f860d271fc6e6e563300ef0c26a743ca64bf96c', False),
            ('b142287', 'f9efd4d73ec378f54819af4d21bbfa1f563de5722302f0aff89aad62ca0fa831', False),
            ('ee75756', '26d0f89a47e95ab8fb9e3f75dfa017a12b1cf31e939db4ef36f3537e9ee6ad65', False),
            ('846eb95', '82c158a676934f1e161111bd663cd579b4c73672993da7d395c43ffe01cc1387', True)):
        current_cross_zone_paths = [s05 / f'pq-dnssec-cross-zone-{revision}-{run}.json' for run in ('a', 'b')]
        current = expected_current and latest_source_current
        requalification_required |= expected_current and not current
        verify_group(ROOT, current_cross_zone_paths, digest,
                     'S05 source-bound PowerDNS and Rust cross-zone DNSSEC aliases')
        verify_cross_zone(*(json.loads(path.read_bytes()) for path in current_cross_zone_paths),
                          require_refresh=expected_current)
        print('S05 source-bound cross-zone runs matched 120 typed replies and repeated the peer observations.')
        for path in current_cross_zone_paths:
            replay = json.loads(path.read_bytes())
            validate_runtime_source(replay['runtime_source'], ROOT, replay['source_commit'], require_current=current)

    signed_overlap_path = s05 / 'resolver-signed-ecs-overlap-58c9b2c.json'
    verify_group(ROOT, [signed_overlap_path], '244cc28c0fa7b6e6f0c81577e5d378536e86e5f22737823dbadf3c63c85974cc',
                 'S05 signed ECS overlap and expiry across two DoT views')
    verify_signed_ecs_overlap(json.loads(signed_overlap_path.read_bytes()), require_current=False,
                              require_wire=False)
    print('S05 signed DoT ECS overlap and expiry passed 128 reads and matched 64 cache observations.')

    for profile, digest in [
            ('doh-overlap', '94d30590a673d7ec5f9f803e29b0494ab27bc3c4fe6e43055e25f405cbb1f8eb'),
            ('doh-exact', '2febbb1d03eb60fc82d49df04a8906ebd5930543bbcbc715c728f876f57c347a'),
            ('dot-exact', 'b68bb342c287dbd5bc522944535eb479aa6c18db8d2e722d5ade779286646fc2')]:
        path = s05 / f'resolver-signed-ecs-{profile}-84b98c6.json'
        verify_group(ROOT, [path], digest, f'S05 signed ECS {profile}')
        verify_signed_ecs_overlap(json.loads(path.read_bytes()), require_current=False, require_wire=False)
    print('S05 signed DoH overlap and encrypted exact-source selection passed 288 reads and 144 cache observations.')

    for transport, digest in [
            ('dot', '1934edad23d7b7ca0062664d0c00ea779e416bf7310e670dc408f2a94ae026d2'),
            ('doh', '5ee12c0c75a15bd8ed272262c37e86b1d8f2f464c0b97082c55e49df73549c26')]:
        path = s05 / f'resolver-signed-ecs-overlap-{transport}-999407e.json'
        verify_group(ROOT, [path], digest, f'S05 signed {transport} ECS overlap after DS signal reuse')
        replay = json.loads(path.read_bytes())
        verify_signed_ecs_overlap(replay, require_current=False)
        for role in ('stock', 'observer'):
            for trial in replay[role]['trials']:
                counts = [sum(row['source'] == source for row in trial['queries']) for source in SIGNED_ECS_SOURCES]
                if counts != [16, 16]:
                    raise ValueError(f'S05 signed {transport} ECS peer work differs after DS signal reuse')
    print('Historical S05 signed encrypted overlap retained both views and reduced the strict view to 16 cold peer queries.')

    signed_ecs_profiles = (
        ('3db1b1af05ea6c570453508df5c8d0dbce92cd97', ('overlap', 'exact'),
         'd682b5c97c0661a846892e506b5dac540da9e566b2c93cfa74c2caa0e2b465e4', False),
        ('5747c3077eb33d3a647b26b34b5a77313354c454', ('zero-cap',),
         '5997788b4515ad4972cebd3773f65ea54413ec5a47c4cf14c35063bcbd452844', False),
        ('196b29747c1e6056520baef1568ce790f89f4462', ('zero-cap',),
         '23739de3bff442ea5f1e4ef6160fe8f6b0bc501b37f91ddcd623cd7fbf15b13a', False),
        ('6d93efffbdf1ceafe798bf1adc19cf802d8a46a1', ('overlap', 'exact', 'zero-cap'),
         '388cb8c9d9876f8ef9fbf6301d9d2ba643068eb5403a1684df9e24911e927822', False),
        ('d0e5bc0b72ead3807dd3221f1596df6d01d6ebc4', ('overlap', 'exact', 'zero-cap'),
         'd51a309f9f9b63751a77212a5b2a51bdd974aec4925b4e67dae032f42a0b93f9', False),
        ('295f8adb4128ef15a65f16091648c494416a7314', ('overlap', 'exact', 'zero-cap'),
         'e545ddce4a5c7e2029326aeddaacf2f377b580eb789fad84db37041e9e753285', False),
        ('a3d859a752b1707331e077768235030eb246d8b8', ('overlap', 'exact', 'zero-cap'),
         '20c840f3b11e5b59b713ecfa2a54ed34942c67fab47a08c95d4aaf783e5108ab', False),
        ('f81a7e32ed880c0b0cdca7ba3b3667b4126a1f05', ('overlap', 'exact', 'zero-cap'),
         'ac8b1ae7ba7faf4662b0c71b8605e0a093014e6a36b88440ffce5bb5cfe2313d', False),
        ('68700e9a678ef7210f8fe5c0a155d46631fb4cff', ('overlap', 'exact', 'zero-cap'),
         '5d2e974d0108d07bb68810f9e0ab2a4edd4fda7d077c6d02aadb1f1cf786809d', False),
    )
    for revision, schedules, digest, expected_current in signed_ecs_profiles:
        current = expected_current and latest_source_current
        requalification_required |= expected_current and not current
        profiles = [(transport, schedule) for transport in ('dot', 'doh') for schedule in schedules]
        paths = [s05 / f'resolver-signed-ecs-{transport}-{schedule}-{revision[:7]}.json'
                 for transport, schedule in profiles]
        verify_group(ROOT, paths, digest, f'S05 signed encrypted ECS matrix at {revision[:7]}')
        daemons = {'stock': set(), 'observer': set()}
        processes = set()
        replies = snapshots = 0
        for path, (transport, schedule) in zip(paths, profiles, strict=True):
            replay = json.loads(path.read_bytes())
            if (replay['transport'], replay['schedule'], replay['source_commit']) != (transport, schedule, revision):
                raise ValueError('S05 signed encrypted ECS matrix profile or source differs')
            verify_signed_ecs_overlap(replay, require_current=current)
            expected = {'overlap': 16, 'exact': 24, 'zero-cap': 8}[schedule]
            for role, digests in daemons.items():
                digests.add(replay[role]['daemon_sha256'])
                for trial in replay[role]['trials']:
                    pid = trial['daemon_pid']
                    if pid in processes:
                        raise ValueError('S05 signed encrypted ECS reused a daemon process across profiles')
                    processes.add(pid)
                    replies += len(trial['replies'])
                    snapshots += len(trial['cache'])
                    if any(sum(row['source'] == source for row in trial['queries']) != expected
                           for source in SIGNED_ECS_SOURCES):
                        raise ValueError(f'S05 signed {transport} {schedule} ECS cold peer work differs')
        if any(len(digests) != 1 for digests in daemons.values()):
            raise ValueError('S05 signed encrypted ECS used multiple executables for the same role')
        print(f'S05 signed encrypted ECS at {revision[:7]} verified {replies} replies and {snapshots} cache observations.')

    original_signed_ecs_path = s05 / 'resolver-original-signed-ecs-5de1604.json'
    verify_group(ROOT, [original_signed_ecs_path], '05b8b72f26e4e04d9e1f13a8b9452e265dc3a2d372498318d5ac625f8de83dec',
                 'S05 pinned Technitium signed encrypted ECS comparison')
    verify_original_signed_ecs(json.loads(original_signed_ecs_path.read_bytes()))
    print('S05 pinned Technitium signed DoT and DoH verified 208 replies and cache observations in 48 processes.')
    original_signed_ecs_rerun = s05 / 'resolver-original-signed-ecs-3db1b1a.json'
    verify_group(ROOT, [original_signed_ecs_rerun], '4fe217bc4d2fa3f98f2f1c584fd62e2ced8a54ee92ea792c953e83f4c251a00e',
                 'S05 pinned Technitium signed encrypted ECS comparison rerun')
    verify_original_signed_ecs(json.loads(original_signed_ecs_rerun.read_bytes()))
    original_signed_ecs_zero_cap = s05 / 'resolver-original-signed-ecs-zero-cap-5747c30.json'
    verify_group(ROOT, [original_signed_ecs_zero_cap], 'ef03ceb6f0e07795228fda4036300f467b409ab711d85cd8983aa191d0d8556d',
                 'S05 pinned Technitium signed encrypted ECS zero-cap comparison')
    verify_original_signed_ecs(json.loads(original_signed_ecs_zero_cap.read_bytes()))
    print('S05 pinned Technitium verified 48 signed zero-cap replies and cache observations.')
    return requalification_required
