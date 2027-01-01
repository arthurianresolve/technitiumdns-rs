"""Bind signed cache replays to the separately captured forwarder and observer builds."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source


ROOT = Path(__file__).resolve().parents[2]
S05 = ROOT / 'evidence/s05'
ARCHIVE = S05 / 'cache-signed-06127c1f'
ARCHIVE_DIGESTS = {
    'private-routes': '6381330de763aaf8f1e1395d6ec7b7e02391a79c405ff6fa092f18222e60c797',
    'private-tcp-routes': '9e06521d3a8a1bc6e80568e034130c09f94ece03ac285634a42e0c1d138177f5',
    'private-additional-routes': 'c56607227e6ae085d41377333b99ec4951970f4805c212c1e57eae385789aefa',
    'udp-checked-ecs-cache': '67d1f05ac480b0ca2006cb43b0a5709473fb9059a8830cd5a652dbfe9eb089ca',
    'iterative-cache-boundary': '82532c62b166ffed40e6b666a4cd627501b52bc957c5b57425f9041c094484a0'
}
PRE_LIFETIME = S05 / 'cache-signed-608c18b5'
PRE_LIFETIME_DIGESTS = {
    'private-routes': '980c7b239fd554f73b63b5dfb15359b2738499cdd440dc3e117c5ca318ac6367',
    'private-tcp-routes': '3cead222dc26aadd0953bbf71d46ea3315b20b5e5ed4e033f342402b3a9d5137',
    'private-additional-routes': '312db3ac6d1aaf9ea71378ef3c382b5635e1cedb50b0dc2b5219e724bd48ce25',
    'udp-checked-ecs-cache': '31b32b14f100fb246c228294ccea9510589fa26116cb1cf07c5f3506f1f88fa5',
    'iterative-cache-boundary': '16bc3b0a5d598482f4974129a2979c007c3867ab7c724dce543b85cb746a9c6e'
}
PRE_EXPIRY = S05 / 'cache-signed-d91aae8d'
PRE_EXPIRY_DIGESTS = {
    'private-routes': 'a0a5fa74d76181e3da025529ef15b5092e54e99a0a9d126cd27341a448121fe4',
    'private-tcp-routes': 'aae76b413b68071c1df35199e1fe69bc72b688bd16f74a8a0db623256ee483b5',
    'private-additional-routes': 'f6aa152bcb6fdf4248fb0c96b5444e952be7f407db908900a90b3b1b4f54c5ba',
    'udp-checked-ecs-cache': '934a538cf197f5a13876a16f389969a6dbb806df0ca529489c12c79faedcedf6',
    'iterative-cache-boundary': '6582353f453fd212e793fc1d08f3b1d671c28715caabe7aa1f863656362cbf69'
}
PRE_Q046 = S05 / 'cache-signed-a7330b6f'
PRE_Q046_DIGESTS = {
    'private-routes': '13525dc677a05fbb40cba03aa0382a387792665010de51764a92b41b0fafca24',
    'private-tcp-routes': '11ad7a15cf44bfcf64c07400bc298e54436acca782a3fc7fbaf32897c9787b9c',
    'private-additional-routes': '58095462deab7dc15e1a23f93a4df82b3a27fe2548a5d764f1325b8a614d4490',
    'udp-checked-ecs-cache': '04e7f2354338e9c377c15ef279f078286d53f464e8bf439cd9b27756cf5bc3fe',
    'iterative-cache-boundary': '2c4e0d48a4f29f686fccf52e96c41b345e08564da954a5385fe7d5083d441a1e'
}

PRE_REFRESH = S05 / 'cache-signed-68dc24e0'
PRE_REFRESH_DIGESTS = {
    'private-routes': '8eee2c2525058676844e7e98b36d5a274f096be25788f288e8ef58b982b93001',
    'private-tcp-routes': '5fbef367260f0ad4bb908d13f311a528b630352f0307e992906aba4f22c71794',
    'private-additional-routes': '07b0c7b41a614ba08e53bb1f8b0d31be697ae9929e199121d0c4ec5335b81420',
    'udp-checked-ecs-cache': 'e0461600c20b33bd5799a0d67ff9d2eca3afcb43f058e94d61ea033e971b3342',
    'iterative-cache-boundary': '8cc177a93650d97f4c7d252fbb604e6fff86c1302b2237410d3a2843ca5c1171',
}
PRE_RELOAD = S05 / 'cache-signed-0ffdc971'
PRE_RELOAD_DIGESTS = {
    'private-routes': '5cbbb3ce453014bbac909884d7c4502f8301608b8d89ca8682f7a6bccd64197f',
    'private-tcp-routes': '16e9c4523dd6206a6c98de8de4c100b2c9e77f81c5cb01e4c138d005b4caaebc',
    'private-additional-routes': '3c080a210d46dc386c79766ffcbbef6d0c9fe4818ae90967d2b7b3145a8fdfc2',
    'udp-checked-ecs-cache': 'd3c2896232e8be12f12f05baaea58c1948352221984ee0a8d1b52492074ac581',
    'iterative-cache-boundary': 'd1ffbb13b29207aa62267bfb9ee0d6b0d38d6c43ddc230801af93073a961b540',
}
PRE_ACCOUNTING = S05 / 'cache-signed-c1ee97d7'
PRE_ACCOUNTING_DIGESTS = {
    'private-routes': 'ffa0d4b94287042b511193a46218aa62fd24b249f34507b4a5a3e6c82c78a2d5',
    'private-tcp-routes': '550265f6c61154a0e508a4cb7746f94b3ed529e791ba3ea996d20607b0f33101',
    'private-additional-routes': '30431c5872aa58a4097bb273691059d88c6369b5c90dc8069be666b414735d9f',
    'udp-checked-ecs-cache': '3fc8685eef3cc9d2a43f9b2bab352ae2c0cfc083df8c5f4356e98837a8c19719',
    'iterative-cache-boundary': 'c2a70696893918aceccd61420916ef7ace5353439bcfaaa616d365e72e9a722c',
}
PRE_DOH_BODY = S05 / 'cache-signed-bc8be5d9'
PRE_DOH_BODY_DIGESTS = {
    'private-routes': '5e5ae9d6bdc2ff7cf8819f587dab8ae095322b482bf62e623279db5ff62a80ea',
    'private-tcp-routes': 'e9ee9d868d7e8a4789c501fcc93cb9d223bdfde059db3766b8466abbb24636d1',
    'private-additional-routes': '25043b9e29c73c29a9538fe73897692450efc73e8b99d5a45bb01353c443e3fd',
    'udp-checked-ecs-cache': 'c5503516db50f6d516d49244f6747a3aff781e8270c836f2fad662aa9999c344',
    'iterative-cache-boundary': '159ab3d699ceb8c9b8e69b34e5f2eabf59a4007c83bff90115b6412b9b4919f5',
}
PRE_DNSCRYPT_OWNERSHIP = S05 / 'cache-signed-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_DIGESTS = {
    'private-routes': 'd3dba16088d1517b7c7a827a29dd097a7541647b3f703137c8cda45e18181584',
    'private-tcp-routes': 'ae41b96c89751627167f447e39515e4c046908a4b727057170e035459a44ec3c',
    'private-additional-routes': 'f65a22becea8e80c75a0181e880b834adff869f3a6dcb0f3b591ef09f3719095',
    'udp-checked-ecs-cache': 'cd00f56aa23953d77d6c2a42ead7ef6cf37a11472250b554eab2f01ec5909e4d',
    'iterative-cache-boundary': '15217b4a3d72af9a576b75ec723248a1dfab02b543342976e6239cf779636a29',
}
PRE_PERSISTENCE = S05 / 'cache-signed-97b09ef5'
PRE_PERSISTENCE_DIGESTS = {
    'private-routes': '52c3e14bfe1c1bceb1d24c050838e1b1b6678f91a41082f6d0eb62b288dff259',
    'private-tcp-routes': 'c05113ced87f73cc0cecef179fdd0c99f4e10bb0073fc39e32194302f96190ea',
    'private-additional-routes': 'fc32b56691467759c14fa290e7d079c0d5edbae51ac432177b8b110eb195b654',
    'udp-checked-ecs-cache': 'b3b159fbfc3445c5ae33fc10a68d61e94cd101038b4c24c05c69192a1c5e41b8',
    'iterative-cache-boundary': 'be6bdbb264e58cd3ddd85dea436e89ef484bb703489614a403e70a804506f30e',
}
PRE_NATIVE_QUIC = S05 / 'cache-signed-83de0832'
PRE_NATIVE_QUIC_DIGESTS = {
    'private-routes': '4819a7ba41d113490495e423773df5683784a3d80ee20d2293dff2b5ffe5d184',
    'private-tcp-routes': '3787ace7a432a0159f424e41a5f9ab141f69d9b0eb3b28b674de6b7561412643',
    'private-additional-routes': 'cd468d6ac2db1ae52f6e972c1b3d45cc5bbebf530f9906afa7302ceeda629531',
    'udp-checked-ecs-cache': 'e4c8e04f5f32a1196452986b2f4dbf45234ccd59c780d9720040a52537eab733',
    'iterative-cache-boundary': '089a95bb4147b25c19b8a9f2c57d880ba25a4a10e8b2abcf4514d71661845dc1',
}
PRE_INDEXED_CACHE = S05 / 'cache-signed-b142287c'
PRE_INDEXED_CACHE_DIGESTS = {
    'private-routes': '08d16613dd9d5fbe2bb3dde6f050c56b6e04a545635990687eca89a94355ebfa',
    'private-tcp-routes': '8ce7b2056927928b33053e8a13e6cfc59cb59ff40bb9bed22284b450cd7af45a',
    'private-additional-routes': 'c0c3c9d763abb736fb699a553fbb222896c1aaa8bf6c27cf1cc6e1acd72e8c06',
    'udp-checked-ecs-cache': 'e81ca344d867cfea16e9c0798343c78559070e80d09fa69ead2272b20d10d40b',
    'iterative-cache-boundary': 'f933a1d2de1aefb0d244c6289842bbce3446d3fe1e10d11689593e7733b689d0',
}
PRE_CURRENT = S05 / 'cache-signed-c76eb208'
PRE_CURRENT_DIGESTS = {
    'private-routes': 'c4863edb4adc8189140a2eecd4a05a004afc443a0da5a8ba327204d2a17f64d2',
    'private-tcp-routes': 'd8bd473a42e696187984ba8120cdd9024af8c06c9e0bc2185ed15407c9fc0e55',
    'private-additional-routes': 'f324b78af2d88a0a897a8e332bb2c5e1d8fc55be6efd52d72e8834ca4eff44f3',
    'udp-checked-ecs-cache': '42b1aaf9904849eaf6f861abfdb825d7a33cb7639a2defdeefa456390ad3ff59',
    'iterative-cache-boundary': '95115c3096bf1435282998872ed4a3fdfcac0c474391f6003cea940210370df7',
}

# The c76 cohort stays available for archive-mode checks. New private-route
# captures bind the current integrated-authority daemon and peer to the
# independently qualified S05 cache observer build.
CURRENT = PRE_CURRENT
DIGESTS = PRE_CURRENT_DIGESTS
CURRENT_PRIVATE_ROUTES = S05 / 'cache-signed-e9f2c737'
CURRENT_PRIVATE_ROUTE_DIGESTS = {
    'private-routes': '309e7a4ae374884642b9311c4793821427ec24479fcd7e392bdd9789f6d0bcd6',
    'private-tcp-routes': '4253ec2153eaa040aaa12f4dd65fe81e31f3ff48a26cdaf2d7fd760be575770e',
    'private-additional-routes': '8f653897c950c8a5c97230ccee0e1d46860c7ee691ef2f7159564621cf5c4f66',
}
CURRENT_SIGNED_CACHE_SCHEDULES = S05 / 'cache-signed-4a6d7a9b'
CURRENT_SIGNED_CACHE_DIGESTS = {
    'udp-checked-ecs-cache': '8c21d53410bab0388d5e4363ab785f076d24722830652d4ef02bd883171dbb91',
    'iterative-cache-boundary': 'e7bdc02595bf04bdb4f6b3b0597a7e420efb109bcf2a75a62dd832b6d28e474e',
}
CURRENT_SOURCE_COMMIT = 'e9f2c737cbf198569c15945f2f19ea7e67d2c62d'
CURRENT_AUTHORITY_BUILD = S05 / 'integrated-current-e9f2c737/build.json'
CURRENT_AUTHORITY_BUILD_SHA256 = 'bbdc39fb946b8acc7c97388de23dc003f945a55a467528a809c695c2367b4be9'
CURRENT_CACHE_REPORT = S05 / 'cache-state-7d1aba8e/report.json'
CURRENT_CACHE_REPORT_SHA256 = 'ef26fa6f33e87bc15f47d556b33527b674b35a190cd242563830cddd2d02ec8a'


def pinned(path, digest):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'signed cache input changed: {path.name}')
    return data


def verify_archive(name):
    """Pin each historical capture to its original forwarder and cache observer."""
    pinned(PRE_CURRENT / (name + '.json.gz'), PRE_CURRENT_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-c76eb208/build.json',
           '153fee5e171cf901fdb0f84a90b2103ee3018816646fb0c6302f4ad4f359f88d')
    pinned(S05 / 'cache-state-eca66a1b/report.json',
           '517eba4f97797caa14652bbb878aa1d33c3cb15eb902ef6e17d01dfd63ff7db0')
    pinned(PRE_DOH_BODY / (name + '.json.gz'), PRE_DOH_BODY_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-bc8be5d9/build.json',
           '1be100c94206864a584abde6832009baffaf01bd4453ac7db503d99be7787d9a')
    pinned(S05 / 'cache-state-bc8be5d9/report.json',
           '08bef7e395d04bd93ba56ced7723fa2d5780a795f14b36e2ae5f10de0d5b021e')
    pinned(PRE_DNSCRYPT_OWNERSHIP / (name + '.json.gz'), PRE_DNSCRYPT_OWNERSHIP_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-6e772bdb/build.json',
           '432c91b78b517ceb007bccf97127e7418d83d6415cfba20e20f508c0113d8b3c')
    pinned(S05 / 'cache-state-6e772bdb/report.json',
           'd240ca18a04bba18ff5efb74dc6332d59051c83c248dced5b2a015ce8d0a85a8')
    pinned(PRE_PERSISTENCE / (name + '.json.gz'), PRE_PERSISTENCE_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-97b09ef5/build.json',
           '7caa49b1d7c1dd270f196812f266d1e8f1f7ed92edde3cd05c3e4295265c3256')
    pinned(S05 / 'cache-state-97b09ef5/report.json',
           'b744b255df6148cbe9522b5746c0318d64ce03517b4a2b3ba5ddb0bd8da715ea')
    pinned(PRE_NATIVE_QUIC / (name + '.json.gz'), PRE_NATIVE_QUIC_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-83de0832/build.json',
           'e350ef981cc68716e830929dde694e2735a017f684a7a235e0c8a53d8da98565')
    pinned(S05 / 'cache-state-83de0832/report.json',
           'f1ef230c86a08270b9431023322442ed68e102fc7a234146ccc91e4191adfa5b')
    pinned(PRE_INDEXED_CACHE / (name + '.json.gz'), PRE_INDEXED_CACHE_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-b142287c/build.json',
           '8685435fd89f4686af854436ffb7ab5f0d72497381a875d2e944cabb0cc69848')
    pinned(S05 / 'cache-state-b142287c/report.json',
           '678c1078974d574d5557f4937754bc330a0fe47e55fc3bdbe5ea115103b19ba4')
    pinned(PRE_ACCOUNTING / (name + '.json.gz'), PRE_ACCOUNTING_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-c1ee97d7/build.json',
           '2cb648a44ab45ad612a6b319edca463d608d7c54c826e7e63fa545f0b7004ee5')
    pinned(S05 / 'cache-state-c1ee97d7/report.json',
           '67d8a2f9d790e8531f889f69c9068bd775af176f8648d2d19f7cad552f7f0a90')
    pinned(PRE_RELOAD / (name + '.json.gz'), PRE_RELOAD_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-0ffdc971/build.json',
           'c4a873e01c75d191bb2c8dac30b736aba0b423316b0f598fbab3970601678290')
    pinned(S05 / 'cache-state-0ffdc971/report.json',
           'e69249c67119502220d3364b1b6ea4395d66d775eb05d97f7c9c152261cf4091')
    pinned(PRE_REFRESH / (name + '.json.gz'), PRE_REFRESH_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-68dc24e0/build.json',
           'b0b1acaaeae4a51f9f04b41273ec59628927003905f3333ad581af7d653570d7')
    pinned(S05 / 'cache-state-68dc24e0/report.json',
           '89afcf529134340e3c2289da2158a025c637d7e8892834af1a7333773a87edd8')
    pinned(PRE_Q046 / (name + '.json.gz'), PRE_Q046_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-a7330b6f/build.json',
           '5f34b4c6f0df17ece5fc9e2e331d7cf371cfe11bd3fd25dacf7a7363218ae8cc')
    pinned(S05 / 'cache-state-a7330b6f/report.json',
           'd994ddbc05bbcef3bc42e9283d1a42e96ceeba8179a08059df3fb74d811b0791')
    pinned(ARCHIVE / (name + '.json.gz'), ARCHIVE_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-06127c1f/build.json',
           '94c0bacdab4369b1f261e0cea5c07f5910d5269eb2a2eebcad4e7cb0b9b6e0d7')
    pinned(S05 / 'cache-state-5d958d51/report.json',
           '9c517cab49aed716494c63aff3109fb6917ba48143f9bac4493df72df788af27')
    pinned(PRE_LIFETIME / (name + '.json.gz'), PRE_LIFETIME_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-608c18b5/build.json',
           'd9c9aae580aac65e3a3f2aeac234c30a70e056ebcc9895e3415f0c8295c324da')
    pinned(S05 / 'cache-state-608c18b5/report.json',
           'a011c75952647d229a47aa34375bf42bc05797f423700188b03236702036d34a')
    pinned(PRE_EXPIRY / (name + '.json.gz'), PRE_EXPIRY_DIGESTS[name])
    pinned(S05 / 'integrated-forwarder-d91aae8d/build.json',
           '45c2a5e27b4a596980b3747f38afbeda68b6e42a8b2b697fa3e567225ca05d7c')
    pinned(S05 / 'cache-state-d91aae8d/report.json',
           '2dea7bc9ea63c554c10963e702d81bace6810342b962feb07e0e8576dfdc57f1')


def reports(folder, *, current):
    require(type(current) is bool, 'runtime qualification mode must be boolean')
    if current:
        require(folder.parent == S05 and folder.name in DIGESTS, 'unknown signed cache schedule')
        verify_archive(folder.name)
        package_root, digest = current_package(folder.name)
        raw = pinned(package_root / (folder.name + '.json.gz'), digest)
        records = json.loads(gzip.decompress(raw))
        require(set(records) == set(keys(folder.name)), 'signed cache capture missing or repeated')
        return records
    return {path.stem: json.loads(path.read_bytes()) for path in folder.glob('*.json')}


def current_package(name):
    """Select the latest reviewed capture available for a signed-cache schedule."""
    if name in CURRENT_PRIVATE_ROUTE_DIGESTS:
        return CURRENT_PRIVATE_ROUTES, CURRENT_PRIVATE_ROUTE_DIGESTS[name]
    if name in CURRENT_SIGNED_CACHE_DIGESTS:
        return CURRENT_SIGNED_CACHE_SCHEDULES, CURRENT_SIGNED_CACHE_DIGESTS[name]
    return CURRENT, DIGESTS[name]


def validate_build(record, variant, *, current, pinned_package=False):
    require(type(current) is bool, 'runtime qualification mode must be boolean')
    require(variant in ('stock', 'observer'), 'unknown signed cache role')
    require(type(pinned_package) is bool, 'pinned package mode must be boolean')
    if not current and not pinned_package:
        baseline = json.loads((S05 / 'pq-dnssec-policy-68700e9.json').read_bytes())['runs'][0]
        require(record['peer_sha256'] == baseline['peer_binary_sha256'] and
                (record['daemon_sha256'] == baseline['daemon_binary_sha256']) is (variant == 'stock'),
                'archived signed cache build identity differs')
        return
    forward, cache = check_binding(record, variant)
    qualify_runtime_source(forward['runtime_source'], ROOT, forward['peer_commit'],
                           require_current=current)
    qualify_runtime_source(cache['runtime_source'], ROOT, cache['producer_commit'],
                           require_current=current)
    for path, digest in record.get('source_sha256', {}).items():
        pinned(ROOT / path, digest)
    if 'collector_sha256' in record:
        pinned(ROOT / 'tools/reference/replay_private_ecs_routes.py', record['collector_sha256'])
        if 'exporter_sha256' in record:
            pinned(ROOT / 'tools/reference/export_private_ecs_routes.py', record['exporter_sha256'])
        if 'tcp_peer_sha256' in record:
            pinned(ROOT / 'tools/reference/s05_tcp_peer.py', record['tcp_peer_sha256'])


def check_binding(record, variant):
    """Compare pinned capture identities without granting current-runtime credit."""
    source_commit = record.get('source_commit')
    if (type(source_commit) is str and len(source_commit) == 40 and
            same_runtime_source(ROOT, source_commit, CURRENT_SOURCE_COMMIT)):
        forward = json.loads(pinned(CURRENT_AUTHORITY_BUILD, CURRENT_AUTHORITY_BUILD_SHA256))
        cache = json.loads(pinned(CURRENT_CACHE_REPORT, CURRENT_CACHE_REPORT_SHA256))['build']
        require(forward['source_commit'] == CURRENT_SOURCE_COMMIT,
                'current signed ECS authority source differs')
        forward = dict(forward, peer_commit=forward['source_commit'], signed=forward['daemon'])
    else:
        forward = json.loads(pinned(S05 / 'integrated-forwarder-c76eb208/build.json',
                                    '153fee5e171cf901fdb0f84a90b2103ee3018816646fb0c6302f4ad4f359f88d'))
        cache = json.loads(pinned(S05 / 'cache-state-eca66a1b/report.json',
                                  '517eba4f97797caa14652bbb878aa1d33c3cb15eb902ef6e17d01dfd63ff7db0'))['build']
    binary = forward['signed'] if variant == 'stock' else cache['observer']
    require(same_runtime_source(ROOT, record['source_commit'], forward['peer_commit']) and
            same_runtime_source(ROOT, record['source_commit'], cache['producer_commit']) and
            record['peer_sha256'] == forward['peer']['binary_sha256'] and
            record['daemon_sha256'] == binary['binary_sha256'] and
            record.get('overlay_sha256') == binary.get('overlay_sha256'),
            'signed cache executable or overlay differs from its measured build')
    return forward, cache


def keys(name):
    if name == 'iterative-cache-boundary':
        yield 'admission-build'
    for role in ('stock', 'observer'):
        for repeat in 'ab':
            yield f'{role}-{repeat}'


def package(folder):
    records = {key: json.loads((folder / f'{key}.json').read_bytes()) for key in keys(folder.name)}
    data = json.dumps(records, separators=(',', ':'), allow_nan=False).encode()
    require(not any(key in data for key in (b'/home/', b'/tmp/', b'/mnt/', b'"request_hex"', b'"response_hex"',
                    b'"query_hex"', b'"wire_hex"')), 'raw packet or private path in signed cache report')
    return gzip.compress(data, compresslevel=9, mtime=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path, help='directory of normalized reports grouped by schedule')
    parser.add_argument('--output', type=Path, help='write a new bundle instead of comparing to the published files')
    args = parser.parse_args()
    if args.output:
        args.output.mkdir()
    for name in DIGESTS:
        data = package(args.work / name)
        file = name + '.json.gz'
        if args.output:
            (args.output / file).write_bytes(data)
        else:
            package_root, digest = current_package(name)
            require(data == pinned(package_root / file, digest), f'{file} differs from retained inputs')
        print(name, hashlib.sha256(data).hexdigest())
