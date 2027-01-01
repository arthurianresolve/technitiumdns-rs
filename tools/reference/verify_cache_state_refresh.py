"""Qualify current cache schedules while retaining the broader integration gate."""

import argparse
import json
from pathlib import Path

import cache_state_refresh as case
from compare_policy_lists import require
from reviewed_evidence import verify_group

PREVIOUS = case.ROOT / 'evidence/s05/cache-state-current'
ACCOUNTING = case.ROOT / 'evidence/s05/cache-state-accounting-refresh'
MATERIAL = case.ROOT / 'evidence/s05/cache-state-material-refresh'
REFRESHED = case.ROOT / 'evidence/s05/cache-state-f698fba4'
REFRESHED_SHA = 'c2f34d1873bdb388a231942517c48b5617f5436cd14d3d021fecd42013c38356'
PRIOR_RUNTIME = case.ROOT / 'evidence/s05/cache-state-d08ea0f9'
PRIOR_RUNTIME_SHA = '4d4e7343036260b760bc426ccc25df3b00fafccf821a34a3d9530f483d4d78bf'
PRE_RESOURCE = case.ROOT / 'evidence/s05/cache-state-5d958d51'
PRE_RESOURCE_SHA = '54f0f66beb0819213ceb90b4e22af0146f725943cd8f899ee0f3e88298ad5f16'
PRE_TTL = case.ROOT / 'evidence/s05/cache-state-608c18b5'
PRE_TTL_SHA = 'b188589f4878630ec37b79e6a820c9ac3cfbca63ecbee24afecaa1c4b1dde5d0'
PRE_EXPIRY = case.ROOT / 'evidence/s05/cache-state-d91aae8d'
PRE_EXPIRY_SHA = '7401e19adb57b13c6a1a729be94f7fa41a3864f7039e1acf90633886ec47e226'
PRE_NATIVE4 = case.ROOT / 'evidence/s05/cache-state-a7330b6f'
PRE_NATIVE4_SHA = 'ff31bf6baeda8a1edb0eef276d38fca79472d637205e4a5e0147792ff76ac31d'
PRE_Q046 = case.ROOT / 'evidence/s05/cache-state-b272ca45'
PRE_Q046_SHA = '08435cc3146926ca226902f00f2aeda8ef7808af5e1216b62f0f82e9e98216b8'
PRE_SHUTDOWN = case.ROOT / 'evidence/s05/cache-state-68dc24e0'
PRE_SHUTDOWN_SHA = '8c01258a089918bf7c4b1048dfddc819ff036afd82de841682774a357b536963'
PRE_RELOAD = case.ROOT / 'evidence/s05/cache-state-0ffdc971'
PRE_RELOAD_SHA = 'c3e6a83d56016099b106a739c306f6f4527805793da5e765c8cb4d97749a0485'
PRE_ADMISSION = case.ROOT / 'evidence/s05/cache-state-1029825c'
PRE_ADMISSION_SHA = 'e056e89e04030c5de6773bf94aedfc590b13720a8e760cd403a3afe107236d97'
PRE_DESCRIPTORS = case.ROOT / 'evidence/s05/cache-state-7212323b'
PRE_DESCRIPTORS_SHA = '72b892383f8e8ac4bec8adbb96ae4080a1c01110345b65b3a2419e863b674c6b'
PRE_SOCKETS = case.ROOT / 'evidence/s05/cache-state-c1ee97d7'
PRE_SOCKETS_SHA = '62b0ff20c8b2aa153bae6f1ab0f86983dcf9e22f76d909bd100a85b3e1145343'
PRE_DEADLINES = case.ROOT / 'evidence/s05/cache-state-27f3905a'
PRE_DEADLINES_SHA = '57c22ac34f3caa0bc47d11ff58e6db68fc01d16bb1677d552ba2de582fa75732'
PRE_RESPONSE_MARGIN = case.ROOT / 'evidence/s05/cache-state-c2b04fd5'
PRE_RESPONSE_MARGIN_SHA = '1f50320473e2789b645046ddab8f36263a24a08ecd565c82f18a603e249ca5aa'
PRE_TARGET_MASK = case.ROOT / 'evidence/s05/cache-state-444142c3'
PRE_TARGET_MASK_SHA = '69122df4e68ca79478f537a5255110e82e574f5bd12f6f78fa44b643caa2efc1'
PRE_DOH_SESSIONS = case.ROOT / 'evidence/s05/cache-state-09b11c12'
PRE_DOH_SESSIONS_SHA = '621071b4469938e1095486353e134cf859f27985ceef1c8b7e597d2056f2ec2d'
PRE_SHARED_REPLY = case.ROOT / 'evidence/s05/cache-state-d6f56980'
PRE_SHARED_REPLY_SHA = 'b3b59f549c016b3a6d8eb142b3a02631e90ed6c0ee179d382350e0e72acb4fec'
PRE_BATCH = case.ROOT / 'evidence/s05/cache-state-6f9bd889'
PRE_BATCH_SHA = 'a12d05e329373e9cd3f3000ec0b5aa3ea41f124449b5b92d49b042eaf8d1c2d7'
PRE_SCHEMA_SIX = case.ROOT / 'evidence/s05/cache-state-f153c4c8'
PRE_SCHEMA_SIX_SHA = '6e2c5a12f3b3b2155428ec031ca019514b98cca750b5872cdbdbcc028bc2369c'
PRE_SCHEMA_SEVEN = case.ROOT / 'evidence/s05/cache-state-4d5426ec'
PRE_SCHEMA_SEVEN_SHA = 'eef0f24f009ce923758c28b3ad6985e547be58231c84750843d8da5ad9ced206'
PRE_DNSCRYPT_REPORT = case.ROOT / 'evidence/s05/cache-state-bc8be5d9'
PRE_DNSCRYPT_REPORT_SHA = 'a55b1d50bb934f8295b2072b7312bce54c9af054295a141780a8a7f72a132136'
PRE_HYBRID_INDEX = case.ROOT / 'evidence/s05/cache-state-21955374'
PRE_HYBRID_INDEX_SHA = '4bd0217ae980dfc06c34ed30d0dcf01182fc6cdf2234c8167661bcdebbe92bef'
PRE_NSEC3_DOCS = case.ROOT / 'evidence/s05/cache-state-95a8583c'
PRE_NSEC3_DOCS_SHA = '7eeaa8c5cdd382c9813cc35f637155c2950ad297e966a8b1130a674dadc0fef2'
PRE_HTTPS_ORIGIN = case.ROOT / 'evidence/s05/cache-state-f7ae5a15'
PRE_HTTPS_ORIGIN_SHA = '1c62ee4f1f2b0470dedc8dcc5e6eea31c2bb75b105539dab7d0718efeb001fd4'
PRE_DOH_BODY = case.ROOT / 'evidence/s05/cache-state-2f95645a'
PRE_DOH_BODY_SHA = '41f226d581084dbc5962ebc49297af6d5894799c49ff7aafab9514766ace68a8'
SIGNED_CACHE_PARENT = case.ROOT / 'evidence/s05/cache-state-6e772bdb'
SIGNED_CACHE_PARENT_SHA = 'bd530275f337aca02e1ad5ca4282405d9b8ccb7c1ff9bd9c0f7989c4944edc9e'
PRE_DNSCRYPT_OWNERSHIP = case.ROOT / 'evidence/s05/cache-state-5957fe79'
PRE_DNSCRYPT_OWNERSHIP_SHA = '9028130857fd717020d402da2304141fea210416ce2d9a24c6f5fa1b5a8a4daa'
PRE_PERSISTENCE = case.ROOT / 'evidence/s05/cache-state-97b09ef5'
PRE_PERSISTENCE_SHA = 'c73400001f77f5375e80e2cec20fd745020ace2ce8c075aa54e4426ab47194bb'
PRE_NATIVE_QUIC = case.ROOT / 'evidence/s05/cache-state-83de0832'
PRE_NATIVE_QUIC_SHA = '18d12bdd3eec9250459fd5f2eb1cadec74b35cc77aa7a71615fb89a47c8952e4'
PRE_AAAA = case.ROOT / 'evidence/s05/cache-state-ea0c373b'
PRE_AAAA_SHA = 'a79897c6e446492e957e5816f2efc6d58ffd449354e8b1ff17ad02afd448fd75'
PRE_REPORT_TEST = case.ROOT / 'evidence/s05/cache-state-6dff0228'
PRE_REPORT_TEST_SHA = '8c299c93b83b4f84ab6e469bc84f5d3963ce1be4db77bd15e74053a823e93908'
PRE_INDEXED_CACHE = case.ROOT / 'evidence/s05/cache-state-b142287c'
PRE_INDEXED_CACHE_SHA = 'ebecae02ef786050802414b4adaa135f36a8ba1ec1ab64c36747cb5d798220b7'
PREVIOUS_SOURCE = case.ROOT / 'evidence/s05/cache-state-eca66a1b'
PREVIOUS_SOURCE_SHA = '8200f9d708cf2311e14d2af736180d622d67e781214a4e14475bceea8bff5d42'
FOLDER = case.ROOT / 'evidence/s05/cache-state-7d1aba8e'
PREVIOUS_SHA = '75f49c919012a32f0219a98dd3bc712db61ad18a94f0ab9f38e8e29573df4b35'
ACCOUNTING_SHA = '225e62af23dbabeaf498aace9198febceadec3ceed30e9dc7992ea3dea8aa5e0'
MATERIAL_SHA = '584aacb738b4bb52566c1ef30ff9d1e794640e9fddb6c8736ad938c7f1aa5bf4'
GROUP_SHA = '951855572ae528e3af9b4a7b30bbf95af3caefdf85d341eef4a3eedc9f29b383'


def validate(report, *, current=True):
    count = case.validate(report, current=current)
    require(len(report['runs']) == 52 and sum(len(r['report'].get('process_ids', [r['report'].get('process_id')]))
            for r in report['runs']) == 72 and sum(len(r['snapshots']) for r in report['runs']) == 108,
            'cache refresh process or snapshot matrix differs')
    return count


def verify(*, current=True):
    require(type(current) is bool, 'cache-state qualification mode must be boolean')
    for folder, digest in (
            (PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA), (MATERIAL, MATERIAL_SHA),
            (REFRESHED, REFRESHED_SHA), (PRIOR_RUNTIME, PRIOR_RUNTIME_SHA),
            (PRE_RESOURCE, PRE_RESOURCE_SHA),
            (PRE_TTL, PRE_TTL_SHA),
            (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_NATIVE4, PRE_NATIVE4_SHA), (PRE_Q046, PRE_Q046_SHA),
            (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA),
            (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA), (PRE_SOCKETS, PRE_SOCKETS_SHA),
            (PRE_DEADLINES, PRE_DEADLINES_SHA),
            (PRE_RESPONSE_MARGIN, PRE_RESPONSE_MARGIN_SHA),
            (PRE_TARGET_MASK, PRE_TARGET_MASK_SHA),
            (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
            (PRE_SHARED_REPLY, PRE_SHARED_REPLY_SHA), (PRE_BATCH, PRE_BATCH_SHA),
            (PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA),
            (PRE_SCHEMA_SEVEN, PRE_SCHEMA_SEVEN_SHA),
            (PRE_DNSCRYPT_REPORT, PRE_DNSCRYPT_REPORT_SHA),
            (PRE_HYBRID_INDEX, PRE_HYBRID_INDEX_SHA),
            (PRE_NSEC3_DOCS, PRE_NSEC3_DOCS_SHA),
            (PRE_HTTPS_ORIGIN, PRE_HTTPS_ORIGIN_SHA),
            (PRE_DOH_BODY, PRE_DOH_BODY_SHA),
            (SIGNED_CACHE_PARENT, SIGNED_CACHE_PARENT_SHA),
            (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
            (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
            (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
            (PRE_AAAA, PRE_AAAA_SHA),
            (PRE_REPORT_TEST, PRE_REPORT_TEST_SHA),
            (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
            (PREVIOUS_SOURCE, PREVIOUS_SOURCE_SHA)):
        report = folder / 'report.json'
        verify_group(case.ROOT, [report], digest, folder.name)
        require(validate(json.loads(report.read_bytes()), current=False) == 13,
                f'archived {folder.name} matrix incomplete')
    require(GROUP_SHA is not None, 'cache-state refresh campaign not qualified')
    verify_group(case.ROOT, [FOLDER / 'report.json'], GROUP_SHA, 'current native cache-state comparison')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), current=current)


def audit(work, report):
    require(case.same(case.build_report(work), report), 'cache refresh report differs from retained artifacts')
    return validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path); parser.add_argument('--report', type=Path)
    parser.add_argument('--replay', action='store_true',
                        help='validate the frozen report and classify only runtime drift as exit 3')
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(audit(args.work.resolve(), report), 'cache-state suites raw audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        current = True
        if args.replay:
            from runtime_source import same_runtime_source

            report = json.loads((FOLDER / 'report.json').read_bytes())
            current = same_runtime_source(case.ROOT, report['build']['producer_commit'], 'HEAD')
        print(verify(current=current), 'cache-state suites verified; broader integration remains open.')
        if args.replay and not current:
            raise SystemExit(3)
