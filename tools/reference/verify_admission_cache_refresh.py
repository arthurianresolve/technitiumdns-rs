"""Qualify the current admission snapshot; independent review remains open."""

import argparse
import json
from pathlib import Path

import admission_cache_refresh as case
from compare_policy_lists import require
from reviewed_evidence import verify_group

PREVIOUS = case.ROOT / 'evidence/s05/admission-cache-current'
ACCOUNTING = case.ROOT / 'evidence/s05/admission-cache-accounting-refresh'
MATERIAL = case.ROOT / 'evidence/s05/admission-cache-material-refresh'
REFRESHED = case.ROOT / 'evidence/s05/admission-cache-f698fba4'
REFRESHED_SHA = '30d6328acd64ee0892179e2166382c9707a95f80a4eaf6bd9a402adb05396ce8'
PRIOR_RUNTIME = case.ROOT / 'evidence/s05/admission-cache-8c282fed'
PRIOR_RUNTIME_SHA = '43bbe7e29bcb5d2e28a9fea2dc46e917cac49627f3443ef09cd7ca518494ccd2'
PRE_RESOURCE = case.ROOT / 'evidence/s05/admission-cache-5d958d51'
PRE_RESOURCE_SHA = 'a4c083ffa562e89a41b3b4cd413e17cf9885a7108269a0d4894993c5135fdb17'
PRE_TTL = case.ROOT / 'evidence/s05/admission-cache-608c18b5'
PRE_TTL_SHA = 'e9de4f7d4a3cfde22d96c15ff3383de76d346d3b27af030996363ef0c6451927'
PRE_EXPIRY = case.ROOT / 'evidence/s05/admission-cache-d91aae8d'
PRE_EXPIRY_SHA = 'fb0cf2ea24b09820f6487ff97973f97b100069f2088cc47a27ca3ddd10eaff0c'
PRE_NATIVE4 = case.ROOT / 'evidence/s05/admission-cache-a7330b6f'
PRE_NATIVE4_SHA = '4da3d8257bb3fe3c44c98d45cae59429c005a2dfb1ff68e2f2b471262c0fc652'
PRE_Q046 = case.ROOT / 'evidence/s05/admission-cache-b272ca45'
PRE_Q046_SHA = 'a439227a2c981cc6e9181e234d311d2224fc1e1c7f2a5faa95eee0cb09d87786'
PRE_SHUTDOWN = case.ROOT / 'evidence/s05/admission-cache-68dc24e0'
PRE_SHUTDOWN_SHA = 'b9dfd2e1e35395511f2ad0719438961d46335aa0866e87edde3b3729c9ea6e8d'
PRE_RELOAD = case.ROOT / 'evidence/s05/admission-cache-0ffdc971'
PRE_RELOAD_SHA = '59eafa223bc45f01781b6bd79a0230893c29f7935435ea5f024e81069c0e2993'
PRE_ADMISSION = case.ROOT / 'evidence/s05/admission-cache-1029825c'
PRE_ADMISSION_SHA = '366460d6cbe645caa7082fa40652599f1e4c9a874ee8b4b36458ab9ee0aa1e80'
PRE_DESCRIPTORS = case.ROOT / 'evidence/s05/admission-cache-7212323b'
PRE_DESCRIPTORS_SHA = 'ca8513ad6aba8e1d038904ce8c96e0cc8046fbc1344eb9d8c0af03e1b568fe28'
PRE_SOCKETS = case.ROOT / 'evidence/s05/admission-cache-c1ee97d7'
PRE_SOCKETS_SHA = '915c18b754fe9d7f38986cbcbda90bcecbcc2954d7ffa9e0e28b6be12120e993'
PRE_DEADLINES = case.ROOT / 'evidence/s05/admission-cache-27f3905a'
PRE_DEADLINES_SHA = '9096438b759cad3878b1e8175622d18629a5751fea7229ea8bfd4e52d653b90c'
PRE_RESPONSE_MARGIN = case.ROOT / 'evidence/s05/admission-cache-c2b04fd5'
PRE_RESPONSE_MARGIN_SHA = '5ec18bdcd3e6b74bfddcff7f6c00b0ac46ae7344139169ce030fbdbc8b1b2782'
PRE_TARGET_MASK = case.ROOT / 'evidence/s05/admission-cache-444142c3'
PRE_TARGET_MASK_SHA = '9c195233882fa5def43bb3e7fb76938518598b6f5d98ea49bf5290b96d706895'
PRE_DOH_SESSIONS = case.ROOT / 'evidence/s05/admission-cache-09b11c12'
PRE_DOH_SESSIONS_SHA = 'b5068b7faf723be5a324cdbb4db7dec13fd5ddf1631f03340edac39801cc0067'
PRE_SHARED_REPLY = case.ROOT / 'evidence/s05/admission-cache-d6f56980'
PRE_SHARED_REPLY_SHA = '068a5c3f5c09f2f992c78b68bbfff29d3a5bebcfdc5bfc6f9e637ad03d3627f8'
PRE_BATCH = case.ROOT / 'evidence/s05/admission-cache-01302d37'
PRE_BATCH_SHA = '7b97203bdc46ee22f159c402e40c82530aaafa1f3164711dba7d3da7e77fedc8'
PRE_SCHEMA_SIX = case.ROOT / 'evidence/s05/admission-cache-f153c4c8'
PRE_SCHEMA_SIX_SHA = 'ad8dace91702ca04807b324ef779f2f6426e6617ccecea306b9689fc57de2124'
PRE_SCHEMA_SEVEN = case.ROOT / 'evidence/s05/admission-cache-4d5426ec'
PRE_SCHEMA_SEVEN_SHA = '76f5482f7384c6e3655f231b4ef965277e8f49444235b46eb7214cccb24f0dfd'
PRE_DNSCRYPT_REPORT = case.ROOT / 'evidence/s05/admission-cache-bc8be5d9'
PRE_DNSCRYPT_REPORT_SHA = '8997b597904d7cbca4883ceab57edb3a02ad0e643de5254fd7343a5121ad080a'
PRE_HYBRID_INDEX = case.ROOT / 'evidence/s05/admission-cache-21955374'
PRE_HYBRID_INDEX_SHA = 'd00a5d434b3179b2a67e4d61db3160bd5b94a6914a02a69dbc1f28f3c0900481'
PRE_NSEC3_DOCS = case.ROOT / 'evidence/s05/admission-cache-95a8583c'
PRE_NSEC3_DOCS_SHA = '2297a901d21a68477a03bfbb11837fc8cfc903875afc968ddf8eda0af54008c0'
PRE_HTTPS_ORIGIN = case.ROOT / 'evidence/s05/admission-cache-f7ae5a15'
PRE_HTTPS_ORIGIN_SHA = '212331a694928c5fecffaabed6ade81968cc07d0dac0a765c7c65841d0fb222b'
PRE_DOH_BODY = case.ROOT / 'evidence/s05/admission-cache-2f95645a'
PRE_DOH_BODY_SHA = 'e9890f5a924dbc570b5c4dc552574a372b97292835ef209c8cf7bbe0e45dff6a'
PRE_DNSCRYPT_OWNERSHIP = case.ROOT / 'evidence/s05/admission-cache-5957fe79'
PRE_DNSCRYPT_OWNERSHIP_SHA = '2dfedf3a910a040eedcb9b53f31e1a5e200bffb4abc4138c875880aa8a0aebdd'
PRE_PERSISTENCE = case.ROOT / 'evidence/s05/admission-cache-97b09ef5'
PRE_PERSISTENCE_SHA = 'ed7a14c36a808e0227983623ed52bcf91c55ecec02953644b47cbe6e5ed8ffc2'
PRE_NATIVE_QUIC = case.ROOT / 'evidence/s05/admission-cache-83de0832'
PRE_NATIVE_QUIC_SHA = '2aa25d6148aa01f0f6a8339e9240b1c440d1dfc8658d7328ecb4d495b55e53fe'
PRE_AAAA = case.ROOT / 'evidence/s05/admission-cache-ea0c373b'
PRE_AAAA_SHA = 'aa22fc8d66c0731313a938b36d8f02d93336e538a9766176b723aef3a9167189'
PRE_REPORT_TEST = case.ROOT / 'evidence/s05/admission-cache-6dff0228'
PRE_REPORT_TEST_SHA = '09169ebf78b9657d3b24c51952148529593c4f375b57b27fa17a8a0b0d4e6f90'
PRE_INDEXED_CACHE = case.ROOT / 'evidence/s05/admission-cache-b142287c'
PRE_INDEXED_CACHE_SHA = '10c0184c30db3a1374398bcd389dbb83f28eaa2ef02fa7fda624d5a26c8b7000'
PREVIOUS_SOURCE = case.ROOT / 'evidence/s05/admission-cache-27880ce3'
PREVIOUS_SOURCE_SHA = 'f6d1be59516cba1c95912aaf430297688a4ea3de06a4c25748ae88a1364e21d1'
FOLDER = case.ROOT / 'evidence/s05/admission-cache-7d1aba8e'
PREVIOUS_SHA = '4d7e7a7c7cf6913171b2cc02579717e2387ece488040b0579a0ecc0b0f5cbc88'
ACCOUNTING_SHA = '6d971bb08a3c2780068df33cde9099f26cc3206d7c7eeb43fec8b258d7fc39f2'
MATERIAL_SHA = 'd88fb4dce15f74de8827b8ad1c4a7bfe2ee6e7ae4917450753ccd51c544dedf0'
GROUP_SHA = '758c8554902941980715b8a0a2b69f5e1858145c12299d90103cee80b8e847c6'


def validate(report, *, current=True):
    count = case.validate(report, current=current)
    build = report['build']
    require(case.same(build['stock']['project_artifacts'], build['observer']['project_artifacts']),
            'admission refresh observer did not recompile the complete repository package set')
    return count


def verify(*, current=True):
    require(type(current) is bool, 'admission refresh qualification mode must be boolean')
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
            (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
            (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
            (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
            (PRE_AAAA, PRE_AAAA_SHA),
            (PRE_REPORT_TEST, PRE_REPORT_TEST_SHA),
            (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
            (PREVIOUS_SOURCE, PREVIOUS_SOURCE_SHA)):
        report = folder / 'report.json'
        verify_group(case.ROOT, [report], digest, folder.name)
        require(validate(json.loads(report.read_bytes()), current=False) == 8,
                f'archived {folder.name} matrix incomplete')
    require(GROUP_SHA is not None, 'admission refresh campaign not qualified')
    verify_group(case.ROOT, [FOLDER / 'report.json'], GROUP_SHA, 'current native cache-admission comparison')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), current=current)


def audit(work, report):
    require(case.same(case.build_report(work), report), 'admission refresh report differs from retained artifacts')
    return validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path); parser.add_argument('--report', type=Path)
    parser.add_argument('--replay', action='store_true',
                        help='validate the frozen report and classify only runtime drift as exit 3')
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(audit(args.work.resolve(), report), 'admission refresh daemon runs audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        current = True
        if args.replay:
            from runtime_source import same_runtime_source

            report = json.loads((FOLDER / 'report.json').read_bytes())
            current = same_runtime_source(case.ROOT, report['build']['producer_commit'], 'HEAD')
        print(verify(current=current), 'native admission daemon runs verified; broader integration remains open.')
        if args.replay and not current:
            raise SystemExit(3)
