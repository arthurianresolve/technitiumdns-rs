"""Verify the scoped original/index/prior-scan comparison; acceptance stays open."""

import argparse
import json
from pathlib import Path

from compare_policy_lists import require
import forwarding_index_evidence as evidence
from reviewed_evidence import verify_group

PREVIOUS = evidence.ROOT / 'evidence/s05/forwarding-index-current'
ACCOUNTING = evidence.ROOT / 'evidence/s05/forwarding-index-accounting-refresh'
MATERIAL = evidence.ROOT / 'evidence/s05/forwarding-index-material-refresh'
REFRESHED = evidence.ROOT / 'evidence/s05/forwarding-index-f698fba4'
PRIOR_RUNTIME = evidence.ROOT / 'evidence/s05/forwarding-index-4fc0c7d8'
PRIOR_RUNTIME_SHA = 'a6513a6cfc7f9d63a555e84b1f71764db763485ba585693fac7f56235f2faa49'
PRE_RESOURCE = evidence.ROOT / 'evidence/s05/forwarding-index-74d2b654'
PRE_RESOURCE_SHA = '7763ad082528038e71b0c7283b786c36fd3a745452ff3cd703393cbd5b2d19f0'
PRE_TTL = evidence.ROOT / 'evidence/s05/forwarding-index-57dc821a'
PRE_TTL_SHA = '7dbc6aa214488eae9b2d30271350ab254c46d154f231b672b181387945c32b63'
PRE_EXPIRY = evidence.ROOT / 'evidence/s05/forwarding-index-a0e0db54'
PRE_EXPIRY_SHA = 'd6df77e6c679bae1553aabf946a32fee01052762b1be2941e0431fd56ab877f3'
PRE_Q046 = evidence.ROOT / 'evidence/s05/forwarding-index-1024c3eb'
PRE_Q046_SHA = 'f996a27d40fb17ee6ec541e65ac7e69004ebfea374c57fc1cb9d84a01b7c9a7d'
PRE_SHUTDOWN = evidence.ROOT / 'evidence/s05/forwarding-index-68dc24e0'
PRE_SHUTDOWN_SHA = '59d9dd1c167b4446b1f625bbfddded731c26002b73042c66d12876cb9652be7b'
PRE_RELOAD = evidence.ROOT / 'evidence/s05/forwarding-index-1ae0e49c'
PRE_RELOAD_SHA = 'd688377dee7b6580602372afbdceb8217aebbf213a758dbd13b7095f3ca53a02'
PRE_ADMISSION = evidence.ROOT / 'evidence/s05/forwarding-index-1029825c'
PRE_ADMISSION_SHA = 'e11275f19da1dd722b1dc8f840fd57f67564d738e73aeaea906bd58d7c0496d1'
PRE_DESCRIPTORS = evidence.ROOT / 'evidence/s05/forwarding-index-6952ac57'
PRE_DESCRIPTORS_SHA = '216b1ccf6ab600ddd331ac4da71e200a394ed266ea463f5566f4a8c58552ef94'
PRE_TARGET_MASK = evidence.ROOT / 'evidence/s05/forwarding-index-636825e2'
PRE_TARGET_MASK_SHA = 'b41f9edde11055304d9611f25a3b023198a603bb0cc43b5a7c21df4cca90fb09'
PRE_DOH_SESSIONS = evidence.ROOT / 'evidence/s05/forwarding-index-9ee95f12'
PRE_DOH_SESSIONS_SHA = 'ba8698a65880f2a6d1b348940cac88350c63081158c07d43f095d57315fa4115'
PRE_SCHEMA_SIX = evidence.ROOT / 'evidence/s05/forwarding-index-d6f56980'
PRE_SCHEMA_SIX_SHA = '16a67a5e24376bd74d484e8eac84cb1c03999b1176b0cf29cd64e6d0c6abb7f2'
PRE_SCHEMA_SEVEN = evidence.ROOT / 'evidence/s05/forwarding-index-732b59a2'
PRE_SCHEMA_SEVEN_SHA = '5bd1c6abb0690a65d50ddbadddd903ee6b0baec1d49358a8aeabea12b38957ed'
PRE_ACCOUNTING = evidence.ROOT / 'evidence/s05/forwarding-index-eae66e9d'
PRE_ACCOUNTING_SHA = '5445cec812e3c9c352d7b3bf456a4e3a3277a9b3bced419bf22dabc0d89e32a7'
PRE_HTTPS_ORIGIN = evidence.ROOT / 'evidence/s05/forwarding-index-f0e77236'
PRE_HTTPS_ORIGIN_SHA = '7235d728c9be635617ac385e7622a014aca12e674d43b73819c9c7e570552d34'
PRE_DOH_BODY = evidence.ROOT / 'evidence/s05/forwarding-index-0f904f94'
PRE_DOH_BODY_SHA = 'bc4dbd84fc1a18ed12f4c9b579f422c93d6104fd6a04f47179941912499810fc'
PRE_DNSCRYPT_OWNERSHIP = evidence.ROOT / 'evidence/s05/forwarding-index-1c08325c'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'd552da441afd7b367dc20e4f43e69aa1254a3ddc7f94edac2c27e098e6b36063'
PRE_PERSISTENCE = evidence.ROOT / 'evidence/s05/forwarding-index-873b419e'
PRE_PERSISTENCE_SHA = '8133a338998fd8306409f9a1a7afc949b268d8e34a05114c3539d3a5a52e525d'
PRE_MULTI_PEER = evidence.ROOT / 'evidence/s05/forwarding-index-22cc80b7'
PRE_MULTI_PEER_SHA = 'ff668d7efa76018e4e89f179cdc8b01d224c0dd88627600148c93c1b6dddaf7c'
PRE_NATIVE_QUIC = evidence.ROOT / 'evidence/s05/forwarding-index-dbf58b30'
PRE_NATIVE_QUIC_SHA = 'e0d7955df7ffd1f7a264c0c196a90a9ebf1eadbc93babc58d848516d783fef44'
PRE_AAAA = evidence.ROOT / 'evidence/s05/forwarding-index-bc33404c'
PRE_AAAA_SHA = 'ad8fb8da88fa4277f8f272115221096627ff4a47827c9eb1856b4612da1302b6'
PRE_REPORT_TEST = evidence.ROOT / 'evidence/s05/forwarding-index-222b621d'
PRE_REPORT_TEST_SHA = '7b5d3a987745ff6782b24d4821e425a615328319e0fc89d1b018217548969118'
PRE_INDEXED_CACHE = evidence.ROOT / 'evidence/s05/forwarding-index-266af6cb'
PRE_INDEXED_CACHE_SHA = '14f07f2c171c41871844b39596adcfa64b3fb4c9d49c588cfc418cfef9b4859e'
PREVIOUS_SOURCE = evidence.ROOT / 'evidence/s05/forwarding-index-eca66a1b'
PREVIOUS_SOURCE_SHA = 'ca227cc8b428f2956388b900cff9f9b02fc0f5181bf8ad1ffa3d3d5ddc6b0766'
FOLDER = evidence.ROOT / 'evidence/s05/forwarding-index-7d1aba8e'
PREVIOUS_SHA = '42e90a1e5266ed5c126a7bdfeab6de77956e489b97d92079eb56a61ea281ead4'
ACCOUNTING_SHA = '18003df1637c2eb6b1555e5efe3bd5207ef9d464c0a5fbbfedf9fe7712ca792c'
MATERIAL_SHA = 'cfd05f16d93a44911e252928f8773fa88e739ee4a1eeeceef59a76216f2e5b37'
REFRESHED_SHA = '4b88b05c4e1ab9bcd6bd11204e4405ad7710728951870220b156c1c29ab2ac0a'
GROUP_SHA = 'fac47f2a76ceb301fe070654b3364cc3674f0f0a502b35f27df1d8b48012f127'


def verify(*, current=True):
    require(type(current) is bool, 'forwarding-index qualification mode must be boolean')
    for folder, digest in (
            (PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA), (MATERIAL, MATERIAL_SHA),
            (REFRESHED, REFRESHED_SHA), (PRIOR_RUNTIME, PRIOR_RUNTIME_SHA),
            (PRE_RESOURCE, PRE_RESOURCE_SHA),
            (PRE_TTL, PRE_TTL_SHA),
            (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_Q046, PRE_Q046_SHA),
            (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA),
            (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA),
            (PRE_TARGET_MASK, PRE_TARGET_MASK_SHA),
            (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
            (PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA),
            (PRE_SCHEMA_SEVEN, PRE_SCHEMA_SEVEN_SHA),
            (PRE_ACCOUNTING, PRE_ACCOUNTING_SHA),
            (PRE_HTTPS_ORIGIN, PRE_HTTPS_ORIGIN_SHA),
            (PRE_DOH_BODY, PRE_DOH_BODY_SHA),
            (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
            (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
            (PRE_MULTI_PEER, PRE_MULTI_PEER_SHA),
            (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
            (PRE_AAAA, PRE_AAAA_SHA),
            (PRE_REPORT_TEST, PRE_REPORT_TEST_SHA),
            (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
            (PREVIOUS_SOURCE, PREVIOUS_SOURCE_SHA)):
        report = folder / 'report.json'
        verify_group(evidence.ROOT, [folder / 'inputs.json', report], digest, folder.name)
        require(evidence.validate(json.loads(report.read_bytes()), current=False) == 10,
                f'archived {folder.name} matrix incomplete')
    require((PREVIOUS / 'inputs.json').read_bytes() == (FOLDER / 'inputs.json').read_bytes(),
            'forwarding-index refresh changed the frozen inputs')
    require(GROUP_SHA is not None, 'forwarding-index campaign not qualified')
    verify_group(evidence.ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'],
                 GROUP_SHA, 'forwarding-index scoped comparison')
    report = json.loads((FOLDER / 'report.json').read_bytes())
    require(evidence.case.sha(Path(__file__).with_name('collect_forwarding_candidates.py')) ==
            report['collection_gate']['driver_sha256'], 'forwarding-index candidate driver differs')
    return evidence.validate(report, current=current)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.work:
        report = json.loads((args.report or FOLDER / 'report.json').read_bytes())
        print(evidence.audit(args.work.resolve(), report), 'forwarding-index raw candidate runs audited; independent review pending.')
    else:
        require(args.report is None, '--report requires --work; default qualification checks the pinned report')
        print(verify(), 'forwarding-index candidate runs compared; no performance, MC/DC or acceptance credit.')
