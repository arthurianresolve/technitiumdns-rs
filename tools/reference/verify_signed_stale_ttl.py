"""Check cached answers on both sides of the actual RRSIG expiry second."""

import ipaddress

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_bound_cases import APEX
from denial_corpus_cases import BUILD_SHA, CANDIDATE, ROOT, sha
from denial_replay import CAPTURE, pinned, pinned_bytes
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from signed_stale_ttl_cases import ADDRESS, PHASES, SOURCES, schedule
from verify_denial_bounds import OWNERS, SECOND
from verify_denial_corpus import digest, request_digest
from verify_validation_lifetimes import CHAIN, check_pair


ARCHIVE = ROOT / 'evidence/s05/stale-ttl-d465cf5e/signed.json.gz'
ARCHIVE_SHA = '98c8f6ea9155c1e8a938988037ea39071f2df12d5f8e98e9f334c4cfa016b4fb'
PRE_RELOAD = ROOT / 'evidence/s05/stale-ttl-502ece5a/signed.json.gz'
PRE_RELOAD_SHA = '06213c6a9ccffa6defb9e73b0cd8d291756f674f0659ba12ea42086db5670d44'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/stale-ttl-444c2cfe/signed.json.gz'
PRE_DESCRIPTORS_SHA = '0be73074df7cd0982634784369745360c5502b37ce9a439f60ef10435390e840'
ADMISSION_DOCS = ROOT / 'evidence/s05/stale-ttl-ad6263d4/signed.json.gz'
ADMISSION_DOCS_SHA = 'ec09d2acdc49673892f3b8ab35d8578239109388385100b136174044c1b59690'
POOL_DOCS = ROOT / 'evidence/s05/stale-ttl-1618ca97/signed.json.gz'
POOL_DOCS_SHA = 'c1281a7da16092531bc63fe309e043a544e45ab8dcf46631916b4121c0d30a5f'
PRE_ACCOUNTING = ROOT / 'evidence/s05/stale-ttl-e2446ad6/signed.json.gz'
PRE_ACCOUNTING_SHA = '41a91687389cf1bbea1298b7d1aa7da6c67f2b57220dbaef56615bfa5336035e'
PRE_DOH_BODY = ROOT / 'evidence/s05/stale-ttl-ff1933d3/signed.json.gz'
PRE_DOH_BODY_SHA = 'cc50e4d73850d34506cd96d4093d4290c1ccad318ced57d4793b709102cd272b'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/stale-ttl-a270ccb1/signed.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'dfd8268a8253b98a299d241cd6ba540b8bea709a5d7d62a41c4137b091f434ad'
PRE_PERSISTENCE = ROOT / 'evidence/s05/stale-ttl-474888c8/signed.json.gz'
PRE_PERSISTENCE_SHA = '0f9e829b03faba96d709dd067ee2a19747693bd77de81f0ab34764510dd5188d'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/stale-ttl-3b02f5da/signed.json.gz'
PRE_NATIVE_QUIC_SHA = '928f088f6adf4df247a17fb2c9922af173ee26d4c5c6d72019687d7bce87b0bf'
PRE_REPORT_TEST = ROOT / 'evidence/s05/stale-ttl-52a73aa9/signed.json.gz'
PRE_REPORT_TEST_SHA = '98415eb442cab784e2cbf8c26e7786aaa2534ac23fa5a98f43d13f8b46c80ede'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/stale-ttl-adc2d99c/signed.json.gz'
PRE_INDEXED_CACHE_SHA = '1de27bcf7aa00d4f5d154f305dc87a75bfae8b73d9b5b77b8083f4ad3efa1177'
REPORT = ROOT / 'evidence/s05/stale-ttl-bc39de29/signed.json.gz'
REPORT_SHA = '4401c5b3ce4a4b4a8c4db513fea62e41516dc80e96cb4d760df6048c78a9453e'
ARCHIVE_REPORT = REPORT
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/stale-ttl-f4326c09/signed.json.gz'
CURRENT_REPORT_SHA = 'def2ebc37000552e4db42f5abeb6580001a4049291cd99b453bb92ee50d0cc08'
CURRENT_CAPTURE = 'f4326c095fdaac34a860478bf3ecb820a867094a'
CURRENT_CANDIDATE = ROOT / 'evidence/s05/denial-corpus-00567608'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
REPORT = CURRENT_REPORT
REPORT_SHA = CURRENT_REPORT_SHA


def check_fixture(row, profile):
    now = row['generated']
    kind = profile['kind']
    query = profile['question']
    require(type(now) is int and now > 0, 'missing signing time')
    checks = {s['signature_sha256']: s for s in row['signatures']}
    require(len(checks) == len(row['signatures']), 'duplicate signature')
    used = set()

    def pair(records, owner, rrtype, ttl, expires=3600):
        require(len(records) == 2 and len(records[1]['rdata_sha256']) == 1, 'signed pair incomplete')
        key = records[1]['rdata_sha256'][0]
        require(key in checks and key not in used, 'missing or repeated signature witness')
        used.add(key)
        check_pair(records, owner, rrtype, (ttl, ttl), checks)
        sig = checks[key]
        require(same_record([sig['inception'], sig['expiration'], sig['original_ttl']],
                            [now - 60, now + expires, ttl]), 'signed lifetime differs')

    require(set(row['chain']) == {name + '/' + t for name, t in CHAIN}, 'signed trust chain differs')
    for owner, rrtype in CHAIN:
        pair(row['chain'][owner + '/' + rrtype], owner, rrtype, 60)

    def address(section, data, index, ttl, expires):
        value = ADDRESS[query['kind']][index]
        pair(section, query['name'], query['kind'], ttl, expires)
        require(same_record(data, [dict(owner=query['name'], kind=query['kind'], rdclass=1, ttl=ttl, data=value)])
                and section[0]['rdata_sha256'] == [sha(ipaddress.ip_address(value).packed)],
                'signed address generation differs')

    if kind in ADDRESS:
        address(row['supplied'], row['data'], 0, 1, 4)
    else:
        owner = APEX if kind == 'NSEC' else OWNERS['plain'] + '.' + APEX
        proof = (APEX + ' NS SOA RRSIG NSEC DNSKEY' if kind == 'NSEC' else
                 '1 0 0 - ' + OWNERS['plain'].lower() + ' NS SOA RRSIG DNSKEY NSEC3PARAM')
        expected = [dict(owner=APEX, kind='SOA', rdclass=1, ttl=60,
                         data=f'ns.{APEX} hostmaster.{APEX} 1 60 60 600 60'),
                    dict(owner=owner, kind=kind, rdclass=1, ttl=60, data=proof)]
        require(same_record(row['data'], expected), 'denial geometry differs')
        pair(row['supplied'][:2], APEX, 'SOA', 60)
        pair(row['supplied'][2:], owner, kind, 60, 4)
    address(row['replacement'], row['fresh'], 1, 20, 3600)
    require(used == set(checks), 'unbound signature witness')


def check_peer(events, query, phase, denial):
    leaf = (query['name'], query['kind'])
    work = []
    if phase == 'prime':
        work = [leaf, *CHAIN]
    elif phase == 'expiration' or (phase == 'outage' and not denial):
        work = [leaf]
    elif phase == 'recovery':
        work = [leaf, CHAIN[0]]
    require(len(events) == len(work), 'signed stale peer count differs')
    for event, (name, kind) in zip(events, work, strict=True):
        code = 'SERVFAIL' if phase in ('outage', 'expiration') else 'NOERROR'
        if phase == 'prime' and denial and (name, kind) == leaf:
            code = 'NXDOMAIN'
        meta = dict(name=name, kind=kind, rdclass=1, flags=0x130, edns=0, ednsflags=0x8000,
                    payload=1232, options=[[5, '080a0d0e0f']], rcode=code, ad=False)
        require(same_record({k: event[k] for k in meta}, meta) and digest(event['query_sha256'])
                and digest(event['reply_sha256']), 'signed stale upstream work differs')


def check_trial(row, profile, index):
    check_fixture(row, profile)
    question = profile['question']
    denial = profile['kind'] not in ADDRESS
    require(len(row['replies']) == len(PHASES), 'missing signed stale read')
    previous = 0
    for offset, ((phase, second), reply) in enumerate(zip(PHASES, row['replies'], strict=True)):
        start, end = reply['before_ns'], reply['after_ns']
        require(all(type(v) is int for v in (start, end, reply['elapsed_ns'])) and
                0 < reply['elapsed_ns'] <= end - start and start > previous and
                start // SECOND == end // SECOND == row['generated'] + second,
                'signed stale boundary missed')
        previous = end
        ident = 48000 + 10 * index + offset
        failed = second == 4
        negative = denial and second < 4
        stale = not denial and second in (2, 3)
        flags = 0x8182 if failed else 0x81a3 if negative else 0x81a0
        meta = dict(phase=phase, id=ident, flags=flags, edns=0, ednsflags=0x8000, payload=1232,
                    query_sha256=request_digest(question, ident), ede=[22, 13] if failed else [3] if stale else [])
        require(same_record({k: reply[k] for k in meta}, meta) and digest(reply['reply_sha256']),
                'signed stale AD, RCODE, EDE or question differs')
        if failed:
            records = []
        elif second == 5:
            records = row['replacement']
        else:
            ttl = 4 - second if negative else 1
            if stale:
                ttl = min(profile['limits']['stale_reply_ttl'], 4 - second)
            records = [dict(r, ttl=ttl) for r in row['supplied']]
        expected = ([], records) if negative else (records, [])
        require(same_record((reply['answers'], reply['authority']), expected),
                'signed stale generation, proof or TTL differs')
        check_peer(reply['peer'], question, phase, denial)


def validate(record, *, require_current=True):
    current = record['source_commit'] == CURRENT_CAPTURE
    capture = CURRENT_CAPTURE if current else CAPTURE
    candidate = CURRENT_CANDIDATE if current else CANDIDATE
    build_digest = CURRENT_BUILD_SHA if current else BUILD_SHA
    require(same_record(record['schema'], 1) and record['source_commit'] == capture and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'), 'signed stale capture differs')
    build = pinned(candidate / 'build.json', build_digest)
    require(same_record(record['build'], build), 'signed stale build differs')
    qualify_runtime_source(build['runtime_source'], ROOT, capture, require_current=require_current)
    validate_build(build, require_current=require_current)
    expected = source_digests(ROOT, capture, SOURCES)
    require(record['sources'] == expected and
            (not require_current or all(sha((ROOT / p).read_bytes()) == d for p, d in expected.items())),
            'signed stale collector differs')
    profiles = list(schedule())
    require(len(record['rows']) == 2 * len(profiles) == 20, 'signed stale schedule incomplete')
    pids, anchors = set(), set()
    replies = peers = 0
    for index, (profile, row) in enumerate(zip(profiles + profiles[::-1], record['rows'], strict=True)):
        pid, anchor = row['pid'], row['anchor']
        require(same_record(row['profile'], profile) and same_record(row['exit_code'], 0)
                and type(pid) is int and pid > 0 and pid not in pids and digest(anchor) and anchor not in anchors,
                'signed stale profile, process or anchor differs')
        pids.add(pid)
        anchors.add(anchor)
        check_trial(row, profile, index)
        replies += len(row['replies'])
        peers += sum(len(r['peer']) for r in row['replies'])
    return dict(processes=len(pids), replies=replies, peers=peers)


def verify(*, require_current=True):
    pinned_bytes(ARCHIVE, ARCHIVE_SHA)
    pinned_bytes(PRE_RELOAD, PRE_RELOAD_SHA)
    pinned_bytes(PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA)
    pinned_bytes(ADMISSION_DOCS, ADMISSION_DOCS_SHA)
    pinned_bytes(POOL_DOCS, POOL_DOCS_SHA)
    pinned_bytes(PRE_ACCOUNTING, PRE_ACCOUNTING_SHA)
    pinned_bytes(PRE_DOH_BODY, PRE_DOH_BODY_SHA)
    pinned_bytes(PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA)
    pinned_bytes(PRE_PERSISTENCE, PRE_PERSISTENCE_SHA)
    pinned_bytes(PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA)
    pinned_bytes(PRE_REPORT_TEST, PRE_REPORT_TEST_SHA)
    pinned_bytes(PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA)
    validate(pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA), require_current=False)
    return validate(pinned(CURRENT_REPORT, CURRENT_REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(verify())
