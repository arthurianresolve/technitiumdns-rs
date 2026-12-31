"""Confirm signed alias and MX expiry, stale eligibility and recovery on the same fixtures."""

import ipaddress

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_bound_cases import APEX, QUESTION
from denial_corpus_cases import BUILD_SHA, CANDIDATE, ROOT, sha
from denial_replay import CAPTURE, pinned, pinned_bytes
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from signed_original_cases import PHASES, REFERENCE, REFERENCE_SHA, sources
from verify_denial_bounds import SECOND
from verify_denial_corpus import digest, request_digest
import verify_signed_original
from verify_signed_original import DRIVER_SHA, check_read
from verify_validation_lifetimes import CHAIN, check_pair


ARCHIVE = ROOT / 'evidence/s05/signed-original-90402015/shapes.json.gz'
ARCHIVE_SHA = 'e4cc846f0f39dea9ec3544b3361ecf450fc366c4d6ff6bd0adda333d5b3171a0'
PRE_RELOAD = ROOT / 'evidence/s05/signed-original-36937aa4/shapes.json.gz'
PRE_RELOAD_SHA = '403719d004077e357678adb01063ec09711fbd0d358ee9452ce2b9062b7de20a'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/signed-original-444c2cfe/shapes.json.gz'
PRE_DESCRIPTORS_SHA = 'ffcec4f86120ebdf6664dd4708259ff178a07ef991982b590dcb1ecd64db1314'
ADMISSION_DOCS = ROOT / 'evidence/s05/signed-original-ad6263d4/shapes.json.gz'
ADMISSION_DOCS_SHA = '131fbeb03af47bbf883aa9e1627484657acef05a40414b007e232448c07394e4'
POOL_DOCS = ROOT / 'evidence/s05/signed-original-1618ca97/shapes.json.gz'
POOL_DOCS_SHA = '4ba8532ab96deddbb1ce82034233af36a892ac4262df62b109dbab138ce5f41f'
PRE_ACCOUNTING = ROOT / 'evidence/s05/signed-original-e2446ad6/shapes.json.gz'
PRE_ACCOUNTING_SHA = '268c1807d5fc9b76f47aa9e0926b3a091b9f75b7fc0a7c1c5cb07085ae92b04b'
PRE_DOH_BODY = ROOT / 'evidence/s05/signed-original-ff1933d3/shapes.json.gz'
PRE_DOH_BODY_SHA = 'b0752dc8f7cb8a4cabb69312fdd4be4aea44548e4a2058836bb1c3cb3416539c'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/signed-original-a270ccb1/shapes.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'ad2a83da1656518d352382a96b781a24857fb998272ed6307da6fd0491ec513f'
PRE_PERSISTENCE = ROOT / 'evidence/s05/signed-original-474888c8/shapes.json.gz'
PRE_PERSISTENCE_SHA = '1c452633cd7024ca4c3462bde4d186840e9af7da51faaab31ddf1308cb7469cc'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/signed-original-3b02f5da/shapes.json.gz'
PRE_NATIVE_QUIC_SHA = 'c2d8937ea7ad233a5a65d34627089c2203a1a23574db3d9558660080ba0286e2'
PRE_REPORT_TEST = ROOT / 'evidence/s05/signed-original-52a73aa9/shapes.json.gz'
PRE_REPORT_TEST_SHA = '41b0dbf9d43c9cdc0691175534a351e659431e911b408772b86b55545b73a080'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/signed-original-adc2d99c/shapes.json.gz'
PRE_INDEXED_CACHE_SHA = '76611b197f4f131599150896b763d6597280506bf6d6de891b6b3fd71f786a8a'
REPORT = ROOT / 'evidence/s05/signed-original-bc39de29/shapes.json.gz'
REPORT_SHA = '5bd06c130fa7437d821a6d7327a0c9cd5ae338f688b30f2e218958d5989b7ea9'
ARCHIVE_REPORT = REPORT
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/signed-original-f2f1054b/shapes.json.gz'
CURRENT_REPORT_SHA = 'ad2f05a1ed00c6b081eeeac92f2d21fad676395427ca7d5a5a001b8ba004580e'
CURRENT_CAPTURE = 'f2f1054b1dcc8cbd496f703cf04d5d6637013d17'
CURRENT_CANDIDATE = ROOT / 'evidence/s05/denial-corpus-00567608'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
REPORT = CURRENT_REPORT
REPORT_SHA = CURRENT_REPORT_SHA
SOURCE = 'tools/reference/capture_signed_shapes.py'


def check_fixture(row, kind):
    now = row['generated']
    require(type(now) is int and now > 0, 'missing generation time')
    checks = {s['signature_sha256']: s for s in row['signatures']}
    require(len(checks) == len(row['signatures']) and set(row['chain']) == {n + '/' + k for n, k in CHAIN},
            'duplicate signature or wrong chain')

    def pair(records, owner, rrtype, ttl):
        check_pair(records, owner, rrtype, (ttl, ttl), checks)
        sig = checks.pop(records[1]['rdata_sha256'][0])
        require(same_record([sig['inception'], sig['expiration'], sig['original_ttl']], [now - 60, now + 3600, ttl]),
                'signature window or original TTL differs')

    for owner, rrtype in CHAIN:
        pair(row['chain'][owner + '/' + rrtype], owner, rrtype, 60)
    for n, field, content, ttl in ((1, 'supplied', 'data', 1), (2, 'replacement', 'fresh', 20)):
        target = f'target{n}.' + APEX
        wire = b''.join(bytes([len(part)]) + part.encode('ascii') for part in target.split('.'))
        name = QUESTION['name']
        if kind == 'alias':
            address = f'2001:db8::{n}'
            expected = [(name, 'CNAME', target, wire), (target, 'AAAA', address, ipaddress.ip_address(address).packed)]
        else:
            expected = [(name, 'MX', '10 ' + target, b'\x00\x0a' + wire)]
        require(len(row[field]) == len(expected) * 2 and len(row[content]) == len(expected),
                'incomplete signed answer')
        for i, (owner, rrtype, data, raw) in enumerate(expected):
            pair(row[field][2*i:2*i+2], owner, rrtype, ttl)
            require(same_record(row[content][i], dict(owner=owner, kind=rrtype, ttl=ttl, rdclass=1, data=data))
                    and row[field][2*i]['rdata_sha256'] == [sha(raw)], 'signed answer data differs')
    require(not checks, 'unbound witness')


def candidate(row, index, offset, question, reply):
    phase, second = PHASES[offset]
    start, end = reply['before_ns'], reply['after_ns']
    proc = row['candidate']
    previous = proc['replies'][offset - 1]['after_ns'] if offset else proc['start_ns']
    require(all(type(v) is int for v in (start, end, previous, reply['elapsed_ns']))
            and 0 < reply['elapsed_ns'] <= end - start and start > previous
            and (start - proc['start_ns']) // SECOND == (end - proc['start_ns']) // SECOND == second
            and row['replies'][-1]['after_ns'] < start < (row['generated'] + 3600) * SECOND,
            'candidate timing differs')
    failed = second in (2, 3, 4)
    ident = 50000 + 10 * index + offset
    meta = dict(phase=phase, id=ident, flags=0x8182 if failed else 0x81a0, edns=0, ednsflags=0x8000,
                payload=1232, query_sha256=request_digest(question, ident), ede=[22, 13] if failed else [],
                answers=[] if failed else row['replacement' if second else 'supplied'], authority=[])
    require(same_record({k: reply[k] for k in meta}, meta) and digest(reply['reply_sha256']),
            'candidate answer or flags differ')
    leaf = (question['name'], question['kind'])
    work = {'prime': [leaf, *CHAIN], 'outage': [leaf], 'retry': [leaf], 'expiration': [leaf],
            'recovery': [leaf, CHAIN[0]]}.get(phase, [])
    require(len(reply['peer']) == len(work), 'candidate peer count differs')
    for event, (name, rrtype) in zip(reply['peer'], work, strict=True):
        expected = dict(name=name, kind=rrtype, rdclass=1, flags=0x130, edns=0, ednsflags=0x8000, payload=1232,
                        options=[[5, '080a0d0e0f']], rcode='SERVFAIL' if failed else 'NOERROR', ad=False)
        require(same_record({k: event[k] for k in expected}, expected)
                and digest(event['query_sha256']) and digest(event['reply_sha256']), 'candidate peer differs')


def validate(record, *, require_current=True):
    current = record['source_commit'] == CURRENT_CAPTURE
    capture = CURRENT_CAPTURE if current else CAPTURE
    build_path, build_sha = ((CURRENT_CANDIDATE / 'build.json', CURRENT_BUILD_SHA) if current
                             else (CANDIDATE / 'build.json', BUILD_SHA))
    driver = verify_signed_original.CURRENT_DRIVER_SHA if current else verify_signed_original.ARCHIVE_DRIVER_SHA
    require(same_record(record['schema'], 1) and record['source_commit'] == capture and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1')
            and record['driver_sha256'] == driver, 'shape collector differs')
    build = pinned(build_path, build_sha)
    require(same_record(record['build'], build), 'shape daemon build differs')
    qualify_runtime_source(build['runtime_source'], ROOT, capture, require_current=require_current)
    validate_build(build, require_current=require_current)
    require(record['sources'] == sources(capture, require_current, extra=(SOURCE,)), 'shape inputs differ')
    assemblies = pinned(ROOT / REFERENCE, REFERENCE_SHA)['provenance']['assemblies']
    pids, anchors = set(), set()
    replies = peers = 0
    require(len(record['rows']) == 4, 'shape schedule incomplete')
    for index, (kind, row) in enumerate(zip(('alias', 'mx', 'mx', 'alias'), record['rows'], strict=True)):
        pid = row['identity']['pid']
        require(row['group'] == 'outage' and row['label'] == kind and digest(row['anchor'])
                and row['anchor'] not in anchors
                and same_record(row['identity'], dict(pid=pid, runtime='10.0.16', assemblies=assemblies)),
                'reference peer or trust context differs')
        anchors.add(row['anchor'])
        check_fixture(row, kind)
        question = dict(QUESTION, kind='AAAA' if kind == 'alias' else 'MX')
        for proc, identity in ((row, pid), (row['candidate'], row['candidate']['pid'])):
            require(type(identity) is int and identity > 0 and identity not in pids and same_record(proc['exit_code'], 0)
                    and len(proc['replies']) == len(PHASES), 'shape process or schedule differs')
            pids.add(identity)
            for offset, reply in enumerate(proc['replies']):
                if proc is row:
                    check_read(row, dict(kind=kind), index, offset, PHASES[offset][0], question, reply)
                else:
                    candidate(row, index, offset, question, reply)
                replies += 1
                peers += len(reply['peer'])
    return dict(processes=len(pids), anchors=len(anchors), replies=replies, peers=peers)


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
