"""Offline checks for ordinary Q040 denials. No proof-cache or approval credit."""

from collections import Counter
import json
import re
import struct

from compare_policy_lists import require
from denial_replay import PRE_INDEXED_CACHE, PRE_REPORT_TEST, PRE_NATIVE_QUIC, PRE_PERSISTENCE, PRE_DNSCRYPT_OWNERSHIP, PRE_DOH_BODY, PRE_ACCOUNTING, POOL_DOCS, ADMISSION_DOCS, PRE_DESCRIPTORS, PRE_RELOAD, PREVIOUS, check_capture, pinned
from compare_resolver_validation import same_record
from denial_corpus_cases import (CANDIDATE, CASE, FOLDER, PLAN, PLAN_SHA, ROOT, SOURCES,
                                 cases, expected, identity, sha, steps)


ARCHIVE_SHA = '1bf690f9c44d457a3af6efe969bdfc505b6d786c4ebeb718f2adaf1875ca1f48'
PRE_Q046 = FOLDER.parent / 'denial-corpus-8564f04e/report.json.gz'
PRE_Q046_SHA = '9a489a3ba6b18131a8a56346fb909aa051f3f70707105218863e93e08d4d31f3'
PRE_ACCOUNTING_SHA = 'e09e58ee0a0c7c069c0743e833aac32349b4b2088349596842b27f73d3c93d26'
PRE_DOH_BODY_SHA = 'f292074ee927644c7915af2aa7129269000de9be87550b2b00adb7c81c10a47d'
PRE_DNSCRYPT_OWNERSHIP_SHA = '0b283505c001b8dff827ea7b9e6bc1976c3336e65d1141ab06cbfc66028b15b4'
PRE_PERSISTENCE_SHA = 'c7e297894f50d5e2b924df9cefdd723b683f4055ea99a0d53013dd4cd0fb8d56'
PRE_NATIVE_QUIC_SHA = '7efc0de388493c398971e8343ef12dead560bdeefb20fa015c9175c239d0c461'
PRE_REPORT_TEST_SHA = '701c2842226240a10be80d2396a04beef3d398b2a852ddcc873bac01154bdb86'
PRE_INDEXED_CACHE_SHA = '02d98d8bd97dd46e1a71122532ff89d77396d12430fa8c78df42f240a1855ca8'
ARCHIVE_REPORT_SHA = '89693b9c69c2fe5ee633ad94d511abfd7e76a9124dfd3769c8933c8ccda562ac'
CURRENT_CANDIDATE = ROOT / 'evidence/s05/denial-corpus-00567608'
CURRENT_CAPTURE = '0504957bab479cb7a7a80eded6a9d0e522f7a698'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
REPORT_SHA = '75a5e1acf05cec6e1c3c9828520cd95812f5511f3d413c65d312b4ffb8e444c0'
PRE_DESCRIPTORS_SHA = 'c0ee9db2aada12a95ecb7cb8f59daca0f35a52de9f8c906d2dd20f994ae64bd6'
ADMISSION_DOCS_SHA = 'b66b7a7c6c98fda9e010e3ebbcb124bc101a9cd27050c04335925f90c398fc82'
POOL_DOCS_SHA = '4b3e3a1abb320a4cc18bac0044367177a29a03dba6372c63f8d3ab84abfe054c'
PRE_RELOAD_SHA = 'd6677a0c45e7e4e3fb0c4b327ef37188595ff253c5725cf9198447edc7b41258'
PRIOR_SHA = 'b140aa9f13c4446e18ab49c2ce85191e568025e49d082ce5bbd0a520f7d37db4'
TYPES = {'A': 1, 'MX': 15, 'AAAA': 28, 'DNAME': 39, 'DS': 43, 'RRSIG': 46, 'NSEC': 47, 'DNSKEY': 48}
APEX = 'corpus.example.'
PARENT = 'example.'
OTHER = 'other.example.'
LEAF = 'absent.corpus.example.'
WRONG_DS = 'same-leaf-wrong-or-changed-ds'
TIMEOUT = 'unknown-algorithm-or-flags'


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def request_digest(query, ident):
    owner = b''.join(bytes([len(part)]) + part.encode('ascii') for part in query['name'].split('.'))
    flags = 0x100 | (0x10 if query['cd'] else 0) | (0x20 if query['ad'] else 0)
    return sha(struct.pack('!6H', ident, flags, 1, 0, 0, 1) + owner +
               struct.pack('!HHBHHIH', TYPES[query['kind']], 1, 0, 41, 1232, 0x8000 if query['do'] else 0, 0))


def zones(case, variant):
    result = ['.', PARENT]
    if case['zone'] != PARENT:
        result.append(APEX)
    if variant == 'sibling' or case['case_suffix'] == 'mixed-zones':
        result.append(OTHER)
    return result


def check_section(section, declared, checks, suffix, variant, zone):
    records = iter(section)
    for spec in declared:
        data = next(records, None)
        owner, kind = spec['owner'].lower(), spec['kind']
        require(data and same_record({k: v for k, v in data.items() if k != 'rdata_sha256'},
                dict(owner=owner, kind=kind, rdclass=spec['rdclass'], ttl=60)) and
                len(data['rdata_sha256']) == 1 and digest(data['rdata_sha256'][0]), 'signed input RRset differs')
        faults = ['valid']
        if kind in ('NSEC', 'NSEC3') and suffix == 'ad-only-peer-assertion':
            continue
        if kind == 'NSEC' and owner == 'a.' + APEX:
            if suffix in ('wrong-key-or-untrusted-signer', 'cd-one-bogus-inspection'):
                faults = ['wrong']
            elif suffix == 'expired-or-not-yet-valid':
                faults = [variant]
            elif suffix == 'valid-selected-plus-unverified-spare':
                faults.append('wrong')
        sig = next(records, None)
        require(sig and same_record({k: v for k, v in sig.items() if k != 'rdata_sha256'},
                dict(owner=owner, kind='RRSIG', rdclass=spec['rdclass'], ttl=60)) and
                len(sig['rdata_sha256']) == len(faults), 'signature set differs')
        signer = zone
        if kind == 'DNSKEY':
            signer = owner
        elif kind == 'DS':
            signer = '.' if owner == PARENT else PARENT
        elif owner.endswith('.' + OTHER):
            signer = OTHER
        elif variant == 'parent' and kind == 'NSEC':
            signer = PARENT
        signed_owner = '*.w.example.' if kind == 'MX' and suffix == 'published-wildcard-positive' else owner
        verdicts = []
        for value in sig['rdata_sha256']:
            check = checks.pop(value, None)
            require(check and check['kind'] == kind and check['signer'] == signer and
                    check['owner'].lower() == signed_owner, 'signature provenance differs')
            verdicts.append(check['verdict'])
        require(sorted(verdicts) == sorted(faults), 'signature verification verdict differs')
    require(next(records, None) is None, 'unexpected supplied RRset')


def check_fixture(row, case, variant, plan):
    suffix = case['case_suffix']
    zone = PARENT if case['zone'] == PARENT else APEX
    require(same_record(plan['steps'], list(steps(case))) and plan['input_rcode'] == case['input_rcode']
            and plan['roles'] == case['proof_roles'], 'frozen questions or proof roles differ')
    authority = list(plan['proofs'])
    answers = []
    kind = expected(case)['answer']
    if kind:
        value = '1 ai.example.' if kind == 'MX' else 'target.corpus.example.'
        answers.append(dict(owner=case['query']['qname'], kind=kind, rdclass=1, ttl=60, data=value))
    else:
        authority.insert(0, dict(owner=zone, kind='SOA', rdclass=1, ttl=60,
                                 data=f'ns.{zone} hostmaster.{zone} 1 60 60 600 60'))
    require(same_record(row['authority_data'], authority) and same_record(row['answer_data'], answers),
            'proof owner, endpoint, bitmap or positive input differs')
    now = row['generated']
    require(type(now) is int and now > 0, 'signature check time missing')
    checks = {}
    for check in row['signature_checks']:
        value = check['signature_sha256']
        start, end = {'expired': (-7200, -3600), 'future': (3600, 7200)}.get(check['verdict'], (-60, 3600))
        require(digest(value) and value not in checks and
                same_record([check['inception'], check['expiration']], [now + start, now + end]),
                'signature identity or validity boundary differs')
        checks[value] = check
    chain = {name + '/' + kind for name in zones(case, variant)
             for kind in (['DNSKEY'] if name == '.' else ['DNSKEY', 'DS'])}
    require(set(row['chain']) == chain and digest(row['anchor_sha256']), 'trust chain differs')
    for key, section in row['chain'].items():
        name, kind = key.split('/')
        check_section(section, [dict(owner=name, kind=kind, rdclass=1)], checks, suffix, variant, zone)
    check_section(row['authority'], authority, checks, suffix, variant, zone)
    check_section(row['answers'], answers, checks, suffix, variant, zone)
    require(not checks, 'unbound signature witness')


def peer_work(case, variant, phase, query):
    # These are scoped daemon work regressions, separate from the RFC verdict.
    suffix = case['case_suffix']
    leaf = [(query['name'], query['kind'])]
    if phase == 'dispatch':
        return []
    if phase == 'repeat':
        return leaf if suffix == 'expired-or-not-yet-valid' else []
    if phase == 'covered':
        return leaf + [(APEX, 'DNSKEY')]
    if suffix in ('class-mismatch', TIMEOUT) or query['cd']:
        return leaf
    work = leaf + [(PARENT, 'DNSKEY'), (PARENT, 'DS'), ('.', 'DNSKEY')]
    if case['zone'] != PARENT:
        work.extend([(APEX, 'DNSKEY'), (APEX, 'DS')])
    if OTHER in zones(case, variant):
        work.extend([(OTHER, 'DNSKEY'), (OTHER, 'DS'), (PARENT, 'DNSKEY')])
    if variant == 'parent':
        work.append((PARENT, 'DNSKEY'))
    if suffix == WRONG_DS:
        work.extend([(APEX, 'DNSKEY')] * 2 + [(LEAF, 'NS')])
    if suffix == 'ad-only-peer-assertion':
        work.extend([(name, 'NS') for name in ('a.' + APEX, APEX, LEAF)])
    return work


def check_peer(events, case, variant, phase, query):
    work = peer_work(case, variant, phase, query)
    actual = [(e['name'], e['kind']) for e in events]
    require(actual[:1] == work[:1] and Counter(actual) == Counter(work), 'ordinary peer work differs')
    for event in events:
        fallback = event['kind'] == 'NS'
        bypass = query['cd'] or fallback
        leaf = (event['name'], event['kind']) == (query['name'], query['kind'])
        code = case['input_rcode'] if leaf else 'SERVFAIL' if fallback else 'NOERROR'
        meta = dict(rdclass=1, flags=0x110 if bypass else 0x130, edns=0, ednsflags=0x8000,
                    payload=1232, options=[] if bypass else [[5, '080a0d0e0f']], rcode=code,
                    ad=leaf and case['case_suffix'] == 'ad-only-peer-assertion')
        require(same_record({k: event[k] for k in meta}, meta) and digest(event['query_sha256'])
                and digest(event['reply_sha256']), 'peer request or fixture reply differs')


def check_exchange(row, case, variant, phase, query, ident, result):
    verdict = expected(case)
    dispatch = phase == 'dispatch'
    code = 5 if dispatch else {'NXDOMAIN': 3, 'SERVFAIL': 2, 'NOERROR': 0}[verdict['rcode']]
    flags = 0x8180 | code | (0x20 if verdict['ad'] else 0) | (0x10 if query['cd'] else 0)
    meta = dict(phase=phase, id=ident, flags=flags, edns=0, ednsflags=0x8000 if query['do'] and not dispatch else 0,
                payload=1232, query_sha256=request_digest(query, ident))
    require(same_record({k: result[k] for k in meta}, meta) and digest(result['reply_sha256'])
            and type(result['elapsed_ns']) is int and result['elapsed_ns'] > 0, 'client flags or question differ')
    suffix = case['case_suffix']
    if suffix == TIMEOUT:
        require(result['elapsed_ns'] >= (2_000_000_000 if phase == 'cold' else 1_000_000_000)
                and same_record(result['ede'], [0] if phase == 'cold' else [22, 13]),
                'unsupported-parameter timeout diagnostic differs')
    elif code == 2 and suffix != 'class-mismatch':
        require(any(same_record(result['ede'], [n]) for n in (6, 12)), 'validation diagnostic missing')
    else:
        require(result['ede'] == [], 'unexpected diagnostic')
    check_peer(result['peer'], case, variant, phase, query)
    for section in ('authority', 'answers'):
        supplied = row[section] if code in (0, 3) else []
        if not query['do']:
            supplied = [rr for rr in supplied if rr['kind'] == 'SOA']
        visible = result[section]
        require(len(visible) == len(supplied), 'returned RRset count differs')
        for rr, source in zip(visible, supplied, strict=True):
            require(type(rr['ttl']) is int and 55 <= rr['ttl'] <= source['ttl'] and
                    same_record(rr, dict(source, ttl=rr['ttl'])), 'client proof, answer or TTL differs')


def validate(record, *, require_current=True):
    build = check_capture(record, SOURCES, require_current, current_capture=CURRENT_CAPTURE,
                          current_build=(CURRENT_CANDIDATE / 'build.json', CURRENT_BUILD_SHA))
    require(record['case'] == CASE and same_record(record['build'], build) and
            same_record(record['runtime_source'], build['runtime_source']) and
            record['daemon_sha256'] == build['binary_sha256'], 'denial daemon build differs')
    require(sha(PLAN.read_bytes()) == PLAN_SHA, 'denial plan digest differs')
    plan = json.loads(PLAN.read_bytes())
    order = list(cases())
    require(list(plan) == [identity(c, v) for c, v in order] and len(plan) == 77 and len(record['passes']) == 2,
            'denial schedule differs')
    processes, anchors = set(), set()
    replies = peers = 0
    diagnostics = {}
    for run, label, sequence in zip(record['passes'], ['forward', 'reverse'], [order, order[::-1]], strict=True):
        require(run['order'] == label and len(run['rows']) == len(sequence), 'denial pass order or length differs')
        pair = {}
        for index, (row, (case, variant)) in enumerate(zip(run['rows'], sequence, strict=True)):
            key = identity(case, variant)
            require(row['id'] == key and digest(row['process']) and row['process'] not in processes and
                    same_record(row['exit_code'], 0), 'denial case, process or exit differs')
            processes.add(row['process'])
            check_fixture(row, case, variant, plan[key])
            if case['case_suffix'] in ('anchored-valid', WRONG_DS):
                pair[case['case_suffix']] = row
            if case['case_suffix'] != WRONG_DS:
                require(row['anchor_sha256'] not in anchors, 'unexpected trust context reuse')
                anchors.add(row['anchor_sha256'])
            schedule = list(steps(case))
            require(len(row['exchanges']) == len(schedule), 'denial exchange missing')
            for offset, ((phase, query), result) in enumerate(zip(schedule, row['exchanges'], strict=True)):
                check_exchange(row, case, variant, phase, query, 43000 + 4 * index + offset, result)
                if label == 'forward':
                    diagnostics[key, phase] = result['ede']
                else:
                    require(same_record(diagnostics[key, phase], result['ede']),
                            'diagnostic codes changed across independent passes')
                replies += 1
                peers += len(result['peer'])
        good, bad = pair['anchored-valid'], pair[WRONG_DS]
        changed = [key for key, value in good['chain'].items() if bad['chain'][key] != value]
        require(good['anchor_sha256'] == bad['anchor_sha256'] and good['authority'] == bad['authority'] and
                changed == [APEX + '/DS'] and good['chain'][changed[0]][0] != bad['chain'][changed[0]][0],
                'changed-DS control did not isolate the parent delegation')
    return dict(processes=len(processes), replies=replies, peer_queries=peers, anchors=len(anchors))


def verify(*, require_current=True):
    pinned(PREVIOUS / 'report.json.gz', ARCHIVE_SHA)
    validate(pinned(CANDIDATE / 'report.json.gz', ARCHIVE_REPORT_SHA), require_current=False)
    validate(pinned(PRE_Q046, PRE_Q046_SHA), require_current=False)
    validate(pinned(FOLDER / 'report.json.gz', PRIOR_SHA), require_current=False)
    validate(pinned(PRE_RELOAD / 'report.json.gz', PRE_RELOAD_SHA), require_current=False)
    validate(pinned(POOL_DOCS / 'report.json.gz', POOL_DOCS_SHA), require_current=False)
    validate(pinned(PRE_ACCOUNTING / 'report.json.gz', PRE_ACCOUNTING_SHA), require_current=False)
    validate(pinned(PRE_DOH_BODY / 'report.json.gz', PRE_DOH_BODY_SHA), require_current=False)
    validate(pinned(PRE_DNSCRYPT_OWNERSHIP / 'report.json.gz', PRE_DNSCRYPT_OWNERSHIP_SHA), require_current=False)
    validate(pinned(PRE_PERSISTENCE / 'report.json.gz', PRE_PERSISTENCE_SHA), require_current=False)
    validate(pinned(PRE_NATIVE_QUIC / 'report.json.gz', PRE_NATIVE_QUIC_SHA), require_current=False)
    validate(pinned(PRE_REPORT_TEST / 'report.json.gz', PRE_REPORT_TEST_SHA), require_current=False)
    validate(pinned(PRE_INDEXED_CACHE / 'report.json.gz', PRE_INDEXED_CACHE_SHA), require_current=False)
    validate(pinned(PRE_DESCRIPTORS / 'report.json.gz', PRE_DESCRIPTORS_SHA), require_current=False)
    validate(pinned(ADMISSION_DOCS / 'report.json.gz', ADMISSION_DOCS_SHA), require_current=False)
    return validate(pinned(CURRENT_CANDIDATE / 'report.json.gz', REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(verify(), 'ordinary denial observations verified. Independent review remains open.')
