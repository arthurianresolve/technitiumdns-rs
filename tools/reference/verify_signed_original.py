"""Audit signed Technitium observations independently of the candidate verdicts."""

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_corpus_cases import CANDIDATE, PLAN, PLAN_SHA, ROOT
from denial_replay import CAPTURE, pinned, pinned_bytes
from runtime_qualification import qualify_runtime_source
from signed_original_cases import PHASES, REFERENCE, REFERENCE_SHA, reads, schedule, sources
from verify_denial_bounds import SECOND, check_fixture as check_bounds
from verify_denial_corpus import (ARCHIVE_REPORT_SHA as CORPUS_SHA, WRONG_DS, check_fixture as check_corpus,
                                  digest, request_digest)
from verify_signed_stale_ttl import check_fixture as check_outage
from verify_validation_lifetimes import APEX, CHAIN, fixture as check_positive


ARCHIVE = ROOT / 'evidence/s05/signed-original-90402015/report.json.gz'
ARCHIVE_SHA = '82fbfea1309d5f70ce79db91a7ddcb04ddcd92f6f819ccb0624720fcb0ba6a9c'
PRE_RELOAD = ROOT / 'evidence/s05/signed-original-36937aa4/report.json.gz'
PRE_RELOAD_SHA = '9d9808ff589e16659781c0db7e5abd969b949dfee4fd143a36979980ff1fa602'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/signed-original-444c2cfe/report.json.gz'
PRE_DESCRIPTORS_SHA = '0170153449dc4493a1d0611ae83cefcf8d64b105096bd2efc1fa1fa38a91239d'
ADMISSION_DOCS = ROOT / 'evidence/s05/signed-original-ad6263d4/report.json.gz'
ADMISSION_DOCS_SHA = 'b0d8268cc0ec33aab4cd335bd402d432a3ab2c9bf522482b79ce6fd1dabea68a'
POOL_DOCS = ROOT / 'evidence/s05/signed-original-1618ca97/report.json.gz'
POOL_DOCS_SHA = '60383c9d67853f7afb273d1b1e9e20b3aa1fc9130908b7c537f48693c87d7b7c'
PRE_ACCOUNTING = ROOT / 'evidence/s05/signed-original-e2446ad6/report.json.gz'
PRE_ACCOUNTING_SHA = '060e1eeaf956a71edd0c21a578432984c5107a0ac5c65ee9941e6abc71190f35'
PRE_DOH_BODY = ROOT / 'evidence/s05/signed-original-ff1933d3/report.json.gz'
PRE_DOH_BODY_SHA = '1aae3d0728b8593935da4927d12577ee8dd776e05536bbd2eddaf377174f4be8'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/signed-original-a270ccb1/report.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = '89734bec4aac7d481725b2c2ab9d31a6759cde6452cb87e9811d1ce471a964b7'
PRE_PERSISTENCE = ROOT / 'evidence/s05/signed-original-474888c8/report.json.gz'
PRE_PERSISTENCE_SHA = '49c03d2614c57ba4b6892ba9d3c7b0631a12fa0bd670bb2152e282bed1d484c1'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/signed-original-3b02f5da/report.json.gz'
PRE_NATIVE_QUIC_SHA = '41a2ff977053e6d06bbc852981f8cda393f706dca4e36c3fa84a4e2fbaf185f3'
PRE_REPORT_TEST = ROOT / 'evidence/s05/signed-original-52a73aa9/report.json.gz'
PRE_REPORT_TEST_SHA = 'e13bbc895d58a1c42243cd7ba3f26218889100c4c43a1334f5a63e5d0a54a7fe'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/signed-original-adc2d99c/report.json.gz'
PRE_INDEXED_CACHE_SHA = '695df522ba886adc1dae29b0b8a1aae49f7e6adef9f3c02c40003d1ff77ca470'
REPORT = ROOT / 'evidence/s05/signed-original-bc39de29/report.json.gz'
REPORT_SHA = 'e23cc387601c14b966a34020b4b1546c3aa329e90da11b90239d06c21c416851'
ARCHIVE_REPORT = REPORT
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/signed-original-f2f1054b/report.json.gz'
CURRENT_REPORT_SHA = '858c11dff1ac929bcae9d6da17d48c59f81e319a0712bb5fbade34de855d2327'
CURRENT_CAPTURE = 'f2f1054b1dcc8cbd496f703cf04d5d6637013d17'
ARCHIVE_DRIVER_SHA = '05fb9b81a7aa4648205f1098c7f896d96ad5b1d6ae67e41d8baefcdc065f91bd'
CURRENT_DRIVER_SHA = '16b948880301beba8475bb9a307488f8d56c1498419f0a1fe6ac96da88fe28e8'
DRIVER_SHA = CURRENT_DRIVER_SHA
REPORT = CURRENT_REPORT
REPORT_SHA = CURRENT_REPORT_SHA

# Observations on the pinned original. The independent RFC verdicts for
# ordinary validation remain in RFC8198-REVIEW-CORPUS.json.
MISSING = {
    'qtype-present', 'cname-present', 'existing-owner-nxdomain', 'missing-query-role',
    'missing-wildcard-role', 'wildcard-exists', 'nsec-ent-nxdomain', 'owner-endpoint',
    'successor-endpoint', 'parent-ds-present', 'non-ds-at-cut', 'optout-missing-cpe',
    'true-delegation-control', 'missing-or-wrong-role', 'missing-cpe', 'next-closer-not-optout',
    'mixed-zones', 'unrelated-signed-component',
}
FAILURES = {WRONG_DS: [9], 'wrong-key-or-untrusted-signer': [9], 'ad-only-peer-assertion': [5]}


def corpus_reply(profile, phase, query):
    case, variant = profile
    suffix = case['case_suffix']
    if phase == 'dispatch':
        return 0x8185, [21]
    if suffix in FAILURES:
        return 0x8182, FAILURES[suffix]
    if suffix == 'expired-or-not-yet-valid':
        return 0x8182, [7 if variant == 'expired' else 8]
    if suffix == 'unknown-algorithm-or-flags' and variant == 'algorithm':
        return 0x8182, [0, 13]
    if query['cd']:
        return 0x8193, [9]
    missing = (suffix in MISSING or (suffix == 'descendant-denial' and variant == 'nsec3')
               or (suffix == 'known-nsec-or-rrsig' and variant in ('NSEC-2', 'NSEC-4')))
    if missing and phase == 'repeat':
        return 0x8182, [12]
    clear = ((phase == 'cold' and suffix == 'valid-selected-plus-unverified-spare')
             or (phase == 'repeat' and not query['do']))
    return (0x8180 if clear else 0x81a0) | (3 if case['input_rcode'] == 'NXDOMAIN' else 0), [12] if missing else []


def check_peer(events, query, group, profile, phase, refetch):
    leaf = (query['name'], query['kind'])
    suffix = profile[0]['case_suffix'] if group == 'corpus' else None
    code = 'NOERROR'
    if group == 'corpus':
        code = profile[0]['input_rcode']
    elif group == 'bounds' or (group == 'outage' and profile['kind'] in ('NSEC', 'NSEC3')):
        code = 'NXDOMAIN'
    elif phase == 'outage':
        code = 'SERVFAIL'
    work = []
    if phase in ('cold', 'prime'):
        work = [leaf, *reversed(CHAIN)]
        if group == 'corpus':
            if profile[0]['zone'] == 'example.':
                work = work[:-2]
            if suffix == 'mixed-zones' or profile[1] == 'sibling':
                work.extend([('other.example.', 'DS'), ('other.example.', 'DNSKEY')])
            if suffix == 'ad-only-peer-assertion':
                work.append(('a.' + APEX, 'DS'))
    elif refetch or phase == 'covered':
        work = [leaf] * (2 if group == 'positive' and query['kind'] == 'DNSKEY' else 1)
    require(len(events) == len(work), 'reference peer count differs')
    for event, (name, kind) in zip(events, work, strict=True):
        rcode = code if (name, kind) == leaf else 'SERVFAIL' if name == 'a.' + APEX else 'NOERROR'
        meta = dict(name=name, kind=kind, rdclass=1, flags=0x110, edns=0, ednsflags=0x8000, payload=1232,
                    options=[], rcode=rcode, ad=suffix == 'ad-only-peer-assertion' and (name, kind) == leaf)
        require(same_record({k: event[k] for k in meta}, meta)
                and digest(event['query_sha256']) and digest(event['reply_sha256']), 'reference peer work differs')


def check_read(row, profile, index, offset, phase, query, reply):
    group = row['group']
    start, end = reply['before_ns'], reply['after_ns']
    require(all(type(v) is int for v in (start, end, reply['elapsed_ns'])) and
            start >= row['generated'] * SECOND and 0 < reply['elapsed_ns'] <= end - start + 1000000
            and (not offset or start > row['replies'][offset - 1]['after_ns']), 'reference timing differs')
    age = (start - row['replies'][0]['after_ns']) // SECOND if offset else 0
    answers, authority, refetch = [], [], False
    flags, ede = 0x81a3, []
    if group == 'corpus':
        flags, ede = corpus_reply(profile, phase, query)
        if flags & 15 in (0, 3):
            answers = row['answers']
            authority = row['authority'] if query['do'] else row['authority'][:1]
    elif group == 'outage':
        second = PHASES[offset][1]
        require(start // SECOND == end // SECOND == row['generated'] + second, 'outage boundary missed')
        positive = profile['kind'] not in ('NSEC', 'NSEC3')
        if positive:
            refetch = phase == 'outage'
            flags, ede = 0x81a0, [3] if second else []
            answers = [dict(rr, ttl=12 - second if second else 1) for rr in row['supplied']]
        else:
            authority = row['supplied']
            age = second
    else:
        positive = group == 'positive'
        value = min(profile[1]) if positive else profile['value']
        if value in ('inception', 'expiration'):
            require(start // SECOND == end // SECOND == row['generated'], 'fresh boundary missed')
        # The reference rounds UTC seconds before comparing RRSIG times.
        late = value == 'expiration' and profile.get('late', False)
        if value == 'expiration' and phase == 'cold':
            midpoint = row['generated'] * SECOND + SECOND // 2
            require(start > midpoint if late else end < midpoint, 'ambiguous expiration boundary')
        if value in ('expired', 'future') or late:
            flags, ede = 0x8182, [8 if value == 'future' else 7]
        else:
            require(age == {'cold': 0, 'repeat': 0, 'aged': 1, 'expired': value}[phase],
                    'reference cache age differs')
            expired = phase == 'expired' or (value == 0 and phase == 'repeat')
            refetch = expired and (profile[1][0] == value if positive else profile['bound'] in ('minimum', 'soa'))
            if refetch:
                age = 0
            supplied = [dict(rr, ttl=max(2, rr['ttl'] - age)) for rr in row['supplied']]
            if positive:
                flags, ede = 0x81a0, [3] if expired and not refetch else []
                answers = supplied
            else:
                authority = supplied
    ident = 50000 + 10 * index + offset
    meta = dict(phase=phase, id=ident, flags=flags, edns=0, ednsflags=0x8000 if query['do'] else 0,
                payload=1232, query_sha256=request_digest(query, ident), ede=ede)
    require(same_record({k: reply[k] for k in meta}, meta) and digest(reply['reply_sha256']),
            'reference question, flags or diagnostic differs')
    for actual, expected in ((reply['answers'], answers), (reply['authority'], authority)):
        require(len(actual) == len(expected), 'reference section count differs')
        for rr, source in zip(actual, expected, strict=True):
            # Cache TTLs are integer seconds. Prime finishes partway through
            # second zero, so a denial can age by one fewer whole second.
            if group == 'outage' and not positive:
                require(rr['ttl'] in (60 - age, min(60, 61 - age)), 'reference denial TTL differs')
                source = dict(source, ttl=rr['ttl'])
            require(same_record(rr, source), 'reference returned a different RRset or TTL')
    check_peer(reply['peer'], query, group, profile, phase, refetch)


def compare_corpus(rows):
    # The independent fixture plan fixes the case IDs and phase order.
    # Compare like-for-like work without equating flags with full wire parity.
    stock = pinned(CANDIDATE / 'report.json.gz', CORPUS_SHA)
    candidate = [r for run in stock['passes'] for r in run['rows']]
    original = [r for r in rows if r['group'] == 'corpus']
    flags = diagnostics = 0
    for reference, native in zip(original, candidate, strict=True):
        require(reference['label'] == native['id'], 'denial comparison order differs')
        for left, right in zip(reference['replies'], native['exchanges'], strict=True):
            require(left['phase'] == right['phase'], 'denial comparison phase differs')
            flags += left['flags'] == right['flags']
            diagnostics += (left['flags'], left['ede']) == (right['flags'], right['ede'])
    require((flags, diagnostics) == (184, 116), 'denial comparison changed')

    def work(exchanges):
        requests = [event for reply in exchanges for event in reply['peer']]
        return (len(requests), sum(event['kind'] == 'DNSKEY' for event in requests),
                sum(len(reply['peer']) for reply in exchanges if reply['phase'] == 'repeat'))

    require(work([t for r in original for t in r['replies']]) == (894, 444, 0)
            and work([t for r in candidate for t in r['exchanges']]) == (878, 434, 4),
            'denial peer totals changed')


def validate(record, *, require_current=True):
    current = record['source_commit'] == CURRENT_CAPTURE
    capture = CURRENT_CAPTURE if current else CAPTURE
    driver = CURRENT_DRIVER_SHA if current else ARCHIVE_DRIVER_SHA
    require(same_record(record['schema'], 1) and record['source_commit'] == capture and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1')
            and record['driver_sha256'] == driver, 'reference collector differs')
    qualify_runtime_source(record['runtime_source'], ROOT, capture, require_current=require_current)
    require(record['sources'] == sources(capture, require_current), 'signed reference inputs differ')
    plan = pinned(PLAN, PLAN_SHA)
    assemblies = pinned(ROOT / REFERENCE, REFERENCE_SHA)['provenance']['assemblies']
    profiles = list(schedule())
    require(len(record['rows']) == 2 * len(profiles) == 254, 'reference schedule incomplete')
    pids, anchors = set(), set()
    replies = peers = 0
    for index, (item, row) in enumerate(zip(profiles + profiles[::-1], record['rows'], strict=True)):
        group, label, profile = item
        pid = row['identity']['pid']
        require(type(pid) is int and pid > 0 and pid not in pids and same_record(row['exit_code'], 0)
                and same_record(row['identity'], dict(pid=pid, runtime='10.0.16', assemblies=assemblies))
                and row['group'] == group and row['label'] == label and digest(row['anchor']),
                'reference process, assembly or profile differs')
        pids.add(pid)
        if index % len(profiles) == 0:
            pairs, chains = {}, {}
        if group == 'corpus':
            check_corpus(dict(row, anchor_sha256=row['anchor'], signature_checks=row['signatures']),
                         *profile, plan[label])
            if profile[0]['case_suffix'] in ('anchored-valid', WRONG_DS):
                pairs[profile[0]['case_suffix']] = row
        elif group == 'bounds':
            check_bounds(row, profile)
            if profile['bound'] == 'chains':
                chains[profile['value']] = row
        elif group == 'positive':
            check_positive(row, profile[0], plan)
            query = next(reads(group, profile))[1]
            original = row['chain'][query['name'] + '/' + query['kind']]
            require(same_record(row['supplied'], [dict(r, ttl=t) for r, t in zip(original, profile[1], strict=True)]),
                    'positive data or signature input differs')
        else:
            check_outage(row, profile)
        if not ((group == 'corpus' and profile[0]['case_suffix'] == WRONG_DS)
                or (group == 'bounds' and profile['bound'] == 'chains' and profile['value'] != 'plain')):
            require(row['anchor'] not in anchors, 'reference trust context reused')
            anchors.add(row['anchor'])
        if (index + 1) % len(profiles) == 0:
            good, bad = pairs['anchored-valid'], pairs[WRONG_DS]
            require(good['anchor'] == bad['anchor'] and good['authority'] == bad['authority']
                    and [k for k in good['chain'] if good['chain'][k] != bad['chain'][k]] == [APEX + '/DS']
                    and good['chain'][APEX + '/DS'][0] != bad['chain'][APEX + '/DS'][0], 'DS control differs')
            base = chains['plain']
            for order, case in chains.items():
                supplied = base['supplied'][:2] + [r for key in order.split('+') for r in chains[key]['supplied'][2:]]
                require(case['anchor'] == base['anchor'] and case['chain'] == base['chain']
                        and supplied == case['supplied'], 'NSEC3 chain order control differs')
        phases = list(reads(group, profile))
        require(len(phases) == len(row['replies']), 'reference read missing')
        for offset, ((phase, query), reply) in enumerate(zip(phases, row['replies'], strict=True)):
            check_read(row, profile, index, offset, phase, query, reply)
            replies += 1
            peers += len(reply['peer'])
    compare_corpus(record['rows'])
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
