"""Verify the paired Q040 received-lifetime cases, including the failing baseline."""

import json

from compare_policy_lists import require
from denial_replay import CAPTURE, PRE_INDEXED_CACHE, PRE_REPORT_TEST, PRE_NATIVE_QUIC, PRE_PERSISTENCE, PRE_DNSCRYPT_OWNERSHIP, PRE_DOH_BODY, PRE_ACCOUNTING, POOL_DOCS, ADMISSION_DOCS, PRE_DESCRIPTORS, PRE_Q046_CORPUS, PRE_RELOAD, PREVIOUS, PRIOR_CORPUS, check_capture, pinned
from compare_resolver_validation import same_record
from denial_corpus_cases import CANDIDATE, PLAN, PLAN_SHA, ROOT, sha
from validation_lifetime_cases import (ABSENT, APEX, BEFORE, CUT, FAMILY, FULL,
                                       INPUTS, REPORT, REFERENCE_BEFORE, question, schedule)
from verify_denial_corpus import digest, request_digest
from verify_zero_coexistence import validate_build


ARCHIVE_SHA = '6d118d403b9108e14d7b1783955c6401c451176bc82e9323a051c0286fb1ce56'
PRE_ACCOUNTING_SHA = 'aeed8307324d70ff94c87d7a091a6e9025a2d2384fc07171fe63af5d1f1723e5'
PRE_DOH_BODY_SHA = '42bd1920f71542b3c29e450ac5ce4f4b054fe417142bcd3c86d326c28ed53782'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'cf3fbaf8e158e596ee56e77429b5110772457ab6c093adf9952960a98bf3351a'
PRE_PERSISTENCE_SHA = 'f184d5000d2c2ab738a749816abcd3866f80ea11f824a97ca726e0ce09fbeec6'
PRE_NATIVE_QUIC_SHA = '3dfa88329feebeb0d26ac3d0fdef45a490c992a93c869e030b95f5cb595a8351'
PRE_REPORT_TEST_SHA = '544592c3fde3098908f3434ea2984b6673c0dc61379a642447620e3dfbed07f1'
PRE_INDEXED_CACHE_SHA = '1ff713558783a4581f6d5d3909549cfa7c90dcbbbda1ca151fabca9b33426a06'
REPORT_SHA = '3d5b7915f69b26edc1d91133d32abbfadacc6f3b9b68bbcd98a16098f04bc85c'
ARCHIVE_REPORT = CANDIDATE / 'lifetimes.json.gz'
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/denial-lifetimes-f2f1054b/lifetimes.json.gz'
CURRENT_REPORT_SHA = '3b036bc3eba96839d27d1bf903cfafc7a05ce34b5f96f93722b92d3cd8f8ebc5'
CURRENT_CAPTURE = 'f2f1054b1dcc8cbd496f703cf04d5d6637013d17'
CURRENT_CANDIDATE = ROOT / 'evidence/s05/denial-corpus-00567608'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
PRE_DESCRIPTORS_SHA = '83335c14a5cba0391dbfb803c553149e9a08a41966bf0ee5b7d32c1ebe19d1b8'
ADMISSION_DOCS_SHA = '356a943a94c3f3840d37934524ca51d84ff2cb357824ede142929554892bfbfa'
POOL_DOCS_SHA = '7634060312aa1b2a78d36b08d52ed73ece5e4682414cead946def3b7ee19cfa8'
PRE_RELOAD_SHA = '9a9085d135588f1b32d73bb7f90b88c7b1e99b5e2399f74f8d671c10ef81f1fa'
PRIOR_SHA = '3df5ec970140748845597cf03908461d17e2be9362f06182a1638573b90cf147'
REFERENCE_BEFORE_SHA = '5cf3885e2b9538e2848f320e1c8a86071f0f5ede7171039178937e6a6de5c523'
BEFORE_SHA = 'cb2acd195090c3285b80439673612f47feee8dff4b31d90bea5f2adaa7f9d9b6'
PARENT = 'example.'
CHAIN = [(APEX, 'DNSKEY'), (APEX, 'DS'), (PARENT, 'DNSKEY'), (PARENT, 'DS'), ('.', 'DNSKEY')]
# These are build-specific resource observations. Semantic TTL limits are
# derived separately from the supplied data, selected signature and prior age.
ANSWER_BYTES = {CUT: 1561, APEX: 1537, PARENT: 1488, 'NSEC': 3050, 'NSEC3': 4103}
REUSE_BYTES = {CUT: 2322, APEX: 2306, PARENT: 2264}


def answer_charge(charge, *, indexed):
    """Include the indexed FIFO reservation only for a resident ordinary answer."""
    # S05-WAITER-CAP independently measured the 48-byte increment on both builds.
    return charge + 48 if indexed and charge else charge


def budget(cap, answer=None, reuse=None, *, indexed=False, failure_budget=False):
    expected = dict(cache_entry_limit=1, cache_entries=int(answer is not None),
                cache_reserved_bytes=answer_charge(ANSWER_BYTES.get(answer, 0), indexed=indexed), failure_entries=0,
                validation_reuse_entry_limit=cap, validation_reuse_byte_limit=65536 * cap,
                validation_reuse_entries=int(reuse is not None) * cap,
                validation_reuse_reserved_bytes=REUSE_BYTES.get(reuse, 0) * cap)
    if failure_budget:
        expected.update(failure_byte_limit=1024 * 1024, failure_reserved_bytes=0,
                        failure_fifo_evictions=0)
    return expected


def check_pair(section, name, kind, ttls, checks, window='valid'):
    require(len(section) == 2, 'missing signed pair')
    for record, rrtype, ttl in zip(section, (kind, 'RRSIG'), ttls, strict=True):
        hashes = record['rdata_sha256']
        require(len(hashes) == 1 and digest(hashes[0]) and same_record(
            record, dict(owner=name.lower(), kind=rrtype, ttl=ttl, rdclass=1, rdata_sha256=hashes)),
            'wire TTL or signed RRset differs')
    signature = checks[section[1]['rdata_sha256'][0]]
    signer = {CUT: APEX, APEX: PARENT, PARENT: '.'}[name] if kind == 'DS' else name if kind == 'DNSKEY' else APEX
    require(signature['signer'] == signer and signature['owner'].lower() == name.lower() and
            signature['kind'] == kind and signature['verdict'] == window, 'signature provenance differs')


def fixture(row, kind, plan):
    checks = {}
    now = row['generated']
    require(type(now) is int and now > 0, 'fixture time missing')
    for sig in row['signatures']:
        key = sig['signature_sha256']
        start, end = {'valid': (-60, 3600), 'expired': (-7200, -3600), 'future': (3600, 7200)}[sig['verdict']]
        require(digest(key) and key not in checks and
                same_record([sig['inception'], sig['expiration']], [now + start, now + end]),
                'signature window differs')
        checks[key] = sig
    denial = kind in ('NSEC', 'NSEC3')
    chain = CHAIN if denial else CHAIN + [(CUT, 'DS'), (CUT, 'DNSKEY')]
    require(set(row['chain']) == {n + '/' + k for n, k in chain}, 'chain differs')
    for name, rrtype in chain:
        check_pair(row['chain'][name + '/' + rrtype], name, rrtype, FULL, checks)
    authority = []
    if denial:
        suffix = 'NSEC-NAME/complete' if kind == 'NSEC' else 'NSEC3-SHAPE/valid-shape'
        authority = [dict(owner=APEX, kind='SOA', ttl=60, rdclass=1,
                          data=f'ns.{APEX} hostmaster.{APEX} 1 60 60 600 60')]
        authority.extend(plan['S05-VALIDATION-002/R8198-' + suffix + ':base']['proofs'])
    require(same_record(row['authority'], authority) and
            len(checks) == len(chain) + (len(authority) if denial else 2), 'denial geometry or signatures differ')
    return checks


def check_peer(events, query, first, expired, cap, first_zero, eviction_hit):
    leaf = (query['name'], query['kind'])
    work = [] if eviction_hit else [leaf]
    if first:
        work.extend(CHAIN[1:] if leaf == CHAIN[0] else CHAIN)
    elif not cap and (expired or first_zero):
        work.append(CHAIN[0])
    require([(e['name'], e['kind']) for e in events] == work, 'physical peer work differs')
    for event in events:
        meta = dict(rdclass=1, flags=0x130, edns=0, ednsflags=0x8000, payload=1232,
                    options=[[5, '080a0d0e0f']], rcode='NXDOMAIN' if event['name'] == ABSENT else 'NOERROR', ad=False)
        require(same_record({k: event[k] for k in meta}, meta) and digest(event['query_sha256'])
                and digest(event['reply_sha256']), 'peer envelope differs')


def check_run(row, profile, run, checks, *, indexed, require_current):
    kind, cap = profile['kind'], profile['capacity']
    baseline = run['role'] == 'before'
    failure_budget = 'failure_byte_limit' in run['initial']
    require(not require_current or baseline or failure_budget,
            'current validation-lifetime evidence requires native resource budget version 7')
    require(same_record(run['initial'], budget(cap, failure_budget=failure_budget)) and
            same_record(run['exit_code'], 0),
            'initial occupancy or shutdown differs')
    steps = profile['steps']
    require(len(run['replies']) == len(steps), 'missing exchange')
    previous = None
    work = 0
    for i, (step, result) in enumerate(zip(steps, run['replies'], strict=True)):
        query = question(kind, step)
        name, rrtype = query['name'], query['kind']
        denial = rrtype == 'A'
        invalid = step in ('expired', 'future')
        ttls = FULL if isinstance(step, str) else step
        wire = result['supplied']
        if denial:
            require(len(wire) == 2 * len(row['authority']), 'missing authority')
            for j, rr in enumerate(row['authority']):
                check_pair(wire[2*j:2*j+2], rr['owner'], rr['kind'], ttls, checks)
            identity = [r['rdata_sha256'] for r in wire]
            require(previous is None or identity == previous, 'denial changed during TTL replay')
            previous = identity
        else:
            check_pair(wire, name, rrtype, ttls, checks, step if invalid else 'valid')
            for j, source in enumerate(row['chain'][name + '/' + rrtype]):
                if not (invalid and j == 1):
                    require(same_record(wire[j], dict(source, ttl=ttls[j])), 'signed content changed')
        ident = 45000 + 10 * profile['index'] + i
        flags = 0x8182 if invalid else 0x81a3 if denial else 0x81a0
        meta = dict(phase=str(i), id=ident, flags=flags, edns=0, ednsflags=0x8000, payload=1232,
                    query_sha256=request_digest(query, ident), ede=[6] if invalid else [])
        require(same_record({k: result[k] for k in meta}, meta) and digest(result['reply_sha256'])
                and type(result['elapsed_ns']) is int and result['elapsed_ns'] > 0, 'client flags or question differ')
        # In the historical build, the initial selected signature TTL was
        # omitted from verdict storage. Keep that failure explicit.
        prior = steps[0][0] if baseline else min(steps[0])
        first_zero = i == 1 and prior == 0
        eviction_hit = cap and step == 'evict' and kind in ('NSEC', 'NSEC3')
        check_peer(result['peer'], query, i == 0, invalid, cap, first_zero, eviction_hit)
        work += len(result['peer'])
        if invalid:
            require(not result['answers'] and not result['authority'], 'invalid signature answered')
        else:
            limit = min(ttls)
            if step != 'evict' and i > 0 and prior > 0:
                limit = min(limit, prior - 1)
            visible = result['authority'] if denial else result['answers']
            require(len(visible) == len(wire) and not result['answers' if denial else 'authority'],
                    'answer or proof count differs')
            for record, source in zip(visible, wire, strict=True):
                ttl = record['ttl']
                require(type(ttl) is int and max(0, limit - 1) <= ttl <= limit and
                        same_record(record, dict(source, ttl=ttl)), 'client lifetime or content differs')
        answer = kind if denial else name
        reuse = APEX if denial else name
        if invalid or min(ttls) == 0:
            answer, reuse = APEX if i else None, APEX
        expected = budget(cap, answer, reuse, indexed=indexed, failure_budget=failure_budget)
        require(same_record(result['snapshot'], expected), 'cache charge or retention differs')
    return work



def validate_before_rebuild(build):
    """Require the independently rebuilt baseline's exact old source and setup."""
    from native_stock_build import validate as validate_stock
    original = pinned(REFERENCE_BEFORE, REFERENCE_BEFORE_SHA)
    validate_stock(build, require_current=False)
    fields = ('source_commit', 'runtime_source', 'rustc', 'cargo', 'features',
              'profile', 'cargo_lock_sha256')
    require(all(same_record(build[field], original[field]) for field in fields) and
            [arg for arg in build['cargo_args'] if arg != '--message-format=json'] == original['cargo_args'] and
            build['environment']['CARGO_PROFILE_DEV_DEBUG'] == original['environment']['CARGO_PROFILE_DEV_DEBUG'],
            'before-fix rebuild source, compiler or feature profile differs')


def validate(record, *, require_current=True):
    build = check_capture(record, INPUTS, require_current, current_capture=CURRENT_CAPTURE,
                          current_build=(CURRENT_CANDIDATE / 'build.json', CURRENT_BUILD_SHA))
    # The first two comparisons predate the audited rebuild of the before-fix daemon.
    historical = record['source_commit'] in (PRE_Q046_CORPUS, PRIOR_CORPUS)
    previous = (pinned(REFERENCE_BEFORE, REFERENCE_BEFORE_SHA) if historical
                else pinned(BEFORE, BEFORE_SHA))
    if not historical:
        validate_before_rebuild(previous)
    require(record['family'] == FAMILY and sha(PLAN.read_bytes()) == PLAN_SHA and
            record['binaries'] == dict(before=previous['binary_sha256'],
                                       after=build['binary_sha256']), 'lifetime source or case differs')
    validate_build(dict(build=previous, source_commit=previous['source_commit'],
                        runtime_source=previous['runtime_source'],
                        daemon_sha256=record['binaries']['before']), 'stock', require_current=False)
    profiles = list(schedule())
    require(len(profiles) == 26 and len(record['rows']) == 52, 'paired schedule differs')
    plan = json.loads(PLAN.read_bytes())
    processes, anchors = set(), set()
    work = dict(before=0, after=0)
    replies = 0
    for i, (row, profile) in enumerate(zip(record['rows'], profiles + profiles[::-1], strict=True)):
        require(same_record(row['profile'], json.loads(json.dumps(profile))) and
                digest(row['anchor']) and row['anchor'] not in anchors, 'profile or anchor differs')
        anchors.add(row['anchor'])
        checks = fixture(row, profile['kind'], plan)
        roles = ['before', 'after'] if i < len(profiles) else ['after', 'before']
        require([r['role'] for r in row['runs']] == roles, 'paired order differs')
        for run in row['runs']:
            require(digest(run['process']) and run['process'] not in processes, 'duplicate process')
            processes.add(run['process'])
            indexed = record['source_commit'] in (CAPTURE, CURRENT_CAPTURE) and run['role'] == 'after'
            work[run['role']] += check_run(row, profile, run, checks, indexed=indexed,
                                           require_current=require_current)
            replies += len(run['replies'])
        pair = [[r['supplied'] for r in run['replies']] for run in row['runs']]
        require(same_record(*pair), 'paired signed inputs differ')
    return dict(processes=len(processes), replies=replies, peers=work, anchors=len(anchors))


def verify(*, require_current=True):
    pinned(PREVIOUS / 'lifetimes.json.gz', ARCHIVE_SHA)
    validate(pinned(REFERENCE_BEFORE.parent.with_name('denial-corpus-8564f04e') / 'lifetimes.json.gz',
                    '71378c949916072e2a119102759356a4ecb1279f686e8bb6cb78fdf9ac2fe997'), require_current=False)
    validate(pinned(REPORT, PRIOR_SHA), require_current=False)
    validate(pinned(PRE_RELOAD / 'lifetimes.json.gz', PRE_RELOAD_SHA), require_current=False)
    validate(pinned(POOL_DOCS / 'lifetimes.json.gz', POOL_DOCS_SHA), require_current=False)
    validate(pinned(PRE_ACCOUNTING / 'lifetimes.json.gz', PRE_ACCOUNTING_SHA), require_current=False)
    validate(pinned(PRE_DOH_BODY / 'lifetimes.json.gz', PRE_DOH_BODY_SHA), require_current=False)
    validate(pinned(PRE_DNSCRYPT_OWNERSHIP / 'lifetimes.json.gz', PRE_DNSCRYPT_OWNERSHIP_SHA), require_current=False)
    validate(pinned(PRE_PERSISTENCE / 'lifetimes.json.gz', PRE_PERSISTENCE_SHA), require_current=False)
    validate(pinned(PRE_NATIVE_QUIC / 'lifetimes.json.gz', PRE_NATIVE_QUIC_SHA), require_current=False)
    validate(pinned(PRE_REPORT_TEST / 'lifetimes.json.gz', PRE_REPORT_TEST_SHA), require_current=False)
    validate(pinned(PRE_INDEXED_CACHE / 'lifetimes.json.gz', PRE_INDEXED_CACHE_SHA), require_current=False)
    validate(pinned(PRE_DESCRIPTORS / 'lifetimes.json.gz', PRE_DESCRIPTORS_SHA), require_current=False)
    validate(pinned(ADMISSION_DOCS / 'lifetimes.json.gz', ADMISSION_DOCS_SHA), require_current=False)
    validate(pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA), require_current=False)
    return validate(pinned(CURRENT_REPORT, CURRENT_REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(verify(), 'paired lifetimes verified. Independent review remains open.')
