"""Audit signed denial lifetimes and complete NSEC3 chains on both daemon builds."""

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_bound_cases import APEX, INPUTS, QUESTION, SALTS, schedule
from denial_corpus_cases import CANDIDATE, FOLDER, ROOT
from denial_replay import CAPTURE, PRE_INDEXED_CACHE, PRE_REPORT_TEST, PRE_NATIVE_QUIC, PRE_PERSISTENCE, PRE_DNSCRYPT_OWNERSHIP, PRE_DOH_BODY, PRE_ACCOUNTING, POOL_DOCS, ADMISSION_DOCS, PRE_DESCRIPTORS, PRE_RELOAD, check_capture, pinned
from verify_denial_corpus import digest, request_digest
from verify_validation_lifetimes import CHAIN, answer_charge, budget, check_pair
from verify_zero_coexistence import validate_build

BASELINE = 'c50d44da0662f2d3afd613d0452a7a737bd0d8bc'
BEFORE_SHA = 'ca1739ef6028ede6683bac53c54afee0993800e5b47bf38cd1e012dd6e24b3fa'
PRE_Q046 = FOLDER.parent / 'denial-corpus-8564f04e/bounds.json.gz'
PRE_Q046_SHA = '8bddb8fcfc6edf835b0d8af7f81a7b90edf5f1166bab88e6ef188ec138f3a666'
PRE_ACCOUNTING_SHA = 'ebf76421c661b0400e507077e45e28d08801c58eee8b29d0010e9cba3d109871'
PRE_DOH_BODY_SHA = 'c1abfda194d5b32c09d54a536f2e6928c994287e725f15a3c126421383bcae05'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'd1cbefd8eee67fa5cc8af2791da4009000cde336348a71121c53403ef049e376'
PRE_PERSISTENCE_SHA = 'a46598873fff298472f574c65a4b1192c244fcf2e3f36c922a39832709f61380'
PRE_NATIVE_QUIC_SHA = 'dd3773fa88c67ff2e499854bf6228508a2ecf918e01ba8a8af22217cdd6648ac'
PRE_REPORT_TEST_SHA = '434f4d4214bfec7c9be85221a69f556b0b0516957328393932207ccec6dcb6f2'
PRE_INDEXED_CACHE_SHA = 'd7327b901cb027d34628b59c2ae59c63e309f4532549d6c6c5aec403585f67d5'
AFTER_SHA = '6006fd620a7f51c13592830d3fc1ba9eb200eb16ba5c96137bb41e715be6f0b5'
ARCHIVE_REPORT = CANDIDATE / 'bounds.json.gz'
ARCHIVE_REPORT_SHA = AFTER_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/denial-bounds-a5d659c3/bounds.json.gz'
CURRENT_REPORT_SHA = 'ceb9ba83839af9d44d492cc64d6e8cf47242ec7d75c14bb981fa852d4f734ec5'
CURRENT_CAPTURE = 'a5d659c3a8c472005ff78ebc1a44d038d279ea2b'
CURRENT_BUILD = ROOT / 'evidence/s05/denial-corpus-00567608/build.json'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
PRE_DESCRIPTORS_SHA = '136631d2fa3135da99f0e55a09df8645b872f11f254328e8a1e030ec803a91d5'
ADMISSION_DOCS_SHA = '19f2c8ebf31e63e4449733746cc291522408acc017e4b8ad02455d9145bf516e'
POOL_DOCS_SHA = 'da84e72f90091bc9e98bde40e481ec5a848c626c82cd6c55971a11574454a2b2'
PRE_RELOAD_SHA = 'e7a9a53b26e56a316e97b9c73a4f39f162c84ed42a77c44ceebb3a7c131c2a3f'
PRIOR_SHA = '905d0f03c37a75d1d7d98429da52d60fb36df80604cc57ac2f6791de4f3a248c'
OWNERS = {'plain': '231C1TDSBLK10AAHDT2S2IIQ2RME3U1B', 'salted': 'C10I5OVJ0MKASIA69VJO1JIET99O5BUT'}
WINDOW = {'valid': (-60, 3600), 'inception': (0, 3600), 'expiration': (-60, 0),
          'expired': (-7200, -3600), 'future': (3600, 7200)}
SECOND = 10**9


def check_fixture(row, profile):
    def limit(field):
        return profile['value'] if profile['bound'] == field else 60

    now = row['generated']
    require(type(now) is int and now > 0, 'missing generation time')
    window = profile['value'] if profile['bound'] == 'window' else 'valid'
    checks = {}
    for sig in row['signatures']:
        key = sig['signature_sha256']
        proof = sig['kind'] in ('NSEC', 'NSEC3')
        start, end = WINDOW[window if proof else 'valid']
        require(digest(key) and key not in checks and
                same_record([sig['inception'], sig['expiration'], sig['original_ttl']],
                            [now + start, now + end, limit('original') if proof else 60]),
                'signature window or original TTL differs')
        checks[key] = sig
    require(set(row['chain']) == {name + '/' + kind for name, kind in CHAIN}, 'wrong trust chain')
    for name, kind in CHAIN:
        check_pair(row['chain'][name + '/' + kind], name, kind, (60, 60), checks)

    authority = [dict(owner=APEX, kind='SOA', ttl=limit('soa'), rdclass=1,
                      data=f"ns.{APEX} hostmaster.{APEX} 1 60 60 600 {limit('minimum')}")]
    if profile['kind'] == 'NSEC':
        authority.append(dict(owner=APEX, kind='NSEC', ttl=limit('proof'), rdclass=1,
                              data=APEX + ' NS SOA RRSIG NSEC DNSKEY'))
    else:
        labels = profile['value'].split('+') if profile['bound'] == 'chains' else ['plain']
        for label in labels:
            owner = OWNERS[label]
            authority.append(dict(owner=owner + '.' + APEX, kind='NSEC3', ttl=limit('proof'), rdclass=1,
                                  data=f'1 0 0 {SALTS[label]} {owner.lower()} NS SOA RRSIG DNSKEY NSEC3PARAM'))
    require(same_record(row['authority'], authority) and len(row['supplied']) == 2 * len(authority)
            and len(checks) == len(CHAIN) + len(authority), 'denial geometry differs')
    for i, rr in enumerate(authority):
        ttl = limit('signature' if i else 'soa_signature')
        verdict = window if i and window in ('expired', 'future') else 'valid'
        check_pair(row['supplied'][2*i:2*i+2], rr['owner'], rr['kind'], (rr['ttl'], ttl), checks, verdict)


def check_peer(events, phase, profile, failed_boundary):
    value = profile['value']
    invalid = value in ('expired', 'future')
    leaf = (QUESTION['name'], 'A')
    work = []
    if phase == 'cold':
        work = [leaf, *CHAIN]
    elif invalid or value == 0 or phase == 'expired' or (value == 'expiration' and not failed_boundary):
        work = [leaf]
        if not invalid and profile['bound'] != 'minimum':
            work.append(CHAIN[0])
    if invalid:
        work.extend((n, 'NS') for n in (QUESTION['name'], APEX, 'example.'))
    require([(e['name'], e['kind']) for e in events] == work, 'physical peer work differs')
    for event in events:
        fallback = event['kind'] == 'NS'
        meta = dict(rdclass=1, flags=0x110 if fallback else 0x130, edns=0, ednsflags=0x8000, payload=1232,
                    options=[] if fallback else [[5, '080a0d0e0f']], ad=False,
                    rcode='NXDOMAIN' if event['kind'] == 'A' else 'NOERROR')
        require(same_record({k: event[k] for k in meta}, meta) and digest(event['query_sha256'])
                and digest(event['reply_sha256']), 'peer envelope differs')


def check_trial(row, profile, index, before, *, indexed):
    value = profile['value']
    failed_boundary = before and value == 'expiration'
    invalid = value in ('expired', 'future')
    mixed = profile['bound'] == 'chains' and '+' in value
    failed = invalid or failed_boundary or mixed
    # Mixed parameter sets retain a diagnostic in the ordinary answer store.
    # These are observed charges, separate from the protocol verdict.
    charge = 2304 if profile['kind'] == 'NSEC' else 2413
    if profile['bound'] == 'chains':
        charge = 3263 if mixed else 2417 if value == 'salted' else 2413
    if invalid or value in (0, 'expiration'):
        charge = 0
    expected = dict(budget(0), cache_entries=int(charge > 0), cache_reserved_bytes=answer_charge(charge, indexed=indexed),
                    failure_entries=int(failed_boundary))
    phases = ['cold', 'repeat', 'aged', 'expired'] if value == 3 else ['cold', 'repeat']
    require(len(row['replies']) == len(phases) and same_record(row['initial'], budget(0)),
            'trial length or initial occupancy differs')
    previous = -1
    for offset, (phase, reply) in enumerate(zip(phases, row['replies'], strict=True)):
        start, end, elapsed = reply['before_ns'], reply['after_ns'], reply['offset_ns']
        require(all(type(t) is int for t in (start, end, elapsed, reply['elapsed_ns'])) and
                0 < reply['elapsed_ns'] <= end - start and elapsed > previous and
                start >= row['generated'] * SECOND, 'invalid trial timestamps')
        previous = elapsed
        if value in ('inception', 'expiration'):
            require(end // SECOND == row['generated'], 'signature boundary missed')
        if value == 3:
            require(elapsed // SECOND == (0, 0, 1, 3)[offset], 'wrong cache age')
        ident = 47000 + 4 * index + offset
        meta = dict(phase=phase, id=ident, flags=0x8182 if failed else 0x81a3, edns=0, ednsflags=0x8000,
                    payload=1232, query_sha256=request_digest(QUESTION, ident), ede=[6] if failed else [])
        require(same_record({k: reply[k] for k in meta}, meta) and digest(reply['reply_sha256']),
                'question, AD, RCODE or EDE differs')
        ttl = value if type(value) is int else 0 if value == 'expiration' else 60
        if phase == 'aged':
            ttl -= 1
        authority = [] if failed else [dict(rr, ttl=ttl) for rr in row['supplied']]
        require(reply['answers'] == [] and same_record(reply['authority'], authority),
                'client proof, content or TTL differs')
        require(same_record(reply['snapshot'], expected), 'cache retention or accounting differs')
        check_peer(reply['peer'], phase, profile, failed_boundary)


def check_chains(group):
    plain, salted = group['plain'], group['salted']
    for order, first, second in [('plain+salted', plain, salted), ('salted+plain', salted, plain)]:
        row = group[order]
        require(all(same_record(row[k], first[k]) and same_record(row[k], second[k])
                    for k in ('anchor', 'generated', 'chain')) and
                same_record(first['supplied'][:2], second['supplied'][:2]) and
                same_record(row['supplied'], first['supplied'] + second['supplied'][2:]),
                'complete NSEC3 sets were not isolated and recombined intact')


def validate(record, *, before, require_current=True):
    inputs = [p for p in INPUTS if not before or p != 'tools/reference/native_stock_build.py']
    build = check_capture(record, inputs, require_current, baseline=BASELINE if before else None,
                          current_capture=CURRENT_CAPTURE,
                          current_build=(CURRENT_BUILD, CURRENT_BUILD_SHA))
    require(same_record(record['build'], build), 'bound daemon differs')
    if before:
        validate_build(dict(build=build, source_commit=build['source_commit'],
                            runtime_source=build['runtime_source'],
                            daemon_sha256=build['binary_sha256']), 'stock', require_current=False)
    profiles = list(schedule())
    require(len(profiles) == 36 and len(record['rows']) == 72, 'incomplete bounds schedule')
    processes, anchors = set(), set()
    replies = peers = 0
    for turn, order in enumerate((profiles, profiles[::-1])):
        group = {}
        for offset, profile in enumerate(order):
            index = turn * len(order) + offset
            row = record['rows'][index]
            require(same_record(row['profile'], profile) and same_record(row['exit_code'], 0)
                    and digest(row['process']) and row['process'] not in processes,
                    'trial order, process or exit differs')
            processes.add(row['process'])
            require(digest(row['anchor']), 'missing trust anchor')
            if profile['bound'] == 'chains':
                group[profile['value']] = row
            else:
                require(row['anchor'] not in anchors, 'reused trust anchor')
            anchors.add(row['anchor'])
            check_fixture(row, profile)
            check_trial(row, profile, index, before,
                        indexed=record['source_commit'] in (CAPTURE, CURRENT_CAPTURE))
            replies += len(row['replies'])
            peers += sum(len(r['peer']) for r in row['replies'])
        check_chains(group)
    require(len(anchors) == 66, 'unexpected trust context reuse')
    return dict(processes=len(processes), replies=replies, peers=peers, anchors=len(anchors))


def verify(*, require_current=True):
    validate(pinned(PRE_Q046, PRE_Q046_SHA), before=False, require_current=False)
    validate(pinned(FOLDER / 'bounds.json.gz', PRIOR_SHA), before=False, require_current=False)
    validate(pinned(PRE_RELOAD / 'bounds.json.gz', PRE_RELOAD_SHA), before=False, require_current=False)
    validate(pinned(POOL_DOCS / 'bounds.json.gz', POOL_DOCS_SHA), before=False, require_current=False)
    validate(pinned(PRE_ACCOUNTING / 'bounds.json.gz', PRE_ACCOUNTING_SHA), before=False, require_current=False)
    validate(pinned(PRE_DOH_BODY / 'bounds.json.gz', PRE_DOH_BODY_SHA), before=False, require_current=False)
    validate(pinned(PRE_DNSCRYPT_OWNERSHIP / 'bounds.json.gz', PRE_DNSCRYPT_OWNERSHIP_SHA), before=False, require_current=False)
    validate(pinned(PRE_PERSISTENCE / 'bounds.json.gz', PRE_PERSISTENCE_SHA), before=False, require_current=False)
    validate(pinned(PRE_NATIVE_QUIC / 'bounds.json.gz', PRE_NATIVE_QUIC_SHA), before=False, require_current=False)
    validate(pinned(PRE_REPORT_TEST / 'bounds.json.gz', PRE_REPORT_TEST_SHA), before=False, require_current=False)
    validate(pinned(PRE_INDEXED_CACHE / 'bounds.json.gz', PRE_INDEXED_CACHE_SHA), before=False, require_current=False)
    validate(pinned(PRE_DESCRIPTORS / 'bounds.json.gz', PRE_DESCRIPTORS_SHA), before=False, require_current=False)
    validate(pinned(ADMISSION_DOCS / 'bounds.json.gz', ADMISSION_DOCS_SHA), before=False, require_current=False)
    validate(pinned(ARCHIVE_REPORT, ARCHIVE_REPORT_SHA), before=False, require_current=False)
    after = validate(pinned(CURRENT_REPORT, CURRENT_REPORT_SHA), before=False, require_current=require_current)
    before = validate(pinned(FOLDER / 'bounds-before.json.gz', BEFORE_SHA), before=True, require_current=False)
    return dict(before=before, after=after)


if __name__ == '__main__':
    print(verify(), 'ordinary denial bounds checked. Independent review remains open.')
