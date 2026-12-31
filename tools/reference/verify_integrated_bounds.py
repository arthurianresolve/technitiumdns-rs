"""Audit the reporting-off run against the same Q040 inputs and visible behavior."""

from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_bound_cases import INPUTS, ROOT, schedule, sha
from denial_corpus_cases import BUILD_SHA, CANDIDATE, ROOT
from denial_replay import CAPTURE, pinned, pinned_bytes
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from verify_background import authority
from verify_denial_bounds import AFTER_SHA, SECOND, check_chains, check_fixture, check_peer, check_trial
from verify_denial_corpus import digest


ARCHIVE = ROOT / 'evidence/s05/signed-original-90402015/integrated.json.gz'
ARCHIVE_SHA = '5eb656f019ccd5dc9683a3082ea6fdc0ed39f74c2f32709bef56cee8f684eecd'
PRE_RELOAD = ROOT / 'evidence/s05/signed-original-36937aa4/integrated.json.gz'
PRE_RELOAD_SHA = 'bd85aac80918e30a9cf5cbc25853029a73c65d7f1256e11c4500bbeee2150757'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/signed-original-444c2cfe/integrated.json.gz'
PRE_DESCRIPTORS_SHA = 'c3d3b502fcce3a46020a5dab8876b8441476abeac58e34bbda02ff4fa8f8884b'
ADMISSION_DOCS = ROOT / 'evidence/s05/signed-original-ad6263d4/integrated.json.gz'
ADMISSION_DOCS_SHA = 'bc7c1f2bad49215c5fb45ed1917f6d61f2d760d005437f18b74d16c1aebfc9e3'
POOL_DOCS = ROOT / 'evidence/s05/signed-original-1618ca97/integrated.json.gz'
POOL_DOCS_SHA = '706088c638e0c679ea6fa95b3385723a0fd4710dbc20bb23cd6a4867e9f79faa'
PRE_ACCOUNTING = ROOT / 'evidence/s05/signed-original-e2446ad6/integrated.json.gz'
PRE_ACCOUNTING_SHA = '56d1df8b569a196d65dd884a3a4af68246e0d888989eab99f5a06994f4b668c6'
PRE_DOH_BODY = ROOT / 'evidence/s05/signed-original-ff1933d3/integrated.json.gz'
PRE_DOH_BODY_SHA = '7f89f2f2f14348e9459820f5105a5099e1c90e7de7c857e3700e22665357348f'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/signed-original-a270ccb1/integrated.json.gz'
PRE_DNSCRYPT_OWNERSHIP_SHA = '55364030ba3978f12bd15aafa9787139ec59cd4b561cbb4847fba94d87c587ca'
PRE_PERSISTENCE = ROOT / 'evidence/s05/signed-original-474888c8/integrated.json.gz'
PRE_PERSISTENCE_SHA = 'd501e889fe42209172b424017119640ac1493d4a23d461bca4ca5ff9f1b70b34'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/signed-original-3b02f5da/integrated.json.gz'
PRE_NATIVE_QUIC_SHA = 'a2cc653088e869797e49ac5081b84bef793bd468faabb2014a255e06a088ffe7'
PRE_REPORT_TEST = ROOT / 'evidence/s05/signed-original-52a73aa9/integrated.json.gz'
PRE_REPORT_TEST_SHA = '62284163cac9783db012eb41f50c23f90357cf70ee30612704d1f5a023215595'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/signed-original-adc2d99c/integrated.json.gz'
PRE_INDEXED_CACHE_SHA = 'ef0b8dc491afffaaade5a9284f4580604f00cc646c330c3c3f5328a752f28a58'
REPORT = ROOT / 'evidence/s05/signed-original-bc39de29/integrated.json.gz'
REPORT_SHA = '87d8e89fc13b3da9467a42efe075c5b120d6ba2f3cedf7d38f33fc588940bc68'
ARCHIVE_REPORT = REPORT
ARCHIVE_REPORT_SHA = REPORT_SHA
CURRENT_REPORT = ROOT / 'evidence/s05/signed-original-f2f1054b/integrated.json.gz'
CURRENT_REPORT_SHA = '8278d4a4a2b14997861c703f5e6fd5a6d52814a7975a2c8eea19c9cb5cc35910'
CURRENT_CAPTURE = 'f2f1054b1dcc8cbd496f703cf04d5d6637013d17'
CURRENT_CANDIDATE = ROOT / 'evidence/s05/denial-corpus-00567608'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
CURRENT_DENIAL_BOUNDS = ROOT / 'evidence/s05/denial-bounds-a5d659c3/bounds.json.gz'
CURRENT_DENIAL_BOUNDS_SHA = 'ceb9ba83839af9d44d492cc64d6e8cf47242ec7d75c14bb981fa852d4f734ec5'
REPORT = CURRENT_REPORT
REPORT_SHA = CURRENT_REPORT_SHA
PATHS = (*INPUTS, 'tools/reference/capture_integrated_bounds.py', 'tools/reference/background_cases.py',
         'tools/reference/signed_reference_window.py', 'tools/reference/committed_sources.py',
         'tools/reference/stale_ttl_cases.py', 'tools/reference/compare_resolver_sharing.py',
         'tools/reference/compare_resolver_stale.py', 'tools/reference/policy_report_wire.py')


def check_visible(row, baseline, profile, index):
    # Only the earlier reporting-on run has allocation and occupancy snapshots.
    check_trial(baseline, profile, index, False, indexed=True)
    require(len(row['replies']) == len(baseline['replies']), 'missing integrated reply')
    previous = -1
    for offset, (reply, observed) in enumerate(zip(row['replies'], baseline['replies'], strict=True)):
        start, end, elapsed = reply['before_ns'], reply['after_ns'], reply['offset_ns']
        require(all(type(v) is int for v in (start, end, elapsed, reply['elapsed_ns'])) and
                0 < reply['elapsed_ns'] <= end - start and elapsed > previous and start >= row['generated'] * SECOND,
                'integrated time invalid')
        previous = elapsed
        if profile['value'] in ('inception', 'expiration'):
            require(end // SECOND == row['generated'], 'signature boundary missed')
        if profile['value'] == 3:
            require(elapsed // SECOND == (0, 0, 1, 3)[offset], 'wrong cache age')
        fields = ('phase', 'id', 'flags', 'edns', 'ednsflags', 'payload', 'query_sha256', 'ede', 'answers')
        require(all(same_record(reply[k], observed[k]) for k in fields) and digest(reply['reply_sha256'])
                and reply['local_sha256'] == authority(48000 + 4 * index + offset),
                'client question, verdict or local authority differs')
        check_peer(reply['peer'], reply['phase'], profile, False)
        # Each run has fresh keys. Bind the response to this process's
        # independently checked proof and the other run's verified TTL.
        visible = observed['authority']
        expected = [dict(rr, ttl=visible[0]['ttl']) for rr in row['supplied']] if visible else []
        require(same_record(reply['authority'], expected), 'integrated proof or TTL differs')


def validate(record, *, require_current=True):
    current = record['source_commit'] == CURRENT_CAPTURE
    capture = CURRENT_CAPTURE if current else CAPTURE
    candidate, build_sha = ((CURRENT_CANDIDATE, CURRENT_BUILD_SHA) if current else (CANDIDATE, BUILD_SHA))
    bounds_path, bounds_sha = ((CURRENT_DENIAL_BOUNDS, CURRENT_DENIAL_BOUNDS_SHA) if current
                               else (CANDIDATE / 'bounds.json.gz', AFTER_SHA))
    require(same_record(record['schema'], 1) and record['source_commit'] == capture and
            record['versions'] == dict(dnspython='2.9.2', cryptography='51.0.1'), 'integrated capture differs')
    build = pinned(candidate / 'build.json', build_sha)
    require(same_record(record['build'], build), 'integrated daemon build differs')
    qualify_runtime_source(build['runtime_source'], ROOT, capture, require_current=require_current)
    validate_build(build, require_current=require_current)
    inputs = source_digests(ROOT, capture, PATHS)
    require(record['sources'] == inputs and
            (not require_current or all(sha((ROOT / p).read_bytes()) == d for p, d in inputs.items())),
            'integrated source differs')
    baseline = pinned(bounds_path, bounds_sha)
    profiles = list(schedule())
    require(len(record['rows']) == 2 * len(profiles) == 72 and same_record(baseline['build'], build),
            'integrated schedule or baseline differs')
    pids, anchors = set(), set()
    replies = peers = 0
    for turn, order in enumerate((profiles, profiles[::-1])):
        chains = {}
        for offset, profile in enumerate(order):
            index = turn * len(order) + offset
            row = record['rows'][index]
            pid = row['pid']
            require(type(pid) is int and pid > 0 and pid not in pids and same_record(row['exit_code'], 0)
                    and same_record(row['profile'], profile) and digest(row['anchor']),
                    'integrated process or profile differs')
            pids.add(pid)
            if profile['bound'] == 'chains':
                chains[profile['value']] = row
            anchors.add(row['anchor'])
            check_fixture(row, profile)
            check_visible(row, baseline['rows'][index], profile, index)
            replies += len(row['replies'])
            peers += sum(len(r['peer']) for r in row['replies'])
        check_chains(chains)
    require(len(anchors) == 66, 'unexpected trust context reuse')
    return dict(processes=len(pids), anchors=len(anchors), replies=replies, peers=peers, local=replies)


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
