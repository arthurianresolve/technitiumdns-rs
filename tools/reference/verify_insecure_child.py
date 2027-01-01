"""Verify ordinary insecure-child completion without granting raw-referral acceptance."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct

from compare_policy_lists import require
from compare_resolver_validation import same_record
from denial_replay import pinned
from handoff_budget import check_dnscrypt_ownership
from insecure_child_cases import ROOT, FOLDER, INPUTS_SHA, inputs, orders, sha, sources
from native_stock_build import validate as validate_build
from runtime_qualification import qualify_runtime_source
from runtime_source import same_runtime_source


CAPTURE = 'c53c702f7df2bc82fc7754691a4344ad888d5b5b'
REPORT = ROOT / 'evidence/s05/insecure-child-control/c53c702f-report.json.gz'
PRE_RELOAD_BUILD = FOLDER / '0ffdc971-build.json'
PRE_RELOAD_BUILD_SHA = '45491fe7499e1c9b438512744985225b303637be15b8a68d18f8f501104f3d9b'
PRE_DOH_BODY_BUILD = ROOT / 'evidence/s05/insecure-child-control/bc8be5d9-build.json'
PRE_DOH_BODY_BUILD_SHA = '6d9bc10e838f213cd4a5f9c45081ba7564d9c08b048bb827309eeaa7c128e040'
PRE_DNSCRYPT_OWNERSHIP_BUILD = ROOT / 'evidence/s05/insecure-child-control/6e772bdb-build.json'
PRE_DNSCRYPT_OWNERSHIP_BUILD_SHA = '703ec55556edd40ce5ed716ebc9c13aeba938bf9ad8fd52d4d95b94190bac516'
PRE_PERSISTENCE_BUILD = ROOT / 'evidence/s05/insecure-child-control/97b09ef5-build.json'
PRE_PERSISTENCE_BUILD_SHA = '4ee67bc97d63981aedafe940b88e59c26ab773b73b5c45f36194489072e3c692'
PRE_NATIVE_QUIC_BUILD = ROOT / 'evidence/s05/insecure-child-control/83de0832-build.json'
PRE_NATIVE_QUIC_BUILD_SHA = '9482f7d3b78890cd83b4f623c77b87b7e076e271793aa5b7049acc3c60ed3e0e'
PRE_REPORT_TEST_BUILD = ROOT / 'evidence/s05/insecure-child-control/6dff0228-build.json'
PRE_REPORT_TEST_BUILD_SHA = '6c153a21e0a040cb83586c199004320a856f75508e3905a41e56336a38fc5a00'
PRE_INDEXED_CACHE_BUILD = ROOT / 'evidence/s05/insecure-child-control/b142287c-build.json'
PRE_INDEXED_CACHE_BUILD_SHA = '29651e6fdcc45a74b55c77b4ff990afae8f08d2069c9c9df211677578ac025cb'
PRE_UDP_REFRESH_BUILD = ROOT / 'evidence/s05/insecure-child-control/3972c64f-build.json'
PRE_UDP_REFRESH_BUILD_SHA = '02abf6c44eb1bc749fbed81e5d7e1752d2f5cb8517e4ac671c648d1e146f3aef'
BUILD = ROOT / 'evidence/s05/insecure-child-control/ee75756b-build.json'
BUILD_SHA = '4c8d47152635cd1d80cfe19fcf2da7fd1115f2be1f1db8337058650e7c7e9bbe'
CURRENT_BUILD = ROOT / 'evidence/s05/insecure-child-control/00567608-build.json'
CURRENT_BUILD_SHA = 'fd59754cd1966c8880170bf5fa578089157f58d9750b00b872a62d5a1a32d636'
PRE_CURRENT_REPORT = ROOT / 'evidence/s05/insecure-child-control/bc39de29-report.json.gz'
PRE_CURRENT_REPORT_SHA = 'ee0e90bc8b885d86992d7eaefaa3663568420704af6c02e5484aae3d3f70d627'
REPORT_SHA = 'f11b28bd5388b4d716b80025195c289a5f693ef17420e4578cfce0e62ae12c56'


@dataclass(frozen=True)
class Cohort:
    """Pin a producer, its report and its build independently of submitted metadata.

    A historical cohort can reproduce its observations, but cannot qualify the
    current runtime. Selecting it must be an explicit verifier argument.
    """

    capture: str
    report: Path
    report_digest: str
    build: Path
    build_digest: str
    budget_version: int = 4
    dnscrypt_reported: bool = False


COHORTS = {
    'current': Cohort(CAPTURE, REPORT, REPORT_SHA, CURRENT_BUILD,
                      CURRENT_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-current-source-refresh': Cohort('bc39de29586cf8c406f455963725f5260c8aaeb6',
        PRE_CURRENT_REPORT, PRE_CURRENT_REPORT_SHA, BUILD, BUILD_SHA,
        budget_version=6, dnscrypt_reported=True),
    'before-udp-refresh': Cohort('3972c64f72928eadea5cf95b1b0f321b466769f2',
        ROOT / 'evidence/s05/insecure-child-control/3972c64f-report.json.gz',
        '3b1dd97941071ca91dd7092162fc765fe53f57c134d8de66e5979aa7f7d2f84e',
        PRE_UDP_REFRESH_BUILD, PRE_UDP_REFRESH_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-indexed-cache': Cohort('adc2d99c52068e5661b5e960378c16a742100614',
        ROOT / 'evidence/s05/insecure-child-control/adc2d99c-report.json.gz',
        '6d7e32210934b84512f2e87a6e899306305b868e59e912c69403e78ffea71366',
        PRE_INDEXED_CACHE_BUILD, PRE_INDEXED_CACHE_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-ownership': Cohort('a270ccb18d41ae61cf79cd26b25d8a5736e419cb',
        ROOT / 'evidence/s05/insecure-child-control/a270ccb1-report.json.gz',
        '128514c08fec28ee6e090174742fc534f97b73c3331424ee76ad9068570a0df2',
        PRE_DNSCRYPT_OWNERSHIP_BUILD, PRE_DNSCRYPT_OWNERSHIP_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-report-test': Cohort('52a73aa9062746ed93b24b0be5ca12dd95b93ed5',
        ROOT / 'evidence/s05/insecure-child-control/52a73aa9-report.json.gz',
        '952430d4f7eebae54b6bb25a17ff0e47d7ef04ef45c6a4034a6d457c8e7982e4',
        PRE_REPORT_TEST_BUILD, PRE_REPORT_TEST_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-native-quic': Cohort('3b02f5da6cfd88cb0e25c05a4aba3a186618d4cf',
        ROOT / 'evidence/s05/insecure-child-control/3b02f5da-report.json.gz',
        '259bc41e045f2c5df01b8adc0cde19bf16df0e378d1b6a70f145a3e9e0137dfb',
        PRE_NATIVE_QUIC_BUILD, PRE_NATIVE_QUIC_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-persistence': Cohort('474888c85123182db036f118b660dff6e99c93fc',
        ROOT / 'evidence/s05/insecure-child-control/474888c8-report.json.gz',
        '930613a1b90d16ae1f31bac5581d1ed14a8b35ab4d33457d9953cdfa22cd5069',
        PRE_PERSISTENCE_BUILD, PRE_PERSISTENCE_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'before-build-refresh': Cohort('6e772bdbd18e5f8eb1e271354ddfe3ee7cb3be64',
        ROOT / 'evidence/s05/insecure-child-control/6e772bdb-report.json.gz',
        '6cf8cf0294bc94be056e808d96909fc244c3ea41c15338d1425446279823146c',
        PRE_DNSCRYPT_OWNERSHIP_BUILD, PRE_DNSCRYPT_OWNERSHIP_BUILD_SHA, budget_version=6, dnscrypt_reported=True),
    'pre-doh-body': Cohort('ff1933d3bfde5d0b6c70cdd92ff1a6fdbfe2b33c',
        ROOT / 'evidence/s05/insecure-child-control/ff1933d3-report.json.gz',
        '6c35de984dbbbd064bc3f8bdaa55019ec97ad5c393e32d06e484fc72d5da6c33',
        PRE_DOH_BODY_BUILD, PRE_DOH_BODY_BUILD_SHA, budget_version=6),
    'before-corpus-refresh': Cohort('bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408',
        ROOT / 'evidence/s05/insecure-child-control/bc8be5d9-report.json.gz',
        'a6bb9a849edbbdd334b29839dd81523c70ecc38bac06d24b6a3cfa187fba32e9',
        PRE_DOH_BODY_BUILD, PRE_DOH_BODY_BUILD_SHA, budget_version=6),
    'pre-schema-six': Cohort('bf58869fa2c46b5e9db5c4754aa408e362c40453',
        ROOT / 'evidence/s05/insecure-child-control/bf58869f-report.json.gz',
        'b67cb01ec95e6760a9ad6e071cc3ad0a7900b1037a98006ee82294064f60088d',
        ROOT / 'evidence/s05/insecure-child-control/bf58869f-build.json',
        '00127b5651f7aae2fe96d05625aeda2dbc1ebda91c0a509c977942ea9e983adf'),
    'pre-doh-write': Cohort('d6f5698051106494fc0ed7c0199a3ffbd8b2685b',
        ROOT / 'evidence/s05/insecure-child-control/d6f56980-report.json.gz',
        '7f3cfa26f763e9c107c578af57b2ef9184c1ecee20a59d1082de4cd1af3c18b3',
        ROOT / 'evidence/s05/insecure-child-control/d6f56980-build.json',
        '1da9833c02093c60a56501ec3ed2398a24f941decd8914a70df20dd86ea0b54d'),
    'pre-doh-sessions': Cohort('9ee95f1229f8f432aac60c831e853b13819ab065',
        ROOT / 'evidence/s05/insecure-child-control/9ee95f12-report.json.gz',
        'd5aa3636d18269a4f9ce30abaaecb55957a2b1db3f5704635750675fef768c7e',
        ROOT / 'evidence/s05/insecure-child-control/9ee95f12-build.json',
        'f60ff406961c0b62804a9d33ab31a5415a7ba4d696929c004c0d01cdeee09bb9'),
    'pre-sockets': Cohort('e2446ad6a15ee5d70c4a9eddf4fafefde901a3fc',
        FOLDER / 'e2446ad6-report.json.gz',
        'f7ae2364cfa8dccc87bbafa99b4d72a8bd8bca052bb4d86cb83d2d5a8c545474',
        ROOT / 'evidence/s05/denial-corpus-c1ee97d7/build.json',
        '426bb50482e409c466e25cea8ed4fde2fd1a872eaa055ff7e9e97b46d775e6c5'),
    'pool-docs': Cohort('1618ca97119c959e620a15f0b0f9c437fa0e0a25',
        FOLDER / '1618ca97-report.json.gz', 'd95b532b2e376a66602008ea66d736d7c0f1234ca45fc1d5873c55d03d0903d8',
        ROOT / 'evidence/s05/denial-corpus-a286832d/build.json', 'd808c3aac0e2620460b1dd2e23e92f333e488b3392a750412a62ee2253781700'),
    'admission-docs': Cohort('ad6263d41cdb154d25613daa16d7ff14de238541',
        FOLDER / 'ad6263d4-report.json.gz', '81a66596753a328b250ed323938792702e6419d54422124dbffde73a3dcc410a',
        ROOT / 'evidence/s05/denial-corpus-e0250dfb/build.json', 'cdc0e3ff7cfdd72555d7dbd8b52ee6c4f0990bdf2a48ecba45849799d0609fc0'),
    'before-admission-docs': Cohort('2cb17e64e096a7cadcf64464a522f754b55de076',
        FOLDER / '2cb17e64-report.json.gz', 'e3d80c662dc6879e7c7a78b68799fdac43267f4ace1c90983939af9fecb5d259',
        FOLDER / '2cb17e64-build.json', '44e267818d6dbc1de61a6526660b66e643234da0a4042bce893e293a276890dc'),
    'pre-descriptors': Cohort('444c2cfe9d8ffc4e7ddbf43df2d42a2a633f1daa',
        FOLDER / '444c2cfe-report.json.gz', '107a627e4028a5b4ab8569f23afccee6325f4d7165d53f6e8b77e485b57aa8dd',
        ROOT / 'evidence/s05/denial-corpus-7212323b/build.json', '7418b43eb7d5fb6370ad86af6deb48030b4292115000975216bd467a5aeaf9eb'),
    'pre-admission': Cohort('1029825ca24d30e259478778b705466b249deb31',
        FOLDER / '1029825c-report.json.gz', 'ff6e39d66740c83f57e2333094128c08ec2a8a12ddafbf6667e8f8ef16b593de',
        FOLDER / '1029825c-build.json', 'd9dabd15335d7cc974ea4563cf76b88b7c1229e72e29e038221752be00065595'),
    'pre-reload': Cohort('36937aa4548ad0e8e6b3cd6756ebd5b4a85b1942',
        FOLDER / '36937aa4-report.json.gz', 'aadb61decee71c3e6c473fe41c16f89d007e09fbdb771aee9a6b804ac0897dd9',
        PRE_RELOAD_BUILD, PRE_RELOAD_BUILD_SHA),
    'pre-refresh': Cohort('0ffdc97148893ce0499b3dc5fa8cf8a618eeeaee',
        FOLDER / '0ffdc971-report.json.gz', '4f88128a45a9f714093e6d4110046fceb115cbf0ba1d4586b1e332ea0869bb93',
        PRE_RELOAD_BUILD, PRE_RELOAD_BUILD_SHA),
    'pre-shutdown': Cohort('a0ed595bef3c303337acc4b2ae49847eb5a7ce30',
        FOLDER / 'report.json.gz', '23f1fa26751e80d9550a944cfcc4e2cf5364546c2b045c817afdfafb85e42f9f',
        FOLDER / 'build.json', '6e27b23cf0182927acf41a36ead5dbd944fa4f9445406415249be9acdfe6b190'),
    'pre-sieve': Cohort('84ffeb6441ae7e2dbc41078e4828569c634d8e7a',
        FOLDER / '84ffeb64-report.json.gz', 'dace178b8fcefd970bdee24d9d7477cd987bbbe06ecb471aeff63108ae2c2705',
        FOLDER / '84ffeb64-build.json', 'fdbae2e110ed66d731fcffd6a239f6e7fa4dfd0517424d5f07e1a05a9772acae'),
    'pre-policy': Cohort('88da937207b11078d76b63a1e95eba3798ce053b',
        FOLDER / '88da9372-report.json.gz', 'b9facf7e7925c79f2b06a8bcb9c8f2141d53c2010e44bdd40ad319663bef5d7b',
        FOLDER / '88da9372-build.json', '1eddd081e68ed506db7d30ccc72ca448a0b9bfc1ae602b318138d4e0b2df8141'),
}


def equal(actual, expected, message):
    require(same_record(actual, expected), message)


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def name_wire(value):
    return b''.join(bytes([len(label)]) + label.encode('ascii')
                    for label in value.rstrip('.').lower().split('.')) + b'\0'


def query_digest(plan, ident, cd):
    """Encode the fixed client query independently of the captured Rust reply."""
    header = struct.pack('!6H', ident, 0x100 | (0x10 if cd else 0), 1, 0, 0, 1)
    question = name_wire(plan['question']['name']) + struct.pack('!HH', 15, 1)
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0)
    return sha(header + question + opt)


def quiescent(sample, entries, budget_version):
    """Require observed idle ownership and the expected retained cache charge."""
    equal({key: sample[key] for key in ('version', 'workers_in_use', 'flights', 'waiters_in_use',
          'failure_entries', 'worker_acquisition_waiters', 'cache_expiry_reclaims',
          'cache_fifo_evictions', 'cache_entries', 'quiescent')},
          dict(version=budget_version, workers_in_use=0, flights=0, waiters_in_use=0, failure_entries=0,
               worker_acquisition_waiters=0, cache_expiry_reclaims=0, cache_fifo_evictions=0,
               cache_entries=entries, quiescent='true'), 'insecure-child owner sample differs')
    require(type(sample['cache_reserved_bytes']) is int and 0 <= sample['cache_reserved_bytes'] <= 32768
            and (sample['cache_reserved_bytes'] == 0) == (entries == 0),
            'insecure-child cache charge differs')
    if budget_version == 7:
        require(sample['failure_byte_limit'] == 32768 and sample['failure_reserved_bytes'] == 0
                and sample['failure_expiry_records'] == 0 and sample['failure_fifo_evictions'] == 0,
                'insecure-child failure-cache byte or eviction accounting differs')


def settled_observation(sample, observations, cohort):
    """Keep intermediate busy or unavailable samples distinct from measured zero."""
    require(type(observations) is list and 0 < len(observations) <= 512 and
            same_record(observations[-1], sample), 'insecure-child settled sample is not observed')
    for row in observations:
        require(type(row) is dict and type(row.get('budget')) is dict and
                row['budget']['version'] == cohort.budget_version and
                row['budget']['quiescent'] in ('true', 'false') and
                all(value is None or type(value) is int and value >= 0
                    for key, value in row['budget'].items() if key not in ('quiescent', 'dnscrypt_state_ownership')),
                'insecure-child resource observation differs')
        check_dnscrypt_ownership(row['budget'], reported=cohort.dnscrypt_reported)


def fixture(row, profile, plan):
    require(type(row['generated']) is int and digest(row['anchor_sha256']), 'insecure-child root witness missing')
    witnesses = row['witnesses']
    signatures = {w['signature_sha256']: w for w in witnesses}
    require(len(signatures) == len(witnesses) and all(digest(sig) for sig in signatures),
            'insecure-child signature witness missing or reused')
    for witness in witnesses:
        require(witness['inception'] == row['generated'] - 60 and
                witness['expiration'] == row['generated'] + 3600 and witness['ttl'] == 60 and
                len(witness['data_sha256']) == 1 and digest(witness['data_sha256'][0]),
                'insecure-child signature window or RRset witness differs')
    required = {('DNSKEY', '.', '.'), ('DNSKEY', 'example.', 'example.'),
                ('DS', 'example.', '.'), ('NS', 'example.', 'example.'),
                ('SOA', 'example.', 'example.')}
    proofs = {w['owner']: w['data_sha256'] for w in witnesses if w['kind'] == 'NSEC3'}
    expected = plan['proofs'][profile['proof']] if profile['proof'] else []
    equal(proofs, {proof['owner']: [proof['rdata_sha256']] for proof in expected},
          'independent parent proof differs')
    if profile['proof']:
        required.update(('NSEC3', proof['owner'], 'example.') for proof in expected)
    else:
        required.add(('DS', 'c.example.', 'example.'))
    equal(sorted((w['kind'], w['owner'], w['signer']) for w in witnesses), sorted(required),
          'parent/root signing roles differ')
    return signatures


def check_peers(events, signatures, plan):
    """Check parent-side DS provenance and independently witnessed signatures."""
    require(len(events) <= 64, 'insecure-child work exceeded its observation bound')
    for event in events:
        require(event['role'] in plan['roles'] and event['source'] == plan['source'] and
                event['rdclass'] == 1 and event['flags'] == 0 and event['ednsflags'] == 0x8000 and
                all(code != 8 for code, _ in event['options']) and
                digest(event['query_sha256']) and digest(event['response_sha256']) and
                type(event['wire_bytes']) is int and 12 <= event['wire_bytes'] <= 1232,
                'iterative peer envelope, source or wire bound differs')
        if event['kind'] == 'DS':
            equal((event['role'], event['name']),
                  ('parent', 'c.example.') if event['name'] == 'c.example.' else ('root', 'example.'),
                  'DS proof was not obtained from its parent side')
        if event['kind'] == 'DNSKEY':
            role = {'.': 'root', 'example.': 'parent', 'c.example.': 'child'}.get(event['name'])
            equal((event['role'], event['name']),
                  (role, event['name']),
                  'DNSKEY came from a different authority')
        records = event['answer'] + event['authority']
        for record in records:
            if record['kind'] == 'RRSIG':
                require(len(record['rdata_sha256']) == 1 and set(record['rdata_sha256']) <= set(signatures),
                        'served signature has no independent witness')
                witness = signatures[record['rdata_sha256'][0]]
                require(record['owner'] == witness['owner'] and record['rdclass'] == 1 and
                        record['ttl'] == witness['ttl'] and any(
                            paired['owner'] == witness['owner'] and paired['kind'] == witness['kind']
                            and paired['rdata_sha256'] == witness['data_sha256']
                            for paired in records), 'signature owner or covered RRset differs')
        if event['role'] == 'child':
            require(not any(record['kind'] == 'RRSIG' for record in event['answer'] + event['authority']),
                    'unsigned-child control supplied a signature')


def check_trial(row, profile, order, ordinal, plan, cohort):
    budget_version = cohort.budget_version
    equal(row['profile'], profile['id'], 'insecure-child profile order differs')
    require(digest(row['process']), 'insecure-child process identity missing')
    signatures = fixture(row, profile, plan)
    initial = row['initial']
    settled_observation(initial, row['initial_observations'], cohort)
    equal((initial['requests'], initial['cache_hits'], initial['cache_misses'], initial['upstream_exchange_attempts']),
          (0, 0, 0, 0), 'insecure-child initial sample is not a measured zero')
    quiescent(initial['budget'], 0, budget_version)
    require(len(row['replies']) == 5, 'insecure-child phase missing')
    all_peers = []
    misses = 0
    unsigned_mx = sha(struct.pack('!H', plan['result']['preference']) + name_wire(plan['result']['exchange']))
    for index, (reply, phase, cd) in enumerate(zip(row['replies'], plan['phases'], order['cd'], strict=True)):
        ident = 51000 + 20 * ordinal + index
        expected = 'NOERROR' if cd else profile['checked']
        equal((reply['phase'], reply['cd'], reply['id'], reply['name'], reply['rcode']),
              (phase, cd, ident, plan['question']['name'], expected), 'checked/CD client verdict differs')
        equal(reply['flags'], 0x8180 | (0x10 if cd else 0) | (2 if expected == 'SERVFAIL' else 0),
              'unsigned child AD, AA, CD or response flags differ')
        require(reply['query_sha256'] == query_digest(plan, ident, cd) and digest(reply['response_sha256']) and
                reply['ednsflags'] == 0x8000 and not reply['additional'],
                'insecure-child client query, DO or additional data differs')
        if expected == 'NOERROR':
            require(len(reply['answer']) == 1 and not reply['authority'],
                    'unsigned child final reply is not a complete MX answer')
            # S05-NEGATIVE-SEMANTIC already specifies CD inspection with EDE 6.
            # RFC 8914 permits an EDE alongside NOERROR; it does not set AD or
            # change the checked verdict. Before a checked failure is known,
            # this unsigned child supplies no diagnostic.
            known_bogus = profile['checked'] == 'SERVFAIL' and any(not value for value in order['cd'][:index])
            equal(reply['ede'], [6] if cd and known_bogus else [],
                  'CD inspection lost or invented the documented diagnostic')
            answer, = reply['answer']
            equal({key: answer[key] for key in ('owner', 'kind', 'rdclass', 'rdata_sha256')},
                  dict(owner=plan['question']['name'], kind='MX', rdclass=1, rdata_sha256=[unsigned_mx]),
                  'insecure-child MX target differs')
            require(type(answer['ttl']) is int and 0 < answer['ttl'] <= 60, 'insecure-child MX lifetime differs')
        else:
            require(not reply['answer'] and not reply['authority'] and reply['ede'] and
                    all(type(code) is int and code in profile['checked_ede'] for code in reply['ede']),
                    'insecure-child DNSSEC failure or diagnostic differs')
        work = reply['peer']
        check_peers(work, signatures, plan)
        all_peers.extend(work)
        cold = index == 0 or index == 2 and order['cd'][0]
        if cold:
            misses += 1
            seen = {(event['role'], event['name'], event['kind']) for event in work}
            require(('child', plan['question']['name'], 'MX') in seen,
                    'complete child lookup was not independently observed')
            if index == 0:
                require({('root', 'example.', 'NS'), ('parent', 'c.example.', 'NS')} <= seen,
                        'root and parent referral observers were not positively controlled')
            if not cd:
                require({('parent', 'c.example.', 'DS'), ('parent', 'example.', 'DNSKEY'),
                         ('root', 'example.', 'DS'), ('root', '.', 'DNSKEY')} <= seen,
                        'checked answer did not obtain independent parent proofs')
        else:
            equal(work, [], 'insecure-child warm read refetched')
        sample = reply['sample']
        settled_observation(sample, reply['sample_observations'], cohort)
        settled_observation(reply['after_local'], reply['after_local_observations'], cohort)
        equal((sample['requests'], sample['cache_misses'], sample['cache_hits'], sample['upstream_exchange_attempts']),
              (index + 1, misses, index + 1 - misses, len(all_peers)),
              'insecure-child cache or physical peer accounting differs')
        quiescent(sample['budget'], misses, budget_version)
        equal(reply['local_client'], '127.0.0.1', 'insecure-child local client differs')
        equal(reply['local_authority'], [plan['local_authority']['address'], plan['local_authority']['ttl']],
              'local authority control differs')
        equal({key: value for key, value in sample.items() if key != 'budget'},
              {key: value for key, value in reply['after_local'].items() if key != 'budget'},
              'local authority changed resolver counters')
        quiescent(reply['after_local']['budget'], misses, budget_version)
    equal(row['peer'], all_peers, 'insecure-child phase and physical transcripts differ')
    check_dnscrypt_ownership(row['shutdown'], reported=cohort.dnscrypt_reported)
    quiescent(row['shutdown'], misses, budget_version)
    return len(row['replies']), len(all_peers)


def validate(record, *, require_current=True, cohort='current'):
    """Reconcile a pinned cohort without granting acceptance or review credit.

    Historical mode still checks the exact producer, executable, dependencies
    and observations. It skips only the requirement to match the current tree.
    """
    require(type(cohort) is str and cohort in COHORTS, 'unknown insecure-child qualification cohort')
    require(cohort == 'current' or not require_current,
            'historical insecure-child capture cannot qualify the current runtime')
    selected = COHORTS[cohort]
    producer = selected.capture
    plan = inputs()
    equal((record['schema'], record['case'], record['role'], record['source_commit'], record['inputs_sha256']),
          (1, plan['case'], 'insecure-child', producer, INPUTS_SHA), 'insecure-child capture identity differs')
    build = record['build']
    qualify_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=require_current)
    if cohort == 'current' and require_current:
        require(selected.budget_version == 7,
                'current insecure-child evidence requires a refreshed native budget version 7 capture')
    equal(build, pinned(selected.build, selected.build_digest), 'insecure-child stock build differs')
    validate_build(build, require_current=require_current)
    require(same_runtime_source(ROOT, build['source_commit'], producer),
            'insecure-child producer and daemon differ')
    equal(record['sources'], sources(producer, current=require_current), 'insecure-child source binding differs')
    equal(record['versions'], dict(dnspython='2.9.2', cryptography='51.0.1'), 'insecure-child versions differ')
    namespace = record['namespace']
    require(set(namespace) == {'parent', 'child'} and namespace['parent'] != namespace['child'] and all(type(value) is str and
            re.fullmatch(r'net:\[[0-9]+\]', value) for value in namespace.values()), 'insecure-child namespace was reused')
    require(len(record['passes']) == 2, 'insecure-child pass missing')
    processes, anchors = [], []
    replies = peers = 0
    for current, (order, profiles) in zip(record['passes'], orders(plan), strict=True):
        equal(current['order'], order['name'], 'insecure-child pass order differs')
        require(len(current['rows']) == len(profiles), 'insecure-child trial missing')
        for ordinal, (row, profile) in enumerate(zip(current['rows'], profiles, strict=True)):
            count, exchanges = check_trial(row, profile, order, ordinal, plan, selected)
            replies += count
            peers += exchanges
            processes.append(row['process'])
            anchors.append(row['anchor_sha256'])
    require(len(processes) == len(set(processes)) == len(set(anchors)) == 8,
            'insecure-child process or trust root reused')
    return dict(processes=8, question_ids=1, replies=replies, peers=peers,
                local_authority_replies=replies, accepted_new_ids=0)


def verify(*, require_current=True):
    """Replay archived controls, then qualify the current report by default."""
    for name, archive in COHORTS.items():
        if name == 'current':
            continue
        validate(pinned(archive.report, archive.report_digest), require_current=False, cohort=name)
    return validate(pinned(REPORT, REPORT_SHA), require_current=require_current)


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
