"""S05 validation, failure caching and EDNS fallback observations."""

import hashlib
import json
import subprocess
from compare import ROOT
from observe_expired_stale_cache import check_record as verify_expired_stale_cache
from observe_plain_cache import verify_record as verify_plain_cache_record
from reviewed_evidence import ARCHIVED_S05_RUNTIME, verify_group
from replay_native_timeout_fallback import compare_independent as compare_native_timeout_fallback
from compare_forwarded_validation import load_report as compare_forwarded_validation
from compare_resolver_validation import (
    CONTROLS as RESOLVER_VALIDATION_CONTROLS,
    same_record,
    validate_trials as validate_resolver_trials,
)
from compare_resolver_validation_dual_signature import CONTROLS as DUAL_SIGNATURE_CONTROLS
from compare_resolver_validation_failure_expiry import (
    CONTROLS as FAILURE_EXPIRY_CONTROLS,
    validate_report as validate_failure_expiry_report,
)
from compare_resolver_failure import (
    CONTROLS as COLD_FAILURE_CONTROLS,
    validate_report as validate_cold_failure_report,
)
from compare_resolver_timeout import (
    CONTROLS as COLD_TIMEOUT_CONTROLS,
    validate_report as validate_cold_timeout_report,
)
from compare_resolver_timeout_fallback import (
    CONTROLS as TIMEOUT_FALLBACK_CONTROLS,
    validate_report as validate_timeout_fallback_report,
)
from compare_resolver_timeout_fallback_concurrent import (
    CONTROLS as TIMEOUT_FALLBACK_CONCURRENT_CONTROLS,
    validate_source as validate_timeout_fallback_concurrent_source,
)


def verify(expected):
    s05 = ROOT / 'evidence/s05'
    archived_s05_short = ARCHIVED_S05_RUNTIME[:7]
    validation_inputs = (s05 / 'resolver-validation-inputs.json').read_bytes()
    validation_spec = json.loads(validation_inputs)
    validation_reference_bytes = (s05 / 'resolver-validation-reference.json').read_bytes()
    if hashlib.sha256(validation_reference_bytes).hexdigest() != '6856996970caf149f3f6e1305d9924d9d046c79256b0f7abca715a59039afed9':
        raise ValueError('S05 resolver validation reference digest changed')
    validation_report = json.loads(validation_reference_bytes)
    validation_provenance = validation_report['provenance']
    validation_assemblies = validation_provenance['assemblies']
    expected_validation_assemblies = {**expected, 'BouncyCastle.Cryptography': validation_spec['bouncy_castle_sha256']}
    if (hashlib.sha256(validation_inputs).hexdigest() != validation_report['input_sha256']
            or validation_provenance['culture'] != 'en-US'
            or validation_provenance['observation_ms'] != validation_spec['observation_ms']
            or validation_report['controls_rejected'] != list(RESOLVER_VALIDATION_CONTROLS)):
        raise ValueError('S05 resolver validation observation record differs')
    if len(validation_assemblies) != len(expected_validation_assemblies) or {
        row['identity'].split(', ', 1)[0]: row['sha256'] for row in validation_assemblies
    } != expected_validation_assemblies:
        raise ValueError('S05 resolver validation assembly identity mismatch')
    validate_resolver_trials(validation_report['trials'], validation_spec)
    print('S05 original DNSSEC validator observations match the locked case membership and peer traffic.')
    failure_expiry_inputs = (s05 / 'resolver-validation-failure-expiry-inputs.json').read_bytes()
    failure_expiry_reference = (s05 / 'resolver-validation-failure-expiry-reference.json').read_bytes()
    if (hashlib.sha256(failure_expiry_inputs).hexdigest() != 'c1e7c132615542fefb4ca01f71d6c47b32512ec8a301032f0df4d1af64f876a4'
            or hashlib.sha256(failure_expiry_reference).hexdigest() != '17b53d7177962a46cd33c14be5f219f7e04dab95a5b0d69b5457661d477fb608'):
        raise ValueError('S05 bad-cache expiry frozen input or report digest changed')
    failure_expiry = json.loads(failure_expiry_reference)
    if (failure_expiry['input_sha256'] != hashlib.sha256(failure_expiry_inputs).hexdigest()
            or failure_expiry['provenance'] != validation_provenance
            or failure_expiry['controls_rejected'] != list(FAILURE_EXPIRY_CONTROLS)):
        raise ValueError('S05 bad-cache expiry provenance or controls changed')
    validate_failure_expiry_report(failure_expiry, json.loads(failure_expiry_inputs))
    print('S05 original bad-cache expiry repeated A after 11.25 seconds; the DS-mismatch case also repeated DNSKEY. Warm failures made zero peer requests.')
    cold_failure_inputs = (s05 / 'resolver-failure-inputs.json').read_bytes()
    cold_failure_reference = (s05 / 'resolver-failure-reference.json').read_bytes()
    if (hashlib.sha256(cold_failure_inputs).hexdigest() != '102d06e1f84b39a418cd67dd54c46b3281177fe5c76b546d278909bf0d27424e'
            or hashlib.sha256(cold_failure_reference).hexdigest() != 'bf654e2a035db05f9a220373dfc8b284822264def1aabb196e6c64901adc8e8f'):
        raise ValueError('S05 cold-failure frozen input or report digest changed')
    cold_failure = json.loads(cold_failure_reference)
    cold_assemblies = cold_failure['provenance']['assemblies']
    if (cold_failure['input_sha256'] != hashlib.sha256(cold_failure_inputs).hexdigest()
            or cold_failure['provenance']['culture'] != 'en-US'
            or cold_failure['provenance']['quiet_window_ms'] != 100
            or cold_failure['controls_rejected'] != list(COLD_FAILURE_CONTROLS)
            or len(cold_assemblies) != len(expected)
            or {row['identity'].split(', ', 1)[0]: row['sha256'] for row in cold_assemblies} != expected):
        raise ValueError('S05 cold-failure provenance or controls changed')
    validate_cold_failure_report(cold_failure, json.loads(cold_failure_inputs))
    expired_inputs = s05 / 'resolver-expired-stale-failure-inputs.json'
    expired_reference = s05 / 'resolver-expired-stale-failure-reference.json'
    verify_group(ROOT, [expired_inputs, expired_reference],
                 'fefde8db81b9a5e5eeff326b3c6f2f170936be21d2baa88d0d5e7150a0614599',
                 'S05 original expired-stale failure inputs and paired reference')
    expired = json.loads(expired_reference.read_bytes())
    expired_commit = expired['source_commit']
    if (subprocess.run(['git', 'merge-base', '--is-ancestor', expired_commit, 'HEAD'], cwd=ROOT).returncode
            or subprocess.check_output(['git', 'rev-parse', f'{expired_commit}:tools/reference/ResolverReply'],
                                       text=True, cwd=ROOT).strip() != expired['runner_tree']
            or expired['input_sha256'] != hashlib.sha256(expired_inputs.read_bytes()).hexdigest()
            or any(expired[k] != cold_failure['provenance'][k] for k in ('runtime', 'culture', 'assemblies'))
            or len(expired['runs']) != 2 or len({run['pid'] for run in expired['runs']}) != 2
            or len({run['raw_sha256'] for run in expired['runs']}) != 2):
        raise ValueError('S05 expired-stale failure reference provenance changed')
    print('S05 paired original runs observed stale expiry before SERVFAIL, a two-second FailureCache, warm reuse and positive recovery.')
    expired_observer = s05 / 'resolver-expired-stale-cache-fc3cce9.json'
    verify_group(ROOT, [expired_observer],
                 'cdfc6a90fdd533a1d2cc91df56a817d3b0660a57dc143802b6190ef22fb1af32',
                 'S05 expired-stale failure daemon publications')
    verify_expired_stale_cache(json.loads(expired_observer.read_bytes()), require_current=False)
    for revision, expected_digest in [
            ('9f3b9e2', '52829330b76115586aac1178382a37c9a64662496e64c931214755c8d15cd0ea'),
            ('023c40b', 'f8d145c3a3a92485c3d58192c56cb2537415cd833eb412483a5bd81fa3f70216'),
            ('72ac421', '32103831cd05a32d6bff16e11c350e8c41e31233eaa0c73ae90c88e986589a9e'),
            (archived_s05_short, '04ff9cbfa2f99b2cb4354752e9b4041ec31f6f16a12b528d8f827b561659f2f9'),
            ('37ae958', '91a1b01fd74176c45abc1362c37cd8e4f6cbb14ed6aa1748707571b7ceb58589'),
            ('09acbbd', '4d70b0a1fab4ec1647582381e728df315332c4acb4d20964f957ac9915b1c51b')]:
        expired_path = s05 / f'resolver-expired-stale-cache-{revision}.json'
        verify_group(ROOT, [expired_path], expected_digest, 'S05 expired-stale failure daemon publications')
        verify_expired_stale_cache(json.loads(expired_path.read_bytes()), require_current=False)
    print('S05 stock and instrumented daemon pairs matched five replies. Both observers recorded expired-entry removal, caller-key failure backoff and fresh recovery.')

    print('S05 original cold SERVFAIL was cached until expiry with matching peer and client observations.')
    cold_timeout_inputs = (s05 / 'resolver-timeout-inputs.json').read_bytes()
    cold_timeout_reference = (s05 / 'resolver-timeout-reference.json').read_bytes()
    if (hashlib.sha256(cold_timeout_inputs).hexdigest() != 'd172ebfbd3c98e6d57ac42e349890890dda9676a46bb04a42c07471f92072a0d'
            or hashlib.sha256(cold_timeout_reference).hexdigest() != 'cc3c8e8bc65d10ca614d170566c6751e7350a0650b213303dec3b2323bd1cb88'):
        raise ValueError('S05 cold-timeout frozen input or report digest changed')
    cold_timeout = json.loads(cold_timeout_reference)
    timeout_provenance = cold_timeout['provenance']
    if (cold_timeout['input_sha256'] != hashlib.sha256(cold_timeout_inputs).hexdigest()
            or timeout_provenance['culture'] != 'en-US'
            or timeout_provenance['client_timeout_ms'] != 2900
            or timeout_provenance['forwarder_timeout_ms'] != 1000
            or timeout_provenance['forwarder_retries'] != 1
            or timeout_provenance['quiet_window_ms'] != 100
            or cold_timeout['controls_rejected'] != list(COLD_TIMEOUT_CONTROLS)
            or {row['identity'].split(', ', 1)[0]: row['sha256']
                for row in timeout_provenance['assemblies']} != expected):
        raise ValueError('S05 cold-timeout provenance or controls changed')
    validate_cold_timeout_report(cold_timeout, json.loads(cold_timeout_inputs))
    print('S05 original cold timeout retried once without EDNS, cached EDE 22 and 13, and recovered after expiry.')
    fallback_inputs = (s05 / 'resolver-timeout-fallback-inputs.json').read_bytes()
    fallback_reference = (s05 / 'resolver-timeout-fallback-reference.json').read_bytes()
    if (hashlib.sha256(fallback_inputs).hexdigest() != '532ea2fd955c9a4acf2d855f13594699699941f75c9bb8a7344e9329710eddd9'
            or hashlib.sha256(fallback_reference).hexdigest() != '2230ee9c92bc562054cecd1dbcc2aa3d409fcf641d00f66c6dba26fa24bda2f2'):
        raise ValueError('S05 timeout-fallback frozen input or report digest changed')
    fallback = json.loads(fallback_reference)
    fallback_provenance = fallback['provenance']
    if (fallback['input_sha256'] != hashlib.sha256(fallback_inputs).hexdigest()
            or fallback_provenance['runtime'] != '10.0.16'
            or fallback_provenance['culture'] != 'en-US'
            or fallback_provenance['fallback'] is not True
            or fallback_provenance['client_timeout_ms'] != 2900
            or fallback_provenance['forwarder_timeout_ms'] != 1000
            or fallback_provenance['forwarder_retries'] != 1
            or fallback_provenance['quiet_window_ms'] != 100
            or fallback['controls_rejected'] != list(TIMEOUT_FALLBACK_CONTROLS)
            or {row['identity'].split(', ', 1)[0]: row['sha256']
                for row in fallback_provenance['assemblies']} != expected):
        raise ValueError('S05 timeout-fallback provenance or controls changed')
    validate_timeout_fallback_report(fallback, json.loads(fallback_inputs))
    print('S05 original EDNS timeout recovered through a plain retry, then served a warm cached A with zero peer queries.')
    concurrent_input_path = s05 / 'resolver-timeout-fallback-concurrent-inputs.json'
    concurrent_reference_path = s05 / 'resolver-timeout-fallback-concurrent-reference.json'
    verify_group(ROOT, [concurrent_input_path, concurrent_reference_path],
                 '15636ceab3cba67d92aeeded0de3e39207c82877c5ea2663efb5bc54ad3b340e',
                 'S05 original concurrent plain-fallback source-bound pair')
    concurrent_dot_path = s05 / 'resolver-timeout-fallback-concurrent-e432bb2.json'
    verify_group(ROOT, [concurrent_dot_path],
                 'f8574c85128a5f9ba9603c1632f83029d6f5822a3c46ab6f16a8ab1d1ffa3818',
                 'S05 refreshed original concurrent plain-fallback source-bound pair')
    concurrent_doh_path = s05 / 'resolver-timeout-fallback-concurrent-9f3b9e2.json'
    verify_group(ROOT, [concurrent_doh_path],
                 'f0ffa022b7e0978c08b49d8eec87def0a8483b5435f9b802d31a426d1eb22dbb',
                 'S05 concurrent plain-fallback pair with the DoH ECS harness')
    concurrent_current_path = s05 / 'resolver-timeout-fallback-concurrent-8164c44.json'
    verify_group(ROOT, [concurrent_current_path],
                 '454081113bda611754b660835856e43033534ccffa0bf508bb494a82cd445ea5',
                 'S05 concurrent plain-fallback pair with the DoQ capture harness')
    concurrent_replies = {
        phase: {'id': 54340 + index, 'rcode': 0, 'address': '192.0.2.32',
                'ttl': 60, 'response_do': False}
        for index, phase in enumerate(('first', 'second', 'warm_do', 'warm_plain'))
    }
    for path, revision in (
            (concurrent_reference_path, '5e5c6f943d8de0da1749177d4f7f18fc8cfa3967'),
            (concurrent_dot_path, 'e432bb2cb424c8f986ed2411fdcf2d960c78e66c'),
            (concurrent_doh_path, '9f3b9e2c08d2d25170bf9dabfc80b93dece90994'),
            (concurrent_current_path, '8164c4414ebab21034e6f2bfc3becac9177a14a5')):
        concurrent = json.loads(path.read_bytes())
        validate_timeout_fallback_concurrent_source(concurrent['source'], require_current=path == concurrent_current_path)
        if (concurrent['source']['source_commit'] !=
                revision
                or concurrent['input_sha256'] != hashlib.sha256(
                    concurrent_input_path.read_bytes()).hexdigest()
                or concurrent['controls_rejected'] != list(TIMEOUT_FALLBACK_CONCURRENT_CONTROLS)
                or concurrent['provenance']['assemblies'] != fallback_provenance['assemblies']
                or concurrent['provenance']['runtime'] != fallback_provenance['runtime']
                or concurrent['provenance']['culture'] != fallback_provenance['culture']
                or concurrent['provenance']['concurrent'] is not True
                or len(concurrent['process_ids']) != 2 or len(set(concurrent['process_ids'])) != 2
                or any(type(pid) is not int or pid <= 0 for pid in concurrent['process_ids'])
                or set(concurrent['raw_sha256']) != {'a', 'b'}
                or any(len(value) != 64 for value in concurrent['raw_sha256'].values())
                or concurrent['trial'] != {
                    'replies': concurrent_replies,
                    'published': {'rcode': 0, 'records': [{'type': 1, 'ttl': 60}], 'ede': []},
                    'first_peer': [{'edns': True}, {'edns': False}],
                    'while_held_peer_queries': 0,
                    'warm_peer_queries': 0,
                }):
            raise ValueError('S05 original concurrent plain-fallback observation changed')
    print('S05 pinned original shared the DO=0 and DO=1 lookup during a held plain retry; both received A32 and served warm without a second peer request. Eight controls rejected.')
    timeout_fallback_historical = [
        s05 / 'resolver-timeout-fallback-native-candidate-a.json',
        s05 / 'resolver-timeout-fallback-native-candidate-b.json',
    ]
    timeout_fallback_pair = s05 / 'resolver-timeout-fallback-native-comparison.json'
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                        s05 / 'resolver-timeout-fallback-reference.json',
                        *timeout_fallback_historical, timeout_fallback_pair],
                 'fa07aafe5986e03eea6d6f5ede40086a12dd64bd2de3c4fb3de068e506218191',
                 'S05 archived native EDNS timeout-fallback source-bound pair')
    timeout_fallback_native_dir = s05 / 'resolver-timeout-fallback-native-current-b646746'
    timeout_fallback_native = [timeout_fallback_native_dir / name for name in
                               ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_native_dir / 'comparison.json'
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                        s05 / 'resolver-timeout-fallback-reference.json',
                        *timeout_fallback_native, timeout_fallback_current_pair],
                 'ef3cefd58133a575e52a7c679da2527d80430fb4d387215c4244f8fde4cfddae',
                 'S05 historical native EDNS timeout-fallback source-bound pair')
    print('S05 historical native EDNS timeout-fallback pair kept the original A but refetched on the warm query; nine controls rejected.')
    timeout_fallback_proof_dir = s05 / 'resolver-timeout-fallback-native-current-8dd1782'
    timeout_fallback_proof_runs = [timeout_fallback_proof_dir / name for name in
                                   ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_proof_pair = timeout_fallback_proof_dir / 'comparison.json'
    if json.loads(timeout_fallback_proof_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_proof_runs, require_current=False):
        raise ValueError('S05 proof-aware timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                        s05 / 'resolver-timeout-fallback-reference.json',
                        *timeout_fallback_proof_runs, timeout_fallback_proof_pair],
                 '485d279259f593233a4c2b9d9cdad4fc3cdbe7aa07b21818d7b26cd4f6a426a6',
                 'S05 archived proof-aware native EDNS timeout-fallback source-bound pair')
    print('S05 archived proof-aware EDNS timeout-fallback pair matched the original [2,0] peer counts; nine controls rejected.')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-35982ed'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                     ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 archived 35982ed timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                        s05 / 'resolver-timeout-fallback-reference.json',
                        *timeout_fallback_current_runs, timeout_fallback_current_pair],
                 'ba06683e6ce25c92f43ca467b0ad36ccc1afe70964fb194b80c54647bc992282',
                 'S05 archived 35982ed proof-aware native EDNS timeout-fallback pair')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-e2b7d5e'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                     ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 archived e2b7d5e timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
                        s05 / 'resolver-timeout-fallback-reference.json',
                        *timeout_fallback_current_runs, timeout_fallback_current_pair],
                 'a23f1cd8e8dceb380ce67709bca04052400ef5cf7b0b7e0c998863acd737ebe9',
        'S05 archived e2b7d5e proof-aware native EDNS timeout-fallback source-bound pair')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-e55fb8f'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
        ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 archived e55fb8f timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
        s05 / 'resolver-timeout-fallback-reference.json',
        *timeout_fallback_current_runs, timeout_fallback_current_pair],
        '9a92d5696ff507ac070e17432bf57e548186c06d417372e361d475e0d9702195',
        'S05 archived e55fb8f native EDNS timeout-fallback pair including vendored runtime')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-edd819d'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
        ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 archived edd819d timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
        s05 / 'resolver-timeout-fallback-reference.json',
        *timeout_fallback_current_runs, timeout_fallback_current_pair],
        'a212c6720aa67490aca22901f664b3e69de21feaaed284bf3f47afff81392c35',
        'S05 archived edd819d native EDNS timeout-fallback pair including vendored runtime')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-1d1e804'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
        ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 archived 1d1e804 timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
        s05 / 'resolver-timeout-fallback-reference.json',
        *timeout_fallback_current_runs, timeout_fallback_current_pair],
        '8103ffca2afe3dbc7c22ffa265ec7dd8614ef8c335ce190ee584aaac12574dca',
        'S05 archived 1d1e804 native EDNS timeout-fallback pair including vendored runtime')
    timeout_fallback_current_dir = s05 / 'resolver-timeout-fallback-native-current-cd5aa23'
    timeout_fallback_current_runs = [timeout_fallback_current_dir / name for name in
                                     ('candidate-a.json', 'candidate-b.json')]
    timeout_fallback_current_pair = timeout_fallback_current_dir / 'comparison.json'
    if json.loads(timeout_fallback_current_pair.read_bytes()) != compare_native_timeout_fallback(
            *timeout_fallback_current_runs, require_current=False):
        raise ValueError('S05 current timeout-fallback pair comparison changed')
    verify_group(ROOT, [s05 / 'resolver-timeout-fallback-inputs.json',
        s05 / 'resolver-timeout-fallback-reference.json',
        *timeout_fallback_current_runs, timeout_fallback_current_pair],
        '6ff6c571fe959c193e562d7e47650e0fe6b866339e25fe9b01a10c437f27d4ed',
        'S05 current cd5aa23 native EDNS timeout-fallback pair including vendored runtime')
    print('S05 cd5aa23 proof-aware EDNS timeout-fallback pair matched the original [2,0] peer counts; nine controls rejected. This replay is historical at the current candidate.')
    plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-c362780.json'
    verify_group(ROOT, [plain_cache_record_path],
                 'afb05c173fd941ce2b4a4fe527d9859ba8d3037e3548eb7947884168626a1e59',
        'S05 archived c362780 late-plain daemon cache publication observation')
    verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
        require_current=False)
    plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-e55fb8f.json'
    verify_group(ROOT, [plain_cache_record_path],
        '8d19e622c3914b4a31f1c759b49ed20731220b760fba03c20b62130fb6c00a04',
        'S05 archived e55fb8f late-plain daemon cache publication observation including vendored runtime')
    verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
        require_current=False)
    plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-edd819d.json'
    verify_group(ROOT, [plain_cache_record_path],
        '960eaeaa497bb352d154c644b9c9ffcf73c80e0529b214e68bdbb52fef157f1f',
        'S05 archived edd819d late-plain daemon cache publication observation including vendored runtime')
    verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
        require_current=False)
    plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-1d1e804.json'
    verify_group(ROOT, [plain_cache_record_path],
        '74abed25bebcf88a7c029b95776ea2c6e1cc4d792665cf51585e8f88c137b4c2',
        'S05 archived 1d1e804 late-plain daemon cache publication observation including vendored runtime')
    verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
                              require_current=False)
    plain_cache_record_path = s05 / 'resolver-plain-late-cache-current-cd5aa23.json'
    verify_group(ROOT, [plain_cache_record_path],
        '24af8c665b914152c848a83393e380c7d57f5b9b6bd138eb7c6b74a336addde2',
        'S05 current cd5aa23 late-plain daemon cache publication observation including vendored runtime')
    verify_plain_cache_record(json.loads(plain_cache_record_path.read_bytes()),
                              require_current=False)
    print('S05 cd5aa23 disposable daemon observer retained the fresh complete one-slot entry after late plain publication in two processes; six controls rejected. This replay is historical at the current candidate.')
    if not same_record(json.loads((s05 / 'resolver-forwarded-validation-gap.json').read_bytes()),
                       compare_forwarded_validation()):
        raise ValueError('S05 forwarded validation comparison changed')
    print('S05 UDP forwarded validation differences reproduce from independent original and earlier adapter records; that adapter did not emit client replies.')

    validation_edns_input = (s05 / 'resolver-validation-edns-inputs.json').read_bytes()
    validation_edns_reference = (s05 / 'resolver-validation-edns-reference.json').read_bytes()
    if hashlib.sha256(validation_edns_input).hexdigest() != 'd7932ea91157c13effa9a1be885f148885e6512e0f1804345c2b70185a1037e0':
        raise ValueError('S05 EDNS validation reference input changed')
    if hashlib.sha256(validation_edns_reference).hexdigest() != '678a3c149516301f126e0812882819b375a171f6968b929c2d0bf18fcf2a004e':
        raise ValueError('S05 EDNS validation reference report changed')
    edns_reference = json.loads(validation_edns_reference)
    if (edns_reference.get('input_sha256') != hashlib.sha256(validation_edns_input).hexdigest()
            or edns_reference.get('reply', {}).get('ad') is not True
            or edns_reference.get('reply', {}).get('addresses') != ['192.0.2.1']
            or len(edns_reference.get('peer', [])) != 8
            or any(row.get('unknown_edns') is not False for row in edns_reference['peer'])
            or len(edns_reference.get('controls_rejected', [])) != 4):
        raise ValueError('S05 EDNS validation reference observation changed')
    print('S05 pinned original removed the unknown client EDNS option from all eight validation peer queries in two independent server processes.')

    dual_signature_input = (s05 / 'resolver-validation-dual-signature-inputs.json').read_bytes()
    dual_signature_reference = (s05 / 'resolver-validation-dual-signature-reference.json').read_bytes()
    if hashlib.sha256(dual_signature_input).hexdigest() != '7e6ce946347291638070dc394df6e319cda698b09a0232ffdba3100bf99382fa':
        raise ValueError('S05 dual-signature validation input changed')
    if hashlib.sha256(dual_signature_reference).hexdigest() != '706438325790f72d5918e50d07c0ead797e57cc9355fffae6bbc20012c8b9d6e':
        raise ValueError('S05 dual-signature validation reference changed')
    dual_signature_reference = json.loads(dual_signature_reference)
    dual_assemblies = dual_signature_reference['provenance']['assemblies']
    if (dual_signature_reference.get('input_sha256') != hashlib.sha256(dual_signature_input).hexdigest()
            or dual_signature_reference.get('controls_rejected') != list(DUAL_SIGNATURE_CONTROLS)
            or {row['identity'].split(', ', 1)[0]: row['sha256'] for row in dual_assemblies}
                != expected_validation_assemblies
            or dual_signature_reference['reply']['answers'] != [1, 46, 46]
            or dual_signature_reference['reply']['ad'] is not True
            or dual_signature_reference['signatures_distinct'] is not True
            or len(dual_signature_reference['peer']) != 8):
        raise ValueError('S05 dual-signature reference observation changed')
    print('S05 original returned two distinct signed RRSIGs with AD set after eight validation peer queries.')

    validation_no_do_input = (s05 / 'resolver-validation-no-do-inputs.json').read_bytes()
    validation_no_do_reference = (s05 / 'resolver-validation-no-do-reference.json').read_bytes()
    if hashlib.sha256(validation_no_do_input).hexdigest() != '37f3aa76aacdec171085d3f53e9627d609f77061c7852a379982b17d44649f4d':
        raise ValueError('S05 no-DO validation reference input changed')
    if hashlib.sha256(validation_no_do_reference).hexdigest() != 'ab2ca03d785db5548f5dcfdc697db973ab91bb851a4dc3d83a8eb962b5d20444':
        raise ValueError('S05 no-DO validation reference report changed')
    no_do_reference = json.loads(validation_no_do_reference)
    if (no_do_reference.get('input_sha256') != hashlib.sha256(validation_no_do_input).hexdigest()
            or no_do_reference.get('provenance') != validation_provenance
            or no_do_reference.get('controls_rejected') != [
                'wire AD changed', 'delegation peer observation removed',
                'client DO changed', 'reused process']
            or [trial.get('scenario') for trial in no_do_reference.get('trials', [])]
            != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
            or [trial.get('reply', {}).get('dnssec_ok') for trial in no_do_reference['trials']]
            != [False] * 4):
        raise ValueError('S05 no-DO validation reference observation changed')
    print('S05 original no-DO DNSSEC validation replies and peer observations match four independently captured scenarios.')

    validation_no_edns_input = (s05 / 'resolver-validation-no-edns-inputs.json').read_bytes()
    validation_no_edns_reference = (s05 / 'resolver-validation-no-edns-reference.json').read_bytes()
    if hashlib.sha256(validation_no_edns_input).hexdigest() != '73b6afefbceb321f4c95b26f971a69da1dab9f2878525fd56ce4fbe6b4f6c7b4':
        raise ValueError('S05 no-EDNS validation reference input changed')
    if hashlib.sha256(validation_no_edns_reference).hexdigest() != 'f7f2a8de6f280f364e2d217b737e9762b1e4e814b7540248ec3df9215057cad3':
        raise ValueError('S05 no-EDNS validation reference report changed')
    no_edns_reference = json.loads(validation_no_edns_reference)
    if (no_edns_reference.get('input_sha256') != hashlib.sha256(validation_no_edns_input).hexdigest()
            or no_edns_reference.get('provenance') != validation_provenance
            or no_edns_reference.get('controls_rejected') != [
                'wire AD changed', 'delegation peer observation removed',
                'client EDNS changed', 'reused process']
            or [trial.get('scenario') for trial in no_edns_reference.get('trials', [])]
            != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
            or [trial.get('reply', {}).get('ede') for trial in no_edns_reference['trials']]
            != [None] * 4):
        raise ValueError('S05 no-EDNS validation reference observation changed')
    print('S05 original no-EDNS DNSSEC validation replies and peer observations match four independently captured scenarios.')

    validation_cold_cd_input = (s05 / 'resolver-validation-cold-cd-inputs.json').read_bytes()
    validation_cold_cd_reference = (s05 / 'resolver-validation-cold-cd-reference.json').read_bytes()
    if hashlib.sha256(validation_cold_cd_input).hexdigest() != 'e1e75752109a6957990fb9568e4af8d1f9c4a095c22b6b2111ce735c15e9ab2c':
        raise ValueError('S05 cold-CD validation reference input changed')
    if hashlib.sha256(validation_cold_cd_reference).hexdigest() != 'fb86401966bfa21ef949948e51380abfd85449a468dbce6bdd0fe3ed73c1461f':
        raise ValueError('S05 cold-CD validation reference report changed')
    cold_cd_reference = json.loads(validation_cold_cd_reference)
    if (cold_cd_reference.get('input_sha256') != hashlib.sha256(validation_cold_cd_input).hexdigest()
            or cold_cd_reference.get('provenance') != validation_provenance
            or cold_cd_reference.get('controls_rejected') != [
                'wire AD changed', 'delegation peer observation removed',
                'client CD changed', 'reused process']
            or [trial.get('scenario') for trial in cold_cd_reference.get('trials', [])]
            != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
            or [trial.get('reply', {}).get('cd') for trial in cold_cd_reference['trials']]
            != [True] * 4):
        raise ValueError('S05 cold-CD validation reference observation changed')
    print('S05 original cold-CD validation returned signed answers after full validation work, including both bogus cases.')

    validation_no_edns_cd_input = (s05 / 'resolver-validation-no-edns-cd-inputs.json').read_bytes()
    validation_no_edns_cd_reference = (s05 / 'resolver-validation-no-edns-cd-reference.json').read_bytes()
    if hashlib.sha256(validation_no_edns_cd_input).hexdigest() != '0a5fd3ba7ba92732fd1962146611f3c85d0c97174c9ffe0cc36f6778e2104e60':
        raise ValueError('S05 no-EDNS CD validation reference input changed')
    if hashlib.sha256(validation_no_edns_cd_reference).hexdigest() != '8798c43f374ed552ea8e375e5c3ff99d7f1dd4dc3af03b477afb93852541e97e':
        raise ValueError('S05 no-EDNS CD validation reference report changed')
    no_edns_cd_reference = json.loads(validation_no_edns_cd_reference)
    if (no_edns_cd_reference.get('input_sha256') != hashlib.sha256(validation_no_edns_cd_input).hexdigest()
            or no_edns_cd_reference.get('provenance') != validation_provenance
            or no_edns_cd_reference.get('controls_rejected') != [
                'wire AD changed', 'delegation peer observation removed',
                'client CD changed', 'reused process']
            or [trial.get('scenario') for trial in no_edns_cd_reference.get('trials', [])]
            != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
            or [trial.get('reply', {}).get('cd') for trial in no_edns_cd_reference['trials']]
            != [True] * 4):
        raise ValueError('S05 no-EDNS CD validation reference observation changed')
    print('S05 original no-EDNS CD validation returned A after full validation work for secure, bogus and insecure chains.')

    validation_no_do_cd_input = (s05 / 'resolver-validation-no-do-cd-inputs.json').read_bytes()
    validation_no_do_cd_reference = (s05 / 'resolver-validation-no-do-cd-reference.json').read_bytes()
    if hashlib.sha256(validation_no_do_cd_input).hexdigest() != '10ae6c3fba1628033dc2afbe0cd9b1b1f4e5f87330151bf351d3d0e53d4b7085':
        raise ValueError('S05 no-DO CD validation reference input changed')
    if hashlib.sha256(validation_no_do_cd_reference).hexdigest() != '73a3d8d53cfd4a2e0740d2adcf47964ee6e1f3e215957317710e6e76f312d173':
        raise ValueError('S05 no-DO CD validation reference report changed')
    no_do_cd_reference = json.loads(validation_no_do_cd_reference)
    if (no_do_cd_reference.get('input_sha256') != hashlib.sha256(validation_no_do_cd_input).hexdigest()
            or no_do_cd_reference.get('provenance') != validation_provenance
            or no_do_cd_reference.get('controls_rejected') != [
                'wire AD changed', 'delegation peer observation removed',
                'client CD changed', 'reused process']
            or [trial.get('scenario') for trial in no_do_cd_reference.get('trials', [])]
            != ['signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation']
            or [trial.get('reply', {}).get('cd') for trial in no_do_cd_reference['trials']]
            != [True] * 4):
        raise ValueError('S05 no-DO CD validation reference observation changed')
    print('S05 original no-DO CD validation returned A with EDE after full validation work, including both bogus chains.')

    production_validation_path = s05 / 'resolver-spike-production-validation.json'
    production_validation_bytes = production_validation_path.read_bytes()
    if hashlib.sha256(production_validation_bytes).hexdigest() != '8d89279531796373fe62af2d284fe08b60705b319440ed7b4c032f7de35066fe':
        raise ValueError('S05 production validation adapter report changed')
    production_validation = json.loads(production_validation_bytes)
    if production_validation.get('case') != 'S05-FORWARD-002':
        raise ValueError('S05 production validation adapter case changed')
    expected_validation_outcomes = (
        ('signed', 'secure', 8, None),
        ('altered_signature', 'bogus', 8, None),
        ('wrong_delegation_key', 'bogus', 8, None),
        ('insecure_delegation', 'insecure', 8, None),
        ('signed', 'secure', 8, 'client_unknown_edns'),
        ('signed', 'secure', 8, 'client_no_do'),
        ('altered_signature', 'bogus', 8, 'client_no_do'),
        ('wrong_delegation_key', 'bogus', 8, 'client_no_do'),
        ('insecure_delegation', 'insecure', 8, 'client_no_do'),
        ('signed', 'secure', 8, 'client_no_edns'),
        ('altered_signature', 'bogus', 8, 'client_no_edns'),
        ('wrong_delegation_key', 'bogus', 8, 'client_no_edns'),
        ('insecure_delegation', 'insecure', 8, 'client_no_edns'),
        ('signed', 'secure', 8, 'client_cd'),
        ('altered_signature', 'bogus', 8, 'client_cd'),
        ('wrong_delegation_key', 'bogus', 8, 'client_cd'),
        ('insecure_delegation', 'insecure', 8, 'client_cd'),
        ('signed', 'secure', 8, 'client_no_edns_cd'),
        ('altered_signature', 'bogus', 8, 'client_no_edns_cd'),
        ('wrong_delegation_key', 'bogus', 8, 'client_no_edns_cd'),
        ('insecure_delegation', 'insecure', 8, 'client_no_edns_cd'),
        ('signed', 'secure', 8, 'client_no_do_cd'),
        ('altered_signature', 'bogus', 8, 'client_no_do_cd'),
        ('wrong_delegation_key', 'bogus', 8, 'client_no_do_cd'),
        ('insecure_delegation', 'insecure', 8, 'client_no_do_cd'),
        ('signed', 'secure', 8, 'dual_signature'),
    )
    trials = production_validation.get('trials')
    if not isinstance(trials, list) or len(trials) != len(expected_validation_outcomes):
        raise ValueError('S05 production validation adapter case membership changed')
    for trial, (scenario, outcome, count, input_variant) in zip(trials, expected_validation_outcomes):
        peer_queries = trial.get('peer_queries')
        if (trial.get('scenario') != scenario or trial.get('outcome') != outcome
                or trial.get('input') != input_variant
                or not isinstance(peer_queries, list) or len(peer_queries) != count
                or any(row.get('listener') != '127.0.0.12:8854'
                       or row.get('source') != '127.0.0.1'
                       or row.get('rd') is not True or row.get('cd') is not True
                       or row.get('do') is not True or row.get('ecs') is not False
                       or row.get('unknown_edns') is not (False if input_variant == 'client_unknown_edns' else None)
                       for row in peer_queries)
                or peer_queries[0].get('name') != 'lab.example.com.'
                or peer_queries[0].get('type') != 1):
            raise ValueError(f'S05 production validation adapter observation changed: {scenario}')
    if ([row['unknown_edns'] for row in trials[4]['peer_queries']]
            != [row['unknown_edns'] for row in edns_reference['peer']]
            or len(trials[4]['peer_queries']) != edns_reference['reply']['peer_queries']):
        raise ValueError('S05 original and native EDNS validation peer observations differ')
    client_fields = ('rcode', 'ad', 'cd', 'answers', 'addresses', 'signatures', 'ede')
    for index, original in ((0, validation_report['trials'][0]['replies'][0]),
                            (3, validation_report['trials'][3]['replies'][0]),
                            (4, edns_reference['reply'])):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply['edns_present'] = True
        expected_reply['dnssec_ok'] = True
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 validated A client reply differs from pinned original: {index}')
    for index, original, reason in ((1, validation_report['trials'][1]['replies'][0], 'signature'),
                                    (2, validation_report['trials'][2]['replies'][0], 'missing_dnskey')):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=True)
        if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 EDNS bogus client reply differs from pinned original: {index}')
    for index, original in ((5, no_do_reference['trials'][0]['reply']),
                            (8, no_do_reference['trials'][3]['reply'])):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply['edns_present'] = True
        expected_reply['dnssec_ok'] = False
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-DO validated A client reply differs from pinned original: {index}')
    for index, original, reason in ((6, no_do_reference['trials'][1]['reply'], 'signature'),
                                    (7, no_do_reference['trials'][2]['reply'], 'missing_dnskey')):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=False)
        if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-DO bogus client reply differs from pinned original: {index}')
    for index, original in enumerate(no_edns_reference['trials'], start=9):
        original = original['reply']
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=False, dnssec_ok=False, ede=[])
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-EDNS validation client reply differs from pinned original: {index}')
        if original['rcode'] == 2 and trials[index].get('bogus_reason') != 'undetermined':
            raise ValueError(f'S05 no-EDNS failure gained an unsupported reason: {index}')
    for index, original in ((13, cold_cd_reference['trials'][0]['reply']),
                            (16, cold_cd_reference['trials'][3]['reply'])):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=True)
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 cold-CD positive client reply differs from pinned original: {index}')
    for index, original, reason in ((14, cold_cd_reference['trials'][1]['reply'], 'signature'),
                                    (15, cold_cd_reference['trials'][2]['reply'], 'missing_dnskey')):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=True)
        if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 cold-CD bogus client reply differs from pinned original: {index}')
    for index, original in enumerate(no_edns_cd_reference['trials'], start=17):
        expected_reply = {field: original['reply'][field] for field in client_fields}
        expected_reply.update(edns_present=False, dnssec_ok=False, ede=[])
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-EDNS CD client reply differs from pinned original: {index}')
        if original['scenario'] in ('altered_signature', 'wrong_delegation_key') and trials[index].get('bogus_reason') != 'undetermined':
            raise ValueError(f'S05 no-EDNS CD answer gained an unsupported reason: {index}')
    for index, original in ((21, no_do_cd_reference['trials'][0]['reply']),
                            (24, no_do_cd_reference['trials'][3]['reply'])):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=False)
        if not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-DO CD positive client reply differs from pinned original: {index}')
    for index, original, reason in ((22, no_do_cd_reference['trials'][1]['reply'], 'signature'),
                                    (23, no_do_cd_reference['trials'][2]['reply'], 'missing_dnskey')):
        expected_reply = {field: original[field] for field in client_fields}
        expected_reply.update(edns_present=True, dnssec_ok=False)
        if trials[index].get('bogus_reason') != reason or not same_record(trials[index].get('client_reply'), expected_reply):
            raise ValueError(f'S05 no-DO CD bogus client reply differs from pinned original: {index}')
    expected_dual = {field: dual_signature_reference['reply'][field] for field in client_fields}
    expected_dual.update(edns_present=True, dnssec_ok=True)
    if not same_record(trials[25].get('client_reply'), expected_dual):
        raise ValueError('S05 dual-signature client reply differs from pinned original')
    if sorted((row['name'], row['type']) for row in trials[25]['peer_queries']) != sorted(
            (row['name'], row['type']) for row in dual_signature_reference['peer']):
        raise ValueError('S05 dual-signature validation peer question multiset differs')
    for index, original in enumerate(no_do_cd_reference['trials'], start=21):
        reference_questions = [(row['name'], row['type']) for row in original['peer']]
        candidate_questions = [(row['name'], row['type']) for row in trials[index]['peer_queries']]
        additional = [] if index != 24 else [('lab.example.com.', 2)]
        if sorted(candidate_questions) != sorted(reference_questions + additional):
            raise ValueError(f'S05 no-DO CD validation question multiset differs: {index}')
    print('S05 native UDP validation adapter matched all 26 pinned cold client replies across EDNS and CD modes; cache parity remains open.')
    return validation_provenance
