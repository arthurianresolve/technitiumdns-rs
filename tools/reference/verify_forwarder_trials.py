"""Check the two same-binary FIFO/SIEVE and question-backoff replays."""

from copy import deepcopy
import ast
from hashlib import sha256
import json
import re
import subprocess
from pathlib import Path

from capture_forwarder_trials import validate_pair
from committed_sources import source_digests
from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source
from runtime_source import (
    VERIFICATION_PATHS,
    dirty_runtime_inputs,
    dirty_verification_inputs,
    is_runtime_input,
    runtime_changes,
    runtime_objects,
    same_runtime_source,
)
from forwarder_test_inputs import forwarding_test_inputs

ROOT = Path(__file__).resolve().parents[2]
S05 = ROOT / 'evidence/s05'
ARCHIVE = S05 / 'forwarder-trials-056dcffc'
REFRESHED_FOLDER = S05 / 'integrated-forwarder-f698fba4'
DENIAL_FOLDER = S05 / 'integrated-forwarder-8c282fed'
STALE_FIX_FOLDER = S05 / 'integrated-forwarder-06127c1f'
PRE_TTL_FOLDER = S05 / 'integrated-forwarder-608c18b5'
PRE_EXPIRY_FOLDER = S05 / 'integrated-forwarder-d91aae8d'
PRE_Q046_FOLDER = S05 / 'integrated-forwarder-a7330b6f'
PRE_Q046_SHA = '2784af008328a7b51ce4bf124bccc44e983ed2f5d843edd87d47fac644b0feed'
PRE_SIEVE_FOLDER = S05 / 'integrated-forwarder-68dc24e0'
PRE_SIEVE_SHA = '583cd2ddc241f60d25f11b40b8ce8d103e90eb55fe39234b1f9fc18b91fd4da5'
PRE_EDNS_FOLDER = S05 / 'integrated-forwarder-7d5d2f89'
PRE_SHUTDOWN_FOLDER = S05 / 'integrated-forwarder-68857437'
PRE_RELOAD_FOLDER = S05 / 'integrated-forwarder-0ffdc971'
PRE_ADMISSION_FOLDER = S05 / 'integrated-forwarder-1029825c'
PRE_DESCRIPTORS_FOLDER = S05 / 'integrated-forwarder-444c2cfe'
ADMISSION_DOCS_FOLDER = S05 / 'integrated-forwarder-ad6263d4'
POOL_DOCS_FOLDER = S05 / 'integrated-forwarder-1618ca97'
PRE_DIAGNOSTICS_FOLDER = S05 / 'integrated-forwarder-c1ee97d7'
PRE_PROVENANCE_FOLDER = S05 / 'integrated-forwarder-1e97e134'
PRE_OWNERSHIP_FOLDER = S05 / 'integrated-forwarder-e3355cf2'
PRE_ROUTE_SHARING_FOLDER = S05 / 'integrated-forwarder-d063d3e0'
PRE_EXPLICIT_SOCKETS_FOLDER = S05 / 'integrated-forwarder-0679be00'
PRE_DNSCRYPT_REPORT_FOLDER = S05 / 'integrated-forwarder-bc8be5d9'
PRE_HYBRID_INDEX_FOLDER = S05 / 'integrated-forwarder-10f2e50c'
PRE_NSEC3_DOCS_FOLDER = S05 / 'integrated-forwarder-dab34453'
PRE_HTTPS_ORIGIN_FOLDER = S05 / 'integrated-forwarder-989de08f'
PRE_DOH_BODY_FOLDER = S05 / 'integrated-forwarder-2f95645a'
PRE_DOH_VIEWS_FOLDER = S05 / 'integrated-forwarder-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_FOLDER = S05 / 'integrated-forwarder-e306c919'
PRE_DENIAL_CACHE_FOLDER = S05 / 'integrated-forwarder-97b09ef5'
PRE_PERSISTENCE_FOLDER = S05 / 'integrated-forwarder-4e0864be'
PRE_NATIVE_QUIC_FOLDER = S05 / 'integrated-forwarder-83de0832'
PRE_REPORT_TEST_FOLDER = S05 / 'integrated-forwarder-6dff0228'
PRE_INDEXED_FIFO_FOLDER = S05 / 'integrated-forwarder-b142287c'
PRE_4D5426_FOLDER = S05 / 'integrated-forwarder-4d5426ec'
PRE_C76_FOLDER = S05 / 'integrated-forwarder-c76eb208'
FOLDER = S05 / 'integrated-forwarder-0ef9624d'
CURRENT_SOURCE_REQUALIFICATION = S05 / 'integrated-forwarder-current-source-requalification.json'
CURRENT_SOURCE_REQUALIFICATION_SHA = 'a3eda0f4fa9d4b89d17482eb482f14413c2caaf0ea0b39e401eadfd3dc09bfcd'
Q046_INTEGRATED_PATH = 'evidence/material-improvements/q046-native-quiescence-integrated.json'
PREVIOUS_FOLDER = S05 / 'integrated-forwarder-24c7c879'
BASELINE_FOLDER = S05 / 'integrated-forwarder-9a58c9bb'
REFRESHED_SHA = '89f1be275967611436cefd2af3bc23d4fe65ff9775bb61aa5db82f16181395b0'
PRE_EDNS_SHA = 'cd7b713b9e459f093e70f9a2c84f89cef7c1709d5b4356c012ee84f48edcf484'
PRE_SHUTDOWN_SHA = 'c1cac62297663124cda5b19d332ec192b60d2410417aebfd2658cf6b3c8f542f'
PRE_RELOAD_SHA = '4c6a1a7f0396c37164ea32339d5e47663f01a0b40ce249f3605cf72a624c8fd7'
PRE_ADMISSION_SHA = '0717f9a13c50ac06af273dcdce2800dda294d68a42482e8b00229bf1025ce661'
PRE_DIAGNOSTICS_SHA = 'af899c08467d67906f845817abe9199d3f325b4804e7c3c93b0614f7d5cb6d7f'
PRE_PROVENANCE_SHA = 'ebf917bd066d12d2adfcc986510f23c17a73450d3d9cf138274c48dfb176e069'
PRE_OWNERSHIP_SHA = '5ff3780f8279d13e0f8f20e44892d6cec78c1d6f7e40e78217265322759ca2dc'
PRE_EXPLICIT_SOCKETS_SHA = 'c460cb43a05b6f205b9aa9706d857c2e2826ac090f180c8e5e0cc820cc222cf4'
PRE_DNSCRYPT_REPORT_SHA = '774e93087cf6fb3df0502611df3f1073d8ab73b3d8c4f648d09b6f58c1e4bac1'
PRE_HYBRID_INDEX_SHA = '81c710c15e8d0a05a678cd95c4069612a1ad9823bb7e8fddf309aba19b6dc04e'
PRE_NSEC3_DOCS_SHA = '0d34c587f8782cef5b838cd1eb5a0b63ee172fb1c3d06e30143cb9c64e3f179d'
PRE_HTTPS_ORIGIN_SHA = '557a7c778304fd80505ac013cd301c1443dca91035d377c05268db1dd982eda2'
PRE_DOH_BODY_SHA = '3dbc33150e662b14d3c9ddd1e70c7a6c96a52493a144c0fd71473bbe6c7c183a'
PRE_DOH_VIEWS_SHA = 'fe3b3e1d1019cd4df036f8877f2d12966a536629c8680a31f63c6147174ee3a6'
PRE_DNSCRYPT_OWNERSHIP_SHA = '9f86dc8c79bb69af8bea93d765cc565c2bebda77d4004de4a0d692e388891f8d'
PRE_DENIAL_CACHE_SHA = '2a9ac5d592c99aee4353fa81c5bf3c1579d39fa615f82937ab9953fd35474826'
PRE_PERSISTENCE_SHA = 'ef12a384c2ccc4af19464c6d0a1a63b38240aad73c5a01ca721c3d76b7070c1a'
PRE_NATIVE_QUIC_SHA = 'c1e36bcdbb21d1d159031209df9bdd128b662ca1d37a00deafd07462fc0a0ab1'
PRE_REPORT_TEST_SHA = '0bc53b2f91ae4af7b5f0010a17d5ad77be9652681bed0c930367c9446429cdb2'
PRE_INDEXED_FIFO_SHA = '217d3115adac941b7a93cd63349b19cebf4617b784c4433d882141354c070ee4'
PRE_4D5426_SHA = '66c63e407e5ef483ec0860b5aacb03d305a5248b7b170ffc1c2b23c9754c1954'
PRE_C76_SHA = '077d86bf43843831652dc87666483b191cc17e198620c14717bacb903cc5fcb2'
INTEGRATED_SHA = 'eba79435b4798b5129ad324090a161b471aba67393cc92cdd7e2470d5e165b27'
PRE_ROUTE_SHARING_SHA = '870f96a7d2627395a1ec3ea35eacbe67e4cc778a4a576fac233ca35b9f583fa5'
POOL_DOCS_SHA = '5e868a7be9077f427bf691aba9784a77089c06715d6e0940f2dd1b14db79af5a'
ADMISSION_DOCS_SHA = '56cfae5f6f99a31ebfb86ba383a528edf08b7c66fdb61e63f02eebd716117d6b'
PRE_DESCRIPTORS_SHA = 'f19d4b94ea0bb0adc7e529806def56c3ce627c83015e26548b1c310b5eb8117e'
PRE_EXPIRY_SHA = '5e49893bfec9cc19d31fd4f3fd312c210dc3d0dd6b51e22742502b434416e34f'
PRE_TTL_SHA = '5048d05bac49adfd58ff5defd792eed75293fe9017de23c403acb6a0b18506b4'
STALE_FIX_SHA = 'cc6dc2daaf95e5b95d46bfd50daaeb49c72a305dbe20f1467d852b0a35b51d3b'
DENIAL_SHA = '5bf8f2355916862b18efd5f53c6cf56a0ecca1c61581023327dd5069e367505f'
PREVIOUS_SHA = '3ed64313a8a99de6cd2aa00f94326cf33b077c073b3575674ad01691f9058e27'
BASELINE_SHA = 'bb3117bad09bf959dcc59074584a3b9951c93c052a7d1f1dc49d641209b8b355'
TEST_SOURCE = 'crates/tdnsd/tests/forwarding_config.rs'
EDNS_SOURCE = 'crates/tdnsd/tests/forwarding_config/edns.rs'
EDNS_TESTS = (
    'edns::s03_ede_options_compact_valid_preserves_surviving_bytes_and_order',
    'edns::s05_forward_004_native_encrypted_reply_padding_is_hop_local',
    'edns::s05_pos_ede_admission_native_dot_and_doh2',
    's05_forward_004_reply_padding_is_independent_of_query_padding',
)
ADAPTIVE_TEST = 's05_forward_002_adaptive_health_configuration_runs_and_rejects_bad_limits'
GROUP_SHA = 'b421fc6125a93d9cf8b6c2114117c0fe4c43d09ba3e9776aac10e46e9bc675ef'
SIGNED_ECS_COLLECTOR = 'tools/reference/replay_signed_ecs_overlap.py'
OLD_SIGNED_ECS_CHECKOUT = ('crates', 'vendor', '.cargo', 'tools/reference',
                           'evidence/s00', 'evidence/s04', 'evidence/s05')
CURRENT_SIGNED_ECS_CHECKOUT = ('crates', 'vendor', '.cargo', 'tools/reference')


def validate_input_inventory(inputs, previous):
    frozen = {path: digest for path, digest in previous.items() if path.startswith('evidence/')}
    require(set(previous) <= set(inputs) and frozen.items() <= inputs.items(),
            'forwarder fixture set incomplete or changed')


def signed_ecs_checkout_only_update(captured, current):
    """Accept only the evidence-tree removal from the signed ECS collector."""
    def normalized(source):
        tree = ast.parse(source)
        assignments = [node for node in tree.body
                       if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name)
                               and target.id == 'CAPTURE_CHECKOUT_PATHS'
                               for target in node.targets)]
        if len(assignments) != 1:
            return None, None
        assignment = assignments[0]
        try:
            paths = tuple(ast.literal_eval(assignment.value))
        except (TypeError, ValueError):
            return None, None
        assignment.value = ast.Constant(value='capture-checkout-paths')
        return paths, ast.dump(tree, include_attributes=False)

    before_paths, before_tree = normalized(captured)
    after_paths, after_tree = normalized(current)
    return (before_paths == OLD_SIGNED_ECS_CHECKOUT
            and after_paths == CURRENT_SIGNED_ECS_CHECKOUT
            and before_tree is not None and before_tree == after_tree)


def unchanged_or_checkout_only(path, digest, committed, captured_commit):
    if path in VERIFICATION_PATHS:
        return True
    current = (ROOT / path).read_bytes()
    if digest == sha256(current).hexdigest():
        return True
    if path != SIGNED_ECS_COLLECTOR or committed[path] != digest:
        return False
    captured = subprocess.check_output(
        ['git', 'show', f'{captured_commit}:{path}'], cwd=ROOT)
    return (sha256(captured).hexdigest() == digest
            and signed_ecs_checkout_only_update(captured.decode(), current.decode()))


def _git_text(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def validate_current_source_requalification(build, record=None):
    """Verify the Q046 shutdown and resolver-pool changes after the S05 capture."""
    if record is None:
        raw = CURRENT_SOURCE_REQUALIFICATION.read_bytes()
        require(sha256(raw).hexdigest() == CURRENT_SOURCE_REQUALIFICATION_SHA,
                'integrated-forwarder source requalification record changed')
        record = json.loads(raw)
    base = build['source_commit']
    current = record['current_source_commit']
    require(record.get('schema') == 'technitiumdns-rs.integrated-forwarder-source-requalification.v2'
            and record.get('base_source_commit') == base
            and re.fullmatch('[a-f0-9]{40}', current) is not None
            and subprocess.run(['git', 'merge-base', '--is-ancestor', current, 'HEAD'],
                               cwd=ROOT).returncode == 0,
            'integrated-forwarder source requalification revision differs')
    runtime_digest = sha256(json.dumps(runtime_objects(ROOT, current), sort_keys=True,
                                       separators=(',', ':')).encode()).hexdigest()
    ignored_config = subprocess.check_output(
        ['git', 'ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo'],
        cwd=ROOT, text=True,
    ).strip()
    require(record['current_runtime_source_sha256'] == runtime_digest
            and same_runtime_source(ROOT, current, 'HEAD')
            and not dirty_runtime_inputs(ROOT) and not dirty_verification_inputs(ROOT)
            and not ignored_config,
            'integrated-forwarder current runtime source is dirty or mismatched')
    expected_paths = ['crates/tdns-resolver/src/pool.rs', 'crates/tdnsd/src/main.rs']
    source_changes = record.get('runtime_source_changes')
    require(record['runtime_changed_paths'] == expected_paths
            and runtime_changes(ROOT, base, current) == expected_paths
            and isinstance(source_changes, list)
            and [change.get('path') for change in source_changes] == expected_paths,
            'integrated-forwarder runtime changes exceed the requalified source inventory')
    for change in source_changes:
        path = change['path']
        diff = subprocess.check_output(
            ['git', 'diff', '--no-ext-diff', '--no-color', '--unified=0',
             f'{base}..{current}', '--', path], cwd=ROOT,
        )
        require(change.get('base_git_blob') == _git_text('rev-parse', f'{base}:{path}')
                and change.get('current_git_blob') == _git_text('rev-parse', f'{current}:{path}')
                and re.fullmatch('[a-f0-9]{64}', change.get('diff_sha256', '')) is not None
                and sha256(diff).hexdigest() == change['diff_sha256'],
                f'integrated-forwarder source delta changed: {path}')
    release_capture = record.get('release_regression_capture')
    require(type(release_capture) is dict
            and set(release_capture) == {
                'path', 'sha256', 'workflow_run_id', 'workflow_artifact', 'source_commit',
            }
            and re.fullmatch(r'evidence/s05/forwarder-regressions-[a-f0-9]{8}/report\.json',
                             release_capture.get('path', '')) is not None
            and type(release_capture.get('workflow_run_id')) is int
            and release_capture['workflow_run_id'] > 0
            and release_capture.get('source_commit') == current,
            'integrated-forwarder release regression capture identity differs')
    release_path = ROOT / release_capture['path']
    require(re.fullmatch('[a-f0-9]{64}', release_capture.get('sha256', '')) is not None
            and sha256(release_path.read_bytes()).hexdigest() == release_capture['sha256'],
            'integrated-forwarder release regression capture digest differs')
    release_report = json.loads(release_path.read_bytes())
    require(release_report.get('schema') == 'technitiumdns-rs.forwarding-regression-capture.v1'
            and release_report.get('source_commit') == current
            and release_report.get('current_runtime_source_sha256') == runtime_digest
            and set(release_report.get('tests', {})) == {
                'forwarding_config', 'q046_shutdown', 'resolver_pool',
            },
            'integrated-forwarder release regression capture source differs')
    current_test_inputs = record.get('current_forwarding_test_inputs')
    require(type(current_test_inputs) is dict
            and current_test_inputs.get('source_commit') == current
            and type(current_test_inputs.get('inputs_sha256')) is dict
            and set(current_test_inputs['inputs_sha256']) == forwarding_test_inputs(ROOT, current)
            and current_test_inputs['inputs_sha256']
            == source_digests(ROOT, current, current_test_inputs['inputs_sha256']),
            'current-source forwarding test input inventory differs')
    denial_source = record.get('current_denial_source_commit')
    denial_source_valid = (isinstance(denial_source, str)
                           and re.fullmatch('[a-f0-9]{40}', denial_source) is not None)
    denial_is_archived = denial_source_valid and (
        same_runtime_source(ROOT, base, denial_source)
        and subprocess.run(['git', 'merge-base', '--is-ancestor', denial_source, current],
                           cwd=ROOT).returncode == 0
    )
    denial_is_current = denial_source_valid and (
        same_runtime_source(ROOT, current, denial_source)
        and subprocess.run(['git', 'merge-base', '--is-ancestor', current, denial_source],
                           cwd=ROOT).returncode == 0
    )
    denial_is_same_runtime_ancestor = denial_source_valid and (
        same_runtime_source(ROOT, current, denial_source)
        and subprocess.run(['git', 'merge-base', '--is-ancestor', denial_source, current],
                           cwd=ROOT).returncode == 0
    )
    require(denial_source_valid and
            (denial_is_archived or denial_is_current or denial_is_same_runtime_ancestor),
            'integrated-forwarder denial source is outside the requalified runtime')

    test_source = record['forwarding_test_source']
    test_path = 'crates/tdnsd/tests/forwarding_reload.rs'
    require(test_source['path'] == test_path
            and test_source['base_git_blob'] == _git_text('rev-parse', f'{base}:{test_path}')
            and test_source['current_git_blob'] == _git_text('rev-parse', f'{current}:{test_path}')
            and test_source['current_git_blob'] == _git_text('rev-parse', f'HEAD:{test_path}')
            and test_source['current_git_blob'] == _git_text('hash-object', test_path),
            'Q046 forwarding regression source binding differs')

    forwarding = record['current_forwarding_test_run']
    require(forwarding == dict(source_commit=current,
                               **release_report['tests']['forwarding_config']),
            'current-source forwarding test receipt differs from the release capture')
    expected_names = build['forwarding_tests']['passed']
    expected_names_sha = sha256(json.dumps(sorted(expected_names), separators=(',', ':')).encode()).hexdigest()
    forwarding_result = forwarding['test_result']
    require(forwarding['source_commit'] == current
            and forwarding['command'] == [
                'cargo', '+1.99.1', 'test', '--release', '--locked', '--offline',
                '-p', 'tdnsd', '--test', 'forwarding_config',
            ]
            and forwarding_result.get('status') == 'ok'
            and forwarding_result.get('passed') == 134
            and forwarding_result.get('failed') == 0
            and forwarding_result.get('ignored') == 0
            and all(re.fullmatch('[a-f0-9]{64}', forwarding[key])
                    and forwarding[key] != '0' * 64
                    for key in ('test_binary_sha256', 'log_sha256')),
            'current-source forwarding test replay is incomplete')
    require(len(expected_names) == 134 and forwarding['test_names_sha256'] == expected_names_sha,
            'current-source forwarding test coverage differs')

    shutdown = record['current_q046_shutdown_regression']
    require(shutdown == dict(source_commit=current,
                             **release_report['tests']['q046_shutdown']),
            'current-source Q046 shutdown receipt differs from the release capture')
    shutdown_result = shutdown['test_result']
    require(shutdown['source_commit'] == current
            and shutdown['command'] == [
                'cargo', '+1.99.1', 'test', '--release', '--locked', '--offline',
                '-p', 'tdnsd', '--test', 'forwarding_reload',
                's05_multi_cap_004_reload_can_create_the_first_forwarder',
            ]
            and shutdown_result.get('status') == 'ok'
            and shutdown_result.get('passed') == 1
            and shutdown_result.get('failed') == 0
            and shutdown_result.get('ignored') == 0
            and all(re.fullmatch('[a-f0-9]{64}', shutdown[key])
                    and shutdown[key] != '0' * 64
                    for key in ('test_binary_sha256', 'log_sha256')),
            'current-source Q046 shutdown regression is incomplete')

    pool = record['current_pool_regression']
    require(pool == dict(source_commit=current,
                         **release_report['tests']['resolver_pool']),
            'current-source resolver pool receipt differs from the release capture')
    require(pool['source_commit'] == current
            and pool['build_command'] == [
                'cargo', '+1.99.1', 'test', '--release', '--locked', '--offline',
                '-p', 'tdns-resolver', '--no-run', '--message-format=json',
            ]
            and pool['command'] == [
                'cargo', '+1.99.1', 'test', '--release', '--locked', '--offline',
                '-p', 'tdns-resolver', 'pool',
            ]
            and pool['test_result'] == dict(
                status='ok', passed=59, failed=0, ignored=1, measured=0, filtered=119,
            )
            and all(re.fullmatch('[a-f0-9]{64}', pool[key])
                    and pool[key] != '0' * 64
                    for key in ('test_names_sha256', 'test_binary_sha256', 'log_sha256')),
            'current-source resolver pool regression is incomplete')

    q046 = record['q046_integrated_condition_capture']
    require(q046['path'] == Q046_INTEGRATED_PATH,
            'Q046 integrated condition capture path differs')
    q046_path = ROOT / q046['path']
    q046_record = json.loads(q046_path.read_bytes())
    q046_source = q046_record['source_commit']
    q046_source_paths = q046_record['source_sha256']
    q046_decision_paths = (
        'crates/tdns-resolver/src/native_sockets.rs',
        'crates/tdnsd/src/main.rs',
        'Cargo.lock',
    )
    require(sha256(q046_path.read_bytes()).hexdigest() == q046['sha256']
            and q046_source == q046['source_commit']
            and runtime_changes(ROOT, q046_source, current) in (
                [], ['crates/tdns-resolver/src/pool.rs'])
            and set(q046_source_paths) == set(q046_decision_paths)
            and all(_git_text('rev-parse', f'{q046_source}:{path}')
                    == _git_text('rev-parse', f'{current}:{path}')
                    and q046_source_paths[path] == sha256((ROOT / path).read_bytes()).hexdigest()
                    for path in q046_decision_paths)
            and q046['candidate_pairs'] == 3 and q046['mcdc_records'] == 0
            and len(q046_record['profiles']) == 5
            and set(q046_record['cases']) == {
                'zero', 'udp_owner', 'tcp_stream', 'tcp_connecting', 'shutdown_tcp_connecting'}
            and all(profile['mcdc_records'] == 0 for profile in q046_record['profiles'].values())
            and len(q046_record['candidate_pairs']) == 3
            and q046['review_status'] == 'pending independent review',
            'Q046 current-source shutdown evidence binding differs')
    # Import after this module has finished loading; the specialized matrix
    # checker also uses the source helpers above when it validates captures.
    from verify_forwarder_process_matrix import verify as verify_process_matrix

    process_matrix = verify_process_matrix(record.get('process_matrix_capture'),
                                           expected_source=current)
    require(record['full_process_matrix_replayed'] is True
            and record['review_status'] ==
            'candidate full process-matrix requalification; independent review pending',
            'integrated-forwarder requalification understates or overstates its scope')
    return dict(
        base_source_commit=base,
        current_source_commit=current,
        current_denial_source_commit=denial_source,
        runtime_changed_paths=record['runtime_changed_paths'],
        forwarding_tests=forwarding['test_result']['passed'],
        q046_shutdown_tests=shutdown['test_result']['passed'],
        resolver_pool_tests=pool['test_result']['passed'],
        full_process_matrix_replayed=True,
        process_matrix_daemons=process_matrix['processes'],
        process_matrix_manifest_sha256=record['process_matrix_capture']['sha256'],
        review_status=record['review_status'],
    )


def outcomes(report):
    """Keep ordered functional observations, excluding build and host measurements."""
    result = deepcopy(report)
    for run in result['cache']:
        del run['binary_sha256'], run['peak_rss_kib']
        for phase in run['phases'].values():
            del phase['p99_us']
    for schedule in result['backoff']:
        for row in schedule['rows']:
            del row['elapsed_us']
    return result


def compare(report, expected, binary):
    require(all(run['binary_sha256'] == binary for run in report['cache']),
            'forwarder release binary differs')
    require(same_record(outcomes(report), expected), 'cache or retry observations differ')


def validate_build(build, previous):
    require(type(build['schema']) is int and build['schema'] == 2 and build['review_status'] == 'Independent review pending'
            and build['rustc'].startswith('rustc 1.99.1 '), 'forwarder build or approval differs')
    # A standalone test edit can require fresh denial observations on the same
    # daemon. Every capture must still match the exact runtime manifest.
    for key in ('source_commit', 'capture_commit', 'denial_capture_commit', 'peer_commit'):
        commit = build.get(key)
        require(isinstance(commit, str) and re.fullmatch('[a-f0-9]{40}', commit) and
                subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT).returncode == 0,
                'forwarder source is outside the candidate history')
        qualify_runtime_source(build['runtime_source'], ROOT, commit, require_current=False)
    source_requalification = validate_current_source_requalification(build)
    # The validated record binds current test inputs to the requalification
    # source. These inputs are separate from the original capture inventory.
    current_record = json.loads(CURRENT_SOURCE_REQUALIFICATION.read_bytes())
    current = current_record['current_source_commit']
    current_test_inputs = current_record['current_forwarding_test_inputs']
    # Expected observations remain immutable. Build inputs and collector sources
    # can change, and the loop below binds each to the actual committed producer.
    validate_input_inventory(build['inputs_sha256'], previous['inputs_sha256'])
    require(EDNS_SOURCE in build['inputs_sha256'], 'forwarder EDNS test source missing')
    required_inputs = forwarding_test_inputs(ROOT, build['capture_commit'])
    required_inputs.update(forwarding_test_inputs(ROOT, 'HEAD'))
    require(required_inputs <= build['inputs_sha256'].keys(),
            'forwarder transitive test source or include input missing')
    peer = 'tools/resolver-spike'
    for ref in (build['peer_commit'], 'HEAD'):
        tree = subprocess.check_output(['git', 'rev-parse', f'{ref}:{peer}'], cwd=ROOT, text=True).strip()
        require(tree == build['peer']['tree'], 'forwarder validation peer changed')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--', peer],
                                        cwd=ROOT), 'forwarder validation peer has local edits')
    # Scoped denial trials can be repeated after the peer was built.
    denial_tool = 'tools/reference/replay_native_ecs_zero_denial.py'
    inputs = build['inputs_sha256']
    require(denial_tool in inputs, 'forwarder denial collector missing')
    committed = source_digests(ROOT, build['peer_commit'], inputs.keys() - {denial_tool})
    committed.update(source_digests(ROOT, build['denial_capture_commit'], [denial_tool]))
    for path, digest in build['inputs_sha256'].items():
        # Snapshot validation binds the committed verifier and historical schema.
        # Offline verifier updates and the narrow signed-ECS scratch-tree trim
        # do not change the measured workload. The latter is AST-checked above.
        captured_input_valid = (committed[path] == digest and
                                unchanged_or_checkout_only(path, digest, committed, build['peer_commit']))
        current_test_input_valid = (
            path in current_test_inputs['inputs_sha256']
            and not is_runtime_input(path)
            and committed[path] == digest
            and source_digests(ROOT, current, [path])[path]
            == current_test_inputs['inputs_sha256'][path]
            and sha256((ROOT / path).read_bytes()).hexdigest()
            == current_test_inputs['inputs_sha256'][path]
        )
        require(captured_input_valid or current_test_input_valid,
                f'forwarder trial input changed: {path}')
    for role, profile, features in [('stock', 'release', []), ('signed', 'dev', ['tdns-resolver/fixture-roots']),
                                    ('matrix_observer_build', 'dev', ['tdns-resolver/fixture-roots']),
                                    ('observer', 'dev', []), ('peer', 'dev', ['validation'])]:
        item = build[role]
        require(item['profile'] == profile and item['features'] == features and
                all(re.fullmatch('[a-f0-9]{64}', item[k]) for k in ('binary_sha256', 'compiler_messages_sha256')),
                'forwarder binary or compiler identity differs')
        if role != 'peer':
            require(same_record(item['project_artifacts'], previous['stock']['project_artifacts']),
                    'forwarder project or vendor rebuild differs')
    expected = {r['target'] for r in previous['stock']['project_artifacts']} - {'tdnsd'}
    if 'artifacts' in build['peer']:
        require(sorted(build['peer']['artifacts']) == sorted(expected | {'tdns-resolver-spike'}),
                'forwarder peer project rebuild differs')
    peer_artifacts = [dict(row) for row in previous['stock']['project_artifacts']
                      if row['target'] != 'tdnsd']
    peer_artifacts.append(dict(manifest='tools/resolver-spike/Cargo.toml',
                               target='tdns-resolver-spike', fresh=False))
    peer_artifacts.sort(key=lambda row: row['manifest'])
    require(same_record(build['peer']['project_artifacts'], peer_artifacts),
            'forwarder peer project rebuild differs')
    require(build['signed']['binary_sha256'] == build['matrix']['stock']
            and build['matrix_observer_build']['binary_sha256'] == build['matrix']['observer']
            and len({build[k]['binary_sha256'] for k in ('stock', 'signed', 'observer', 'peer')} |
                    {build['matrix']['observer']}) == 5, 'forwarder role separation differs')
    historical_pool_sha = source_digests(
        ROOT, build['source_commit'], ['crates/tdns-resolver/src/pool.rs'])['crates/tdns-resolver/src/pool.rs']
    require(build['signed']['pool_sha256'] == historical_pool_sha,
            'signed stock pool source differs')
    tests = build['forwarding_tests']
    baseline_tests = json.loads((BASELINE_FOLDER / 'build.json').read_bytes())['forwarding_tests']['passed']
    compiled = tests['compiled']
    required_tests = set(baseline_tests) | {ADAPTIVE_TEST, *EDNS_TESTS}
    require(len(tests['passed']) == len(set(tests['passed'])) and
            len(compiled) == len(set(compiled)) and set(tests['passed']) == set(compiled) and
            required_tests <= set(tests['passed']) and
            all(re.fullmatch('[a-f0-9]{64}', tests[k])
                for k in ('daemon_sha256', 'test_binary_sha256', 'log_sha256')) and
            set(previous['sharing']['passed']) <= set(tests['passed']) and
            tests['daemon_sha256'] != build['stock']['binary_sha256'], 'forwarder release test coverage differs')
    return source_requalification


def verify():
    verify_group(ROOT, sorted(ARCHIVE.glob('*.json')), GROUP_SHA, 'archived forwarder trials')
    for folder, digest in ((BASELINE_FOLDER, BASELINE_SHA), (PREVIOUS_FOLDER, PREVIOUS_SHA),
                           (REFRESHED_FOLDER, REFRESHED_SHA), (DENIAL_FOLDER, DENIAL_SHA),
                           (STALE_FIX_FOLDER, STALE_FIX_SHA), (PRE_TTL_FOLDER, PRE_TTL_SHA),
                           (PRE_EXPIRY_FOLDER, PRE_EXPIRY_SHA), (PRE_Q046_FOLDER, PRE_Q046_SHA),
                           (PRE_SIEVE_FOLDER, PRE_SIEVE_SHA), (PRE_EDNS_FOLDER, PRE_EDNS_SHA),
                           (PRE_SHUTDOWN_FOLDER, PRE_SHUTDOWN_SHA),
                           (PRE_RELOAD_FOLDER, PRE_RELOAD_SHA),
                           (PRE_ADMISSION_FOLDER, PRE_ADMISSION_SHA),
                           (PRE_DESCRIPTORS_FOLDER, PRE_DESCRIPTORS_SHA),
                           (ADMISSION_DOCS_FOLDER, ADMISSION_DOCS_SHA),
                           (POOL_DOCS_FOLDER, POOL_DOCS_SHA),
                           (PRE_DIAGNOSTICS_FOLDER, PRE_DIAGNOSTICS_SHA),
                           (PRE_PROVENANCE_FOLDER, PRE_PROVENANCE_SHA),
                           (PRE_OWNERSHIP_FOLDER, PRE_OWNERSHIP_SHA),
                           (PRE_ROUTE_SHARING_FOLDER, PRE_ROUTE_SHARING_SHA),
                           (PRE_EXPLICIT_SOCKETS_FOLDER, PRE_EXPLICIT_SOCKETS_SHA),
                           (PRE_DNSCRYPT_REPORT_FOLDER, PRE_DNSCRYPT_REPORT_SHA),
                           (PRE_HYBRID_INDEX_FOLDER, PRE_HYBRID_INDEX_SHA),
                           (PRE_NSEC3_DOCS_FOLDER, PRE_NSEC3_DOCS_SHA),
                           (PRE_HTTPS_ORIGIN_FOLDER, PRE_HTTPS_ORIGIN_SHA),
                           (PRE_DOH_BODY_FOLDER, PRE_DOH_BODY_SHA),
                           (PRE_DOH_VIEWS_FOLDER, PRE_DOH_VIEWS_SHA),
                           (PRE_DNSCRYPT_OWNERSHIP_FOLDER, PRE_DNSCRYPT_OWNERSHIP_SHA),
                           (PRE_DENIAL_CACHE_FOLDER, PRE_DENIAL_CACHE_SHA),
                           (PRE_PERSISTENCE_FOLDER, PRE_PERSISTENCE_SHA),
                           (PRE_NATIVE_QUIC_FOLDER, PRE_NATIVE_QUIC_SHA),
                           (PRE_REPORT_TEST_FOLDER, PRE_REPORT_TEST_SHA),
                           (PRE_INDEXED_FIFO_FOLDER, PRE_INDEXED_FIFO_SHA),
                           (PRE_4D5426_FOLDER, PRE_4D5426_SHA),
                           (PRE_C76_FOLDER, PRE_C76_SHA)):
        verify_group(ROOT, sorted(folder.glob('*.json')), digest, 'archived integrated forwarder trials')
        archived = json.loads((folder/'build.json').read_bytes())
        for key in ('source_commit', 'capture_commit', 'peer_commit', 'denial_capture_commit'):
            if key == 'denial_capture_commit' and key not in archived:
                continue
            qualify_runtime_source(archived['runtime_source'], ROOT, archived[key], require_current=False)
    verify_group(ROOT, sorted(FOLDER.glob('*.json')), INTEGRATED_SHA, 'integrated forwarder trials')
    previous = json.loads((ARCHIVE / 'build.json').read_bytes())
    qualify_runtime_source(previous['runtime_source'], ROOT, previous['source_commit'], require_current=False)
    build = json.loads((FOLDER / 'build.json').read_bytes())
    source_requalification = validate_build(build, previous)
    validate_pair(*(json.loads((S05 / f'forwarder-trials-reference-{part}.json').read_bytes())
                    for part in ('a', 'b')))
    prior = outcomes(json.loads((S05 / 'forwarder-trials-f81a7e3-same-binary.json').read_bytes()))
    for folder, evidence in ((ARCHIVE, previous), (FOLDER, build)):
        for part in ('a', 'b'):
            compare(json.loads((folder / f'run-{part}.json').read_bytes()), prior,
                    evidence['stock']['binary_sha256'])
    build['_source_requalification'] = source_requalification
    return build


if __name__ == '__main__':
    verify()
    print('Both forwarder replays match the prior Rust schedule. Independent review remains open.')
