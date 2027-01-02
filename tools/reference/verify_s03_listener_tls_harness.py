"""Verify current-source listener TLS harness observations and build separation."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source
from runtime_source import objects, same_runtime_source

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR = 'tools/decision-coverage/s03_listener_tls_current.py'
PRE_TTL = ROOT / 'evidence/s03/listener-tls-current-22a45fd9'
PRE_TTL_SHA = 'dd152017e7422025b05c7eec12d0c56a17e80baf68d60240872cf3eec671790f'
PRE_EXPIRY = ROOT / 'evidence/s03/listener-tls-current-d91aae8d'
PRE_EXPIRY_SHA = '098b6a3763084303051c28e68e9730155f829b0168f21bef0544d9d322b6da4d'
PRE_Q046 = ROOT / 'evidence/s03/listener-tls-current-a7330b6f'
PRE_Q046_SHA = '3eaba994b0443e7305bc0d69e315be6d84981952de325a2b9d93679d42cbd814'
PRE_SHUTDOWN = ROOT / 'evidence/s03/listener-tls-current-68dc24e0'
PRE_SHUTDOWN_SHA = '7bde096c88fc53413ee4c4905a7eb2e5da34daa59f9830cc163cdfc4b3538525'
PRE_RELOAD = ROOT / 'evidence/s03/listener-tls-current-0ffdc971'
PRE_RELOAD_SHA = 'cceae52df79f04c6f050a849c4bf666d199f31c7297b7df5bfee099929c6b268'
PRE_ADMISSION = ROOT / 'evidence/s03/listener-tls-current-1029825c'
PRE_ADMISSION_SHA = '95c620d4ae0e6e0ff1e6508629e558036c8096454cd02df903a2c1a489f4e9cc'
PRE_DESCRIPTORS = ROOT / 'evidence/s03/listener-tls-current-6952ac57'
PRE_DESCRIPTORS_SHA = '1e19c65bc41f05de467c66af4fd143e62cad6cf10d85873aa5e3f71d587de2fc'
PRE_POOL = ROOT / 'evidence/s03/listener-tls-current-2cb17e64'
PRE_POOL_SHA = '8b30db8667bd60cbdad78502f227684030b82221eb909a4b262ec527f38bf4dc'
PRE_TARGET_MASK = ROOT / 'evidence/s03/listener-tls-current-c1ee97d7'
PRE_TARGET_MASK_SHA = '82168390bdd7c406074c8e3bd37e1c6e88250e7d38e3e7d2ab3204581a908184'
PRE_DOH_SESSIONS = ROOT / 'evidence/s03/listener-tls-current-09b11c12'
PRE_DOH_SESSIONS_SHA = '7db2db30c0332c7a9cb82fd91cc5d872fefd8b93c82d7b87177bb60c3835af47'
PRE_ROUTE_SHARING = ROOT / 'evidence/s03/listener-tls-current-beb8f437'
PRE_ROUTE_SHARING_SHA = 'e74877443c5efa9a8d709526f347ce781267fbe59126f9571d16165a2a4ec8c8'
PRE_SCHEMA_SIX = ROOT / 'evidence/s03/listener-tls-current-0679be00'
PRE_SCHEMA_SIX_SHA = 'fcffb2f87e26b3b38eaac556b58c795041f2473aee26776317295c2ef9e97441'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s03/listener-tls-current-4d5426ec'
PRE_SCHEMA_SEVEN_SHA = '269d09d23720d89963570c9a03c8201f07b91e1ece264b22bd40cad4c20c41ae'
PRE_ACCOUNTING = ROOT / 'evidence/s03/listener-tls-current-bc8be5d9'
PRE_ACCOUNTING_SHA = 'c4fd6ea45caeb80dba07b2c1b419bec1b08de2a3b1e7c32c0330712708a8b641'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s03/listener-tls-current-989de08f'
PRE_HTTPS_ORIGIN_SHA = '61dcd684e7e6a40dc7a60933638c83162b3f490cbffe169b20bc85bd0828d0e9'
PRE_DOH_BODY = ROOT / 'evidence/s03/listener-tls-current-7664bbfc'
PRE_DOH_BODY_SHA = '3719074ea7db48e13b94929719fe90ba2b4c13bb96a85dbd55a978583aba416b'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s03/listener-tls-current-6e772bdb'
PRE_DNSCRYPT_OWNERSHIP_SHA = '298ea0c804b2e4cab42625ce2c9f05552b630936571097db217c56125086a286'
PRE_PERSISTENCE = ROOT / 'evidence/s03/listener-tls-current-97b09ef5'
PRE_PERSISTENCE_SHA = 'eab01a68043359167e1b6756dcdf924d35ab2fc161f419491b586d4555b0e905'
PRE_NATIVE_QUIC = ROOT / 'evidence/s03/listener-tls-current-83de0832'
PRE_NATIVE_QUIC_SHA = '8bb0c51341f3bdd40f7953fd50855034e6ce17f7458361e4ba4482b02752855b'
PRE_INDEXED_CACHE = ROOT / 'evidence/s03/listener-tls-current-b142287c'
PRE_INDEXED_CACHE_SHA = '907807748fefeaf7753ddfbf89305b5baa6dddbcdec35fbb8433373274c602db'
PRE_63A2 = ROOT / 'evidence/s03/listener-tls-current-63a2c9c9'
PRE_63A2_SHA = 'ef320b9fc74a1bb96ca6267f9e9c268889eb09fe68043a09b25b306425ef51a9'
PRE_035E = ROOT / 'evidence/s03/listener-tls-current-035e6622'
PRE_035E_SHA = '8f11fdd77a96af015aa0401c261ef35a7000e7cd8490f0c0e6d7a32b4041d305'
FOLDER = ROOT / 'evidence/s03/listener-tls-current-a6495687'
GROUP_SHA = '8c8739555013ff17d1d3b42d4a22e6507c47ecb5f50e3baa8e8cc95ce125b348'
CASES = ('dot-default', 'doq-default', 'dot-required', 'dot-bad-client', 'dot-timeout')
PEERS = ('accepted TLSv1.2 dot', 'bound QUIC listener',
         'rejected TLSv1.2', 'rejected malformed client',
         'timed out waiting for TLS handshake')
SELECTORS = ('S03-TLS-LISTENER.quic.C1', 'S03-TLS-LISTENER.policy.C2')
HANDSHAKE_SELECTORS = ('S03-EARLY.handshake-deadline.C1', 'S03-EARLY.handshake-result.C1')


def collector():
    spec = importlib.util.spec_from_file_location('current_listener_tls_collector', ROOT / COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def blob(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)


def validate(report, *, current=True):
    tool = collector()
    require(report['schema'] == 'technitiumdns-rs.s03-listener-tls-current.v1'
            and report['profile'] == 'nightly optimized release harness'
            and report['daemon_release_credit'] is False
            and report['accepted_pair_credit'] == 0
            and report['review_status'] == 'pending independent review',
            'current listener TLS report schema or scope differs')
    commit = report['runtime_commit']
    require(type(commit) is str and re.fullmatch('[a-f0-9]{40}', commit) is not None,
            'current listener TLS runtime revision is invalid')
    qualify_runtime_source(report['runtime_source'], ROOT, commit, require_current=current)
    require(report['crate_tree'] == objects(ROOT, commit)['crates'],
            'current listener TLS crate tree differs')
    selected_paths = {str(tool.SOURCE.relative_to(ROOT)), str(tool.RUST.relative_to(ROOT)),
                      str(Path(COLLECTOR)),
                      'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'}
    require(set(report['inputs_sha256']) == selected_paths,
            'current listener TLS input inventory differs')
    for path, expected in report['inputs_sha256'].items():
        require(hashlib.sha256(blob(commit, path)).hexdigest() == expected
                and (not current or hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == expected),
                f'current listener TLS committed input differs: {path}')
    require(report['source_sha256'] == report['inputs_sha256'][str(tool.SOURCE.relative_to(ROOT))]
            and report['harness_sha256'] == report['inputs_sha256'][str(tool.RUST.relative_to(ROOT))]
            and report['collector_sha256'] == report['inputs_sha256'][COLLECTOR],
            'current listener TLS source or collector digest differs')
    source = blob(commit, tool.SOURCE.relative_to(ROOT)).decode()
    selected = tool.condition_sites(source)
    handshake_line = tool.handshake_start(source)
    require(report['condition_sites'] == selected and report['handshake_start_line'] == handshake_line,
            'current listener TLS source coordinates differ')
    require(report['handshake_mapping_status'] in (
        'mapped', 'no branch record in LLVM condition export; coverage open'),
        'current listener handshake mapping disposition differs')
    build = report['build']
    require(type(build['compiler']) is list and build['compiler']
            and 'nightly' in build['compiler'][0]
            and 'host: x86_64-unknown-linux-gnu' in build['compiler']
            and build['flags'] == tool.FLAGS and build['profile'] == 'release'
            and build['target'] == 'x86_64-unknown-linux-gnu'
            and build['fresh_harness'] is True
            and build['cargo_args'][-1] == '--message-format=json'
            and all(digest(build[key]) for key in ('binary_sha256', 'build_log_sha256',
                                                   'lock_sha256', 'manifest_sha256',
                                                   'certificate_sha256')),
            'current listener TLS build identity differs')
    rows_by_repetition = report['repetitions']
    require(len(rows_by_repetition) == 2, 'current listener TLS repetition is missing')
    profiles = set()
    expected_counts = {
        'quic': [(0, 1), (1, 0), (0, 1), (0, 1), (0, 1)],
        'policy': [(0, 1), (0, 0), (1, 0), (0, 1), (0, 1)],
    }
    for rows in rows_by_repetition:
        require([row['case'] for row in rows] == [f'S03-LISTENER-TLS-{case.upper()}' for case in CASES],
                'current listener TLS case schedule differs')
        for index, row in enumerate(rows):
            require(row['application'] == 'pass' and row['peer_verdict'] == PEERS[index]
                    and row['binary_sha256'] == build['binary_sha256']
                    and digest(row['profile_sha256']) and row['profile_sha256'] not in profiles
                    and digest(row['export_sha256']) and digest(row['stdout_sha256'])
                    and hashlib.sha256(row['stdout'].encode()).hexdigest() == row['stdout_sha256'],
                    'current listener TLS application or artifact identity differs')
            profiles.add(row['profile_sha256'])
            require(set(row['sites']) == set(expected_counts),
                    'current listener TLS condition set differs')
            for name, site in row['sites'].items():
                location = selected[name]
                require(site['line'] == location['line'] and site['column'] == location['column']
                        and 'server_config' in site['compiled_occurrence']
                        and site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == expected_counts[name][index],
                        'current listener TLS condition outcome differs')
            branches = row['handshake_branches']
            require(type(branches) is list and len(branches) == 2,
                    'current listener handshake conditions are not both mapped')
            for branch in branches:
                require(handshake_line <= branch['line'] <= handshake_line + 12
                        and all(type(branch[key]) is int and branch[key] >= 0
                                for key in ('function_count', 'true_count', 'false_count'))
                        and 'serve_dot_with_admission' in branch['compiled_occurrence'],
                        'current listener handshake branch mapping differs')
    require(len(profiles) == 10
            and [row['handshake_branches'] for row in rows_by_repetition[0]]
            == [row['handshake_branches'] for row in rows_by_repetition[1]]
            and report['handshake_mapping_status'] == 'mapped',
            'current listener TLS repeat or profile identity differs')
    expected_handshake = {
        'dot-default': ((1, 0), (1, 0)),
        'doq-default': ((0, 0), (0, 0)),
        'dot-required': ((1, 0), (0, 1)),
        'dot-bad-client': ((1, 0), (0, 1)),
        'dot-timeout': ((0, 1), (0, 0)),
    }
    branch_sites = [(row['line'], row['column'])
                    for row in rows_by_repetition[0][0]['handshake_branches']]
    require(len(set(branch_sites)) == 2, 'current handshake conditions do not have distinct sites')
    for rows in rows_by_repetition:
        for case, row in zip(CASES, rows, strict=True):
            branches = row['handshake_branches']
            expected_calls = 0 if case == 'doq-default' else 1
            require([(branch['line'], branch['column']) for branch in branches] == branch_sites
                    and [(branch['true_count'], branch['false_count']) for branch in branches]
                    == list(expected_handshake[case]),
                    'current handshake path does not isolate timeout and TLS completion')
            require([branch['function_count'] for branch in branches]
                    == [expected_calls, expected_calls]
                    and [branch['compiled_occurrence'] for branch in branches]
                    == [rows_by_repetition[0][0]['handshake_branches'][0]['compiled_occurrence'],
                        rows_by_repetition[0][0]['handshake_branches'][1]['compiled_occurrence']],
                    'current handshake source occurrence differs across cases')
    require(report['pairs'] == [
        dict(site=SELECTORS[0], cases=[rows_by_repetition[0][0]['case'], rows_by_repetition[0][1]['case']]),
        dict(site=SELECTORS[1], cases=[rows_by_repetition[0][0]['case'], rows_by_repetition[0][2]['case']]),
        dict(site=HANDSHAKE_SELECTORS[0], cases=[rows_by_repetition[0][0]['case'],
                                                 rows_by_repetition[0][4]['case']]),
        dict(site=HANDSHAKE_SELECTORS[1], cases=[rows_by_repetition[0][0]['case'],
                                                 rows_by_repetition[0][3]['case']]),
    ], 'current listener TLS candidate pair inventory differs')
    return 2


def validate_repetition(reports, *, current=True):
    require(len(reports) == 2, 'current listener TLS independent build is missing')
    for report in reports:
        validate(report, current=current)
    first, second = reports
    profiles = {row['profile_sha256'] for report in reports for rows in report['repetitions'] for row in rows}
    require(same_runtime_source(ROOT, first['runtime_commit'], second['runtime_commit'])
            and first['runtime_commit'] == second['runtime_commit']
            and first['inputs_sha256'] == second['inputs_sha256']
            and first['condition_sites'] == second['condition_sites']
            and first['build']['binary_sha256'] != second['build']['binary_sha256']
            and first['build']['certificate_sha256'] != second['build']['certificate_sha256']
            and len(profiles) == 20
            and [[[(branch['line'], branch['column'], branch['function_count'],
                    branch['true_count'], branch['false_count'])
                   for branch in row['handshake_branches']] for row in rows]
                 for rows in first['repetitions']]
            == [[[(branch['line'], branch['column'], branch['function_count'],
                   branch['true_count'], branch['false_count'])
                  for branch in row['handshake_branches']] for row in rows]
                for rows in second['repetitions']],
            'current listener TLS builds or profiles were reused')
    return dict(candidate_pairs=4, physical_executions=20,
                handshake_remapping='mapped to two source conditions; independent review pending',
                accepted_pairs=0)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    require(GROUP_SHA is not None, 'current listener TLS capture is not pinned')
    from reviewed_evidence import verify_group
    for folder, digest in ((PRE_TTL, PRE_TTL_SHA), (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_Q046, PRE_Q046_SHA),
                           (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA), (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA),
                           (PRE_POOL, PRE_POOL_SHA),
                           (PRE_TARGET_MASK, PRE_TARGET_MASK_SHA),
                           (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
                           (PRE_ROUTE_SHARING, PRE_ROUTE_SHARING_SHA),
                           (PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA),
                           (PRE_SCHEMA_SEVEN, PRE_SCHEMA_SEVEN_SHA),
                           (PRE_ACCOUNTING, PRE_ACCOUNTING_SHA),
                           (PRE_HTTPS_ORIGIN, PRE_HTTPS_ORIGIN_SHA),
                           (PRE_DOH_BODY, PRE_DOH_BODY_SHA),
                           (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
                           (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
                           (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
                           (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
                           (PRE_63A2, PRE_63A2_SHA),
                           (PRE_035E, PRE_035E_SHA)):
        archived = [folder / name for name in ('a.json', 'b.json')]
        verify_group(ROOT, archived, digest, f'archived {folder.name}')
        validate_repetition([json.loads(path.read_bytes()) for path in archived], current=False)
    paths = [FOLDER / name for name in ('a.json', 'b.json')]
    verify_group(ROOT, paths, GROUP_SHA, 'current listener TLS harness')
    return validate_repetition([json.loads(path.read_bytes()) for path in paths], current=require_current)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path, nargs=2, metavar=('RUN_A', 'RUN_B'))
    args = parser.parse_args()
    if args.audit:
        reports = [json.loads((path / 'observations.json').read_bytes()) for path in args.audit]
        print(validate_repetition(reports))
        tool = collector()
        for path in args.audit:
            tool.replay(path.resolve())
    else:
        print(verify())


if __name__ == '__main__':
    main()
