"""Check opt-in PQ policy outcomes against the declared policy, not Rust output."""

import hashlib
import json
import re
import subprocess

from compare_policy_lists import require
from runtime_source import validate_runtime_source


LATEST_PQ_REPLAY = '97b09ef5ea689d648a5a17714b6a0b88bf78fe5b'
CASE = 'S05-PQ-DNSSEC-002'
# Ordinary/strict expectations come from the synthetic signing inputs and the
# policy in PQ-DNSSEC-POLICY-CANDIDATE.md. They are never inferred from AD.
EXPECTED = {
    'dnssec_algorithm_15': (True, True),
    'dnssec_algorithm_18': (True, True),
    'dnssec_algorithm_19': (True, True),
    'dnssec_dual_valid': (True, True),
    'dnssec_dual_classical_leaf_bad': (True, True),
    'dnssec_dual_pq_leaf_bad': (True, False),
    'dnssec_dual_both_leaf_bad': (False, False),
    'dnssec_dual_pq_only_valid': (True, True),
    'dnssec_dual_pq_only_bad_dnskey': (False, False),
    'dnssec_mixed_ds_18': (True, False),
    'dnssec_mixed_ds_19': (True, False),
}
ROUTES = ('forward', 'conditional', 'iterative', 'dot', 'conditional_dot')
ENCRYPTED_ROUTES = {'dot', 'conditional_dot'}
BINARY_DIGESTS = ('test_binary_sha256', 'daemon_binary_sha256', 'peer_binary_sha256')


def validate_summary(summary):
    require(summary['case'] == CASE, 'PQ policy case identity changed')
    cases = summary['cases']
    identities = [(row['workload'], row['route']) for row in cases]
    expected = {(workload, route) for workload in EXPECTED for route in ROUTES}
    require(len(identities) == len(expected) and set(identities) == expected,
            'PQ policy workload/route matrix is incomplete or duplicated')
    for row in cases:
        ordinary, strict = EXPECTED[row['workload']]
        encrypted = row['route'] in ENCRYPTED_ROUTES
        require(row['ordinary_secure'] is ordinary and row['strict_secure'] is strict,
                'PQ policy declared expectation differs from the independent expectation')
        require(row['hybrid_required'] is encrypted,
                'PQ policy encrypted route must enforce hybrid TLS')
        observations = row['observations']
        require(len(observations) == (4 if strict else 5),
                'PQ policy cold/warm or CD observation missing')
        for observed, (warm, required, secure) in zip(observations[:4], (
                (False, False, ordinary), (False, True, strict),
                (True, False, ordinary), (True, True, strict))):
            require(observed['warm'] is warm and observed['require_pq'] is required,
                    'PQ policy view or cache phase changed')
            codes = {entry['code'] for entry in observed['ede']}
            require(observed['rcode'] == (0 if secure else 2)
                    and observed['ad'] is secure and (6 in codes) == (not secure),
                    'PQ policy default/strict validation outcome changed')
            validate_client_ecs(observed, encrypted)
        if not strict:
            unchecked = observations[4]
            require(unchecked['cd'] is True and unchecked['rcode'] == 0
                    and unchecked['ad'] is False,
                    'PQ policy CD must allow unchecked data without AD')
            validate_client_ecs(unchecked, encrypted)
        require(type(row['cold_peer_queries']) is int and row['cold_peer_queries'] > 0,
                'PQ policy positive peer observer is missing')
        upstream = row['upstream_ecs']
        returned = row['returned_ecs']
        if encrypted:
            require(upstream and all(subnet['source'] == 24 and subnet['scope'] == 0
                                     for subnet in upstream),
                    'hybrid DoT upstream ECS must be capped to /24')
            require(returned and all(subnet['source'] == 24 and subnet['scope'] == 24
                                     for subnet in returned),
                    'hybrid DoT peer ECS scope was not observed')
        else:
            require(not upstream and not returned,
                    'plain DNS policy routes unexpectedly used ECS')
    # The source-bound daemon regression asserts zero additional warm peer work.
    # Its summary records only cold counts; do not invent warm-count observations.


def validate_client_ecs(observed, encrypted):
    subnet = observed['ecs']
    if not encrypted:
        require(subnet is None, 'plain DNS policy route returned ECS')
        return
    client = observed['client']
    require(subnet == {'address': f'198.51.100.{client}', 'source': 32, 'scope': 24},
            'hybrid DoT policy route lost client ECS address or response scope')


def verify_loopback_namespace(namespace):
    require(isinstance(namespace, dict), 'PQ DNSSEC run was not isolated to loopback')
    identifiers = [namespace.get(k) for k in ('inner_namespace', 'outer_namespace')]
    interfaces = namespace.get('interfaces')
    routes = namespace.get('routes')
    require(all(isinstance(value, str) and re.fullmatch(r'net:\[\d+\]', value) for value in identifiers)
            and identifiers[0] != identifiers[1]
            and isinstance(interfaces, list) and len(interfaces) == 1
            and isinstance(interfaces[0], dict) and interfaces[0].get('ifname') == 'lo'
            and isinstance(routes, dict) and set(routes) == {'ipv4', 'ipv6'}
            and all(isinstance(rows, list) and rows and
                    all(isinstance(row, dict) and row.get('dev') == 'lo'
                        and row.get('dst') != 'default' and row.get('gateway') is None for row in rows)
                    for rows in routes.values()), 'PQ DNSSEC run was not isolated to loopback')


def verify_probe_source(probe_source, root, commit, *, require_current):
    probe_tree = subprocess.check_output(
        ['git', 'rev-parse', f'{commit}:tools/resolver-spike'], cwd=root, text=True).strip()
    probe_lock = subprocess.check_output(
        ['git', 'show', f'{commit}:tools/resolver-spike/Cargo.lock'], cwd=root)
    require(probe_source == {
        'tree': probe_tree, 'cargo_lock_sha256': hashlib.sha256(probe_lock).hexdigest()},
        'PQ DNSSEC synthetic peer source changed')
    if require_current:
        verify_current_peer_tree(root, probe_tree)


def verify_current_peer_tree(root, probe_tree):
    current_tree = subprocess.check_output(
        ['git', 'rev-parse', 'HEAD:tools/resolver-spike'], cwd=root, text=True).strip()
    dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--',
         'tools/resolver-spike'], cwd=root, text=True).strip()
    require(probe_tree == current_tree and not dirty,
            'DNSSEC synthetic peer differs from current source')


def verify_record(report, root, *, require_current=True):
    require(report['schema'] == 2, 'PQ policy report schema changed')
    summary = report['summary']
    validate_summary(summary)
    replay_summary = json.dumps(summary, separators=(',', ':'), sort_keys=True).encode()
    require(report.get('replay_summary_sha256') == hashlib.sha256(replay_summary).hexdigest(),
            'PQ policy replay summary digest changed')
    commit = summary['source_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', commit) is not None,
            'PQ policy source commit is invalid')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=root, check=False).returncode == 0,
            'PQ policy source is not an ancestor of this checkout')
    validate_runtime_source(report['runtime_source'], root, commit,
                            require_current=require_current)
    verify_probe_source(report['probe_source'], root, commit, require_current=require_current)
    runs = report['runs']
    require(len(runs) == 2 and all(type(run['test_process']) is int
                                  and run['test_process'] > 0 for run in runs)
            and runs[0]['test_process'] != runs[1]['test_process'],
            'PQ policy requires two distinct test processes')
    lock_digest = hashlib.sha256(subprocess.check_output(
        ['git', 'show', f'{commit}:Cargo.lock'], cwd=root)).hexdigest()
    for run in runs:
        require(run['case'] == CASE and run['source_commit'] == commit
                and run['rustc'].startswith('rustc 1.99.1 ')
                and run['cargo_lock_sha256'] == lock_digest,
                'PQ policy run identity or locked toolchain changed')
        require(all(re.fullmatch(r'[0-9a-f]{64}', run[key]) is not None
                    and run[key] == runs[0][key] for key in BINARY_DIGESTS),
                'PQ policy repeated executable identity changed')
        verify_loopback_namespace(run.get('network_namespace'))
    return summary
