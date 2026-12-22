"""Check the local-only daemon client-loopback condition pair offline."""

import hashlib
import subprocess
from pathlib import Path

from compare_policy_lists import require


QUESTION = bytes.fromhex('076578616d706c6504746573740000010001')
QUERY = bytes.fromhex('530101000001000000000000') + QUESTION
ANSWER = (bytes.fromhex('530181800001000100000000') + QUESTION
          + bytes.fromhex('c00c000100010000003c0004c0000235'))
REFUSED = bytes.fromhex('530181050001000000000000') + QUESTION
SITES = {'clients': (0, 1), 'default_loopback': (1, 0)}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root, report, release):
    root = Path(root)
    source = subprocess.check_output(
        ['git', 'show', f"{release['source_commit']}:crates/tdnsd/src/dns.rs"], cwd=root)
    lines = source.decode().splitlines()
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-loopback-policy-pair.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['source_sha256'] == hashlib.sha256(source).hexdigest()
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_loopback_policy.py')
            and lines[695].strip() == '.any(|network| network.contains(&ingress.peer.ip().to_canonical()))'
            and lines[696].strip() == '|| (default_loopback && ingress.peer.ip().is_loopback())'
            and report['review_status'] == 'pending independent review'
            and len(report['trials']) == 2,
            'S03 loopback identity differs')
    profiles = set()
    symbol = None
    for trial in report['trials']:
        require(len(trial) == 2, 'S03 loopback trial count differs')
        for index, row in enumerate(trial):
            profiles.add(row['profile_sha256'])
            expected = (1, 0) if index == 0 else (0, 1)
            require(row['case'] == ('S03-RECURSE-006' if index == 0 else 'S03-RECURSE-007')
                    and row['source_class'] == ('loopback' if index == 0 else 'local nonloopback')
                    and bytes.fromhex(row['response_hex']) == (ANSWER if index == 0 else REFUSED)
                    and row['reply_source_matches_destination'] is True
                    and row['upstream_request_count'] == (1 if index == 0 else 0)
                    and row['upstream_request_sha256'] == (
                        hashlib.sha256(QUERY).hexdigest() if index == 0 else None)
                    and row['exit_code'] == 0
                    and len(row['profile_sha256']) == len(row['export_sha256']) == 64
                    and set(row['sites']) == {*SITES, 'peer_loopback'},
                    'S03 loopback application observation differs')
            for name, counts in (*SITES.items(), ('peer_loopback', expected)):
                site = row['sites'][name]
                require(site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == counts
                        and 'tdnsd3dns5starts1_0' in site['compiled_occurrence'],
                        'S03 loopback compiled counts differ')
                if symbol is None:
                    symbol = site['compiled_occurrence']
                require(site['compiled_occurrence'] == symbol,
                        'S03 loopback compiled occurrence differs')
    require(len(profiles) == 4, 'S03 loopback profiles are not independent')
    require(report['pair'] == {
        'id': 'S03-RECURSE.client.loopback.C2',
        'cases': ['S03-RECURSE-006', 'S03-RECURSE-007'],
        'compiled_occurrence': symbol,
        'non_target_proof': 'clients.any false and default_loopback true in both; only locally sourced peer class changes',
        'rule': 'unique-cause-compatible/recursion-v1',
        'verdict': 'eligible daemon release condition pair; independent review pending',
    }, 'S03 loopback pair differs')
