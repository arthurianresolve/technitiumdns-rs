"""Offline checks for the pinned daemon's UDP ANY routing pairs."""

import hashlib
from pathlib import Path

from compare_policy_lists import require


QUESTION_A = bytes.fromhex('076578616d706c6504746573740000010001')
QUESTION_ANY = QUESTION_A[:-4] + bytes.fromhex('00ff0001')
QUERY_A = bytes.fromhex('530101000001000000000000') + QUESTION_A
ANSWER_A = (bytes.fromhex('530181800001000100000000') + QUESTION_A
            + bytes.fromhex('c00c000100010000003c0004c0000235'))
ANSWER_ANY = bytes.fromhex('530183800001000000000000') + QUESTION_ANY
SITES = {'kind_any': (323, 16), 'any_udp_route': (375, 12)}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root, report, release):
    root = Path(root)
    source = root / 'crates/tdns-engine/src/lib.rs'
    lines = source.read_text().splitlines()
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-any-udp-pairs.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['source_sha256'] == sha(source)
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_any_udp.py')
            and report['shared_collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_loopback_policy.py')
            and lines[321].strip() == 'let any_udp = matches!(ingress.transport, Transport::Udp | Transport::DnsCryptUdp)'
            and lines[322].strip() == '&& kind == RecordType::ANY;'
            and lines[374].strip() == 'if any_udp {'
            and len(report['trials']) == 2
            and report['review_status'] == 'pending independent review',
            'S03 ANY UDP identity differs')
    profiles = set()
    symbols = {}
    for trial in report['trials']:
        require(len(trial) == 2, 'S03 ANY UDP trial count differs')
        for index, row in enumerate(trial):
            profiles.add(row['profile_sha256'])
            expected_counts = (0, 1) if index == 0 else (1, 0)
            require(row['case'] == ('S03-UDP-ANY-001' if index == 0 else 'S03-UDP-ANY-002')
                    and row['question_type'] == ('A' if index == 0 else 'ANY')
                    and row['transport'] == 'UDP'
                    and row['client_class'] == 'loopback'
                    and bytes.fromhex(row['response_hex']) == (ANSWER_A if index == 0 else ANSWER_ANY)
                    and row['reply_source_matches_destination'] is True
                    and row['upstream_request_count'] == (1 if index == 0 else 0)
                    and row['upstream_request_sha256'] == (
                        hashlib.sha256(QUERY_A).hexdigest() if index == 0 else None)
                    and row['exit_code'] == 0
                    and len(row['profile_sha256']) == len(row['export_sha256']) == 64
                    and set(row['sites']) == set(SITES),
                    'S03 ANY UDP application observation differs')
            for name in SITES:
                site = row['sites'][name]
                require(site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == expected_counts
                        and 'ConfiguredResolver' in site['compiled_occurrence']
                        and 'tdnsd3dns' in site['compiled_occurrence']
                        and 'route0' in site['compiled_occurrence'],
                        'S03 ANY UDP compiled counts differ')
                symbols.setdefault(name, site['compiled_occurrence'])
                require(site['compiled_occurrence'] == symbols[name],
                        'S03 ANY UDP compiled occurrence differs')
    require(len(profiles) == 4 and len(set(symbols.values())) == 1,
            'S03 ANY UDP profiles or occurrence differ')
    expected_pairs = [{
        'id': f'S03-UDP.{name}.{line}:{column}',
        'cases': ['S03-UDP-ANY-001', 'S03-UDP-ANY-002'],
        'compiled_occurrence': symbols[name],
        'non_target_proof': 'same UDP loopback peer, listener, RD, resolver and policy; only question type A versus ANY changes',
        'rule': 'unique-cause-compatible/single-condition-v1',
        'verdict': 'eligible daemon release condition pair; independent review pending',
    } for name, (line, column) in SITES.items()]
    require(report['pairs'] == expected_pairs, 'S03 ANY UDP pairs differ')
