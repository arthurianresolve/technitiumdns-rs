"""Check pinned daemon DoT policy and handshake observations offline."""

import hashlib
from pathlib import Path

from compare_policy_lists import require


QUESTION = bytes.fromhex('076578616d706c6504746573740000010001')
QUERY = bytes.fromhex('530101000001000000000000') + QUESTION
ANSWER = (bytes.fromhex('530181800001000100000000') + QUESTION
          + bytes.fromhex('c00c000100010000003c0004c0000235'))
CASES = ('default', 'required', 'bad_client')
COUNTS = ({'quic': (0, 1), 'policy': (0, 1), 'handshake': (1, 0)},
          {'quic': (0, 1), 'policy': (1, 0), 'handshake': (0, 1)},
          {'quic': (0, 1), 'policy': (0, 1), 'handshake': (0, 1)})


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root, report, release):
    root = Path(root)
    source = root / 'crates/tdns-transport/src/tls.rs'
    lines = source.read_text().splitlines()
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-dot-policy-pairs.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['source_sha256'] == sha(source)
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_dot_policy.py')
            and report['shared_collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_loopback_policy.py')
            and lines[76].strip() == 'let versions: &[_] = if quic || self.policy == TlsKeyExchangePolicy::RequireHybrid {'
            and lines[116].strip() == 'if let Ok(Ok(stream)) = timeout(limits.frame_timeout, acceptor.accept(stream)).await'
            and len(report['certificate_sha256']) == 64
            and len(report['trials']) == 2
            and report['review_status'] == 'pending independent review',
            'S03 DoT identity differs')
    profiles = set()
    symbols = {}
    for trial in report['trials']:
        require(len(trial) == 3, 'S03 DoT trial count differs')
        for index, row in enumerate(trial):
            case = CASES[index]
            profiles.add(row['profile_sha256'])
            require(row['case'] == f'S03-DAEMON-DOT-{case.upper()}'
                    and row['policy'] == ('required hybrid' if case == 'required' else 'default')
                    and row['peer'] == ('malformed' if case == 'bad_client' else 'TLSv1.2 dot')
                    and row['verdict'] == {'default': 'accepted TLSv1.2 dot',
                                          'required': 'rejected TLSv1.2',
                                          'bad_client': 'rejected malformed client'}[case]
                    and row['response_hex'] == (ANSWER.hex() if case == 'default' else None)
                    and row['upstream_request_count'] == (1 if case == 'default' else 0)
                    and row['upstream_request_sha256'] == (
                        hashlib.sha256(QUERY).hexdigest() if case == 'default' else None)
                    and row['exit_code'] == 0
                    and len(row['profile_sha256']) == len(row['export_sha256']) == 64
                    and set(row['sites']) == set(COUNTS[index]),
                    'S03 DoT application observation differs')
            for name, counts in COUNTS[index].items():
                site = row['sites'][name]
                require(site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == counts
                        and 'tdns_transport' in site['compiled_occurrence']
                        and ('server_config' if name != 'handshake' else 'serve_dot')
                        in site['compiled_occurrence'],
                        'S03 DoT compiled counts differ')
                symbols.setdefault(name, site['compiled_occurrence'])
                require(site['compiled_occurrence'] == symbols[name],
                        'S03 DoT occurrence differs')
    require(len(profiles) == 6 and symbols['quic'] == symbols['policy']
            and symbols['handshake'] != symbols['policy'],
            'S03 DoT profiles or symbols differ')
    expected_pairs = [{
        'id': f'{scope}.dot.{name}',
        'cases': [f'S03-DAEMON-DOT-{CASES[index].upper()}' for index in indices],
        'compiled_occurrence': symbols[name],
        'non_target_proof': proof,
        'rule': 'unique-cause-compatible/single-condition-v1',
        'verdict': 'eligible daemon release condition pair; independent review pending',
    } for name, indices, scope, proof in (
        ('policy', (0, 1), 'S03-TLS-POLICY',
         'same TLSv1.2 peer and DoT route; only required-hybrid policy changes'),
        ('handshake', (0, 2), 'S03-EARLY',
         'same default policy and DoT route; only client handshake validity changes'))]
    require(report['pairs'] == expected_pairs, 'S03 DoT pairs differ')
