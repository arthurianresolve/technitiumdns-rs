"""Offline checks for pinned daemon resolver-availability pairs."""

import hashlib
from pathlib import Path

from compare_policy_lists import require


QUESTION = bytes.fromhex('076578616d706c6504746573740000010001')
REFUSED = bytes.fromhex('530181050001000000000000') + QUESTION
ANSWER = (bytes.fromhex('530181800001000100000000') + QUESTION
          + bytes.fromhex('c00c000100010000003c0004c0000235'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(root, report, release, existing):
    root = Path(root)
    source = root / 'crates/tdns-engine/src/lib.rs'
    lines = source.read_text().splitlines()
    require(report['schema'] == 'technitiumdns-rs.s03-recursion-availability-pairs.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['source_sha256'] == sha(source)
            and report['existing_evidence_sha256'] == sha(root / 'evidence/s03/daemon-recursion-pair-e3ab05b.json')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_recursion_availability.py')
            and report['policy_clients'] == ['127.0.0.1/32']
            and report['upstream_configured'] is False
            and len(report['policy_sha256']) == 64
            and report['review_status'] == 'pending independent review'
            and lines[243].strip() == 'let recursion_available = allowed && self.has_resolver;'
            and lines[391].strip() == 'if !self.has_resolver {'
            and len(report['trials']) == 2,
            'S03 availability identity differs')
    profiles = set()
    for repetition, trial in enumerate(report['trials']):
        no, yes = trial['no_resolver'], trial['resolver']
        source_row = existing['repetitions'][repetition][2]
        profiles.update((no['profile_sha256'], yes['profile_sha256']))
        require(no['case'] == 'S03-RECURSE-005'
                and no['variant'] == 'explicit-allow-no-resolver'
                and bytes.fromhex(no['response_hex']) == REFUSED
                and no['reply_source_ip'] == '127.0.0.1'
                and no['reply_source_port_matches_listener'] is True
                and no['upstream_request_count'] is None
                and no['exit_code'] == 0
                and no['stderr_sha256'] == hashlib.sha256(b'').hexdigest()
                and yes['case'] == source_row['case'] == 'S03-RECURSE-001'
                and yes['variant'] == source_row['variant'] == 'allowed'
                and yes['profile_sha256'] == source_row['profile_sha256']
                and bytes.fromhex(yes['response_hex']) == ANSWER
                and yes['upstream_request_count'] == source_row['upstream_request_count'] == 1,
                'S03 availability application observation differs')
        for variant, row, expected in (
                ('no_resolver', no, {'allowed': (1, 0), 'dispatch_resolver': (0, 1),
                                     'route_resolver': (1, 0)}),
                ('resolver', yes, {'allowed': (1, 0), 'dispatch_resolver': (1, 0),
                                   'route_resolver': (0, 1)})):
            require(set(row['sites']) == set(expected)
                    and all(site['function_count'] == 1
                            and (site['true_count'], site['false_count']) == expected[name]
                            and 'ConfiguredResolver' in site['compiled_occurrence']
                            for name, site in row['sites'].items()),
                    f'S03 availability {variant} compiled counts differ')
    require(len(profiles) == 4 and len(report['pairs']) == 2,
            'S03 availability profile or pair count differs')
    no, yes = report['trials'][0]['no_resolver'], report['trials'][0]['resolver']
    for pair, name, suffix in zip(report['pairs'], ('dispatch_resolver', 'route_resolver'),
                                  (2, 1), strict=True):
        symbol = no['sites'][name]['compiled_occurrence']
        require(pair == {
            'id': f'S03-RECURSE.{name}.C{suffix}',
            'cases': ['S03-RECURSE-005', 'S03-RECURSE-001'],
            'compiled_occurrence': symbol,
            'non_target_proof': 'same loopback peer, RD and explicit allow policy; only resolver availability changes',
            'rule': 'unique-cause-compatible/recursion-v1',
            'verdict': 'eligible daemon release condition pair; independent review pending',
        } and all(trial['no_resolver']['sites'][name]['compiled_occurrence']
                  == trial['resolver']['sites'][name]['compiled_occurrence'] == symbol
                  for trial in report['trials']),
                'S03 availability pair differs')
