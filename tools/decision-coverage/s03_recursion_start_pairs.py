#!/usr/bin/env python3
"""Review six S03 recursion startup and dispatch pairs from daemon profiles."""

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OCCURRENCES = ROOT / 'evidence/s03/release-occurrences-8c8778e.json'
UDP = ROOT / 'evidence/s03/udp-destination-daemon-pairs-804d233.json'
RECURSION = ROOT / 'evidence/s03/daemon-recursion-pair-e3ab05b.json'
OUTPUT = ROOT / 'evidence/s03/recursion-start-pairs-d43ed0b.json'
ENGINE = 'crates/tdns-engine/src/lib.rs'
DNS = 'crates/tdnsd/src/dns.rs'
RULE = 'unique-cause-compatible/recursion-v1'

# Each entry was selected after source review. Rows use source coordinates,
# not file-level branch totals or a cross-case aggregate profile.
PAIRS = (
    ('start.resolver.C1', DNS, 681, 28, 'udp:concrete', 'recursion:rd_on',
     'has_resolver && policy.is_none()',
     'policy is None in both cases; the second operand is pure and skipped without a resolver'),
    ('start.policy.C2', DNS, 681, 44, 'recursion:allowed', 'recursion:rd_on',
     'has_resolver && policy.is_none()',
     'resolver is configured in both; only default versus explicit client policy changes'),
    ('start.dispatcher.C1', DNS, 702, 25, 'udp:concrete', 'recursion:rd_on',
     'if has_resolver',
     'the same loopback DNS query and listener have no resolver versus a synthetic UDP resolver'),
    ('client.network.C1', DNS, 694, 13, 'recursion:denied', 'recursion:allowed',
     'clients.iter().any(network.contains(peer))',
     'same resolver and explicit empty policy group; only the client network changes'),
    ('client.default.C1', DNS, 697, 21, 'recursion:denied', 'recursion:rd_on',
     'clients.any || (default_loopback && peer.is_loopback())',
     'clients.any is false in both; loopback peer is fixed, pure and skipped for explicit deny'),
    ('dispatch.allowed.C1', ENGINE, 244, 35, 'recursion:denied', 'recursion:allowed',
     'allowed && self.has_resolver',
     'resolver is configured in both; its check is pure and skipped for denied client'),
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evidence_rows():
    udp = json.loads(UDP.read_text())
    recursion = json.loads(RECURSION.read_text())
    rows = {}
    for repetition in (1, 2):
        rows[('udp:concrete', repetition)] = udp['repetitions'][repetition - 1][1]
        for variant, row in zip(('rd_on', 'rd_off', 'allowed', 'denied'),
                                recursion['repetitions'][repetition - 1], strict=True):
            rows[(f'recursion:{variant}', repetition)] = row
    return rows


def main():
    report = json.loads(OCCURRENCES.read_text())
    if report['release_denominator'] is not None or len(report['profile_inputs']) != 12:
        raise ValueError('release occurrence scope changed')
    labels = [row['label'] for row in report['profile_inputs']]
    sites = {(row['path'], row['line'], row['column']): row for row in report['sites']}
    application = evidence_rows()
    pairs = []
    for name, path, line, column, left, right, expression, proof in PAIRS:
        site = sites[(path, line, column)]
        observations = []
        symbol = None
        for repetition in (1, 2):
            left_label = f'{left}-{repetition}'
            right_label = f'{right}-{repetition}'
            indices = [labels.index(left_label), labels.index(right_label)]
            eligible = [row for row in site['occurrences']
                        if [row['counts'][index][:2] for index in indices]
                        == [[0, 1], [1, 0]]]
            if len(eligible) != 1:
                raise ValueError(f'{name}: branch pair is ambiguous')
            occurrence = eligible[0]
            if any(occurrence['counts'][index][2] != 1 for index in indices):
                raise ValueError(f'{name}: one evaluation per case required')
            if symbol is not None and symbol != occurrence['compiled_occurrence']:
                raise ValueError(f'{name}: compiled occurrence differs between repeats')
            symbol = occurrence['compiled_occurrence']
            cases = [application[(label, repetition)] for label in (left, right)]
            if any(case['exit_code'] != 0 for case in cases):
                raise ValueError(f'{name}: application case failed')
            observations.append({'profiles': [report['profile_inputs'][index]['sha256']
                                              for index in indices],
                                 'cases': [case['case'] for case in cases],
                                 'variants': [left, right],
                                 'branch_counts': [[0, 1], [1, 0]],
                                 'responses': [case.get('response_hex', case.get('reply_hex'))
                                               for case in cases],
                                 'upstream_requests': [case.get('upstream_request_count')
                                                       for case in cases]})
        pairs.append({'id': f'S03-RECURSE.{name}', 'path': path, 'line': line,
                      'column': column, 'expression': expression,
                      'compiled_occurrence': symbol, 'non_target_proof': proof,
                      'rule': RULE, 'repetitions': observations,
                      'verdict': 'eligible daemon release condition pair; independent review pending'})
    result = {'schema': 'technitiumdns-rs.s03-recursion-start-pairs.v1',
              'crate_tree': report['crate_tree'], 'binary_sha256': report['binary_sha256'],
              'occurrence_report_sha256': sha(OCCURRENCES),
              'udp_evidence_sha256': sha(UDP), 'recursion_evidence_sha256': sha(RECURSION),
              'collector_sha256': sha(Path(__file__)), 'pairs': pairs,
              'release_denominator': None, 'review_status': 'pending independent review'}
    OUTPUT.write_text(json.dumps(result, indent=2) + '\n')
    print(f'{len(pairs)} reviewed daemon pair candidates: {OUTPUT}')


if __name__ == '__main__':
    main()
