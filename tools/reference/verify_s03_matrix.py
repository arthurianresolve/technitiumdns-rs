"""Reconcile folded instances and verify pairs at individual daemon branch slots."""

from collections import Counter
import hashlib
import json
import re

from compare_policy_lists import require
from s03_stimuli import CASES, expected, inputs


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_reconciliation(root, report, base):
    require(report['schema'] == 'technitiumdns-rs.s03-release-reconciliation.v1'
            and report['binary_sha256'] == base['binary_sha256']
            and report['crate_tree'] == base['crate_tree']
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_reconcile.py')
            and report['occurrence_sha256'] == sha(root / 'evidence/s03/release-occurrences-8c8778e.json')
            and len(report['export_sha256']) == len(base['profile_inputs'])
            and all(re.fullmatch('[0-9a-f]{64}', digest)
                    for digest in [report['llvm_cov_sha256'], *report['export_sha256']]),
            'S03 reconciliation inputs differ')
    extras = {(s['path'], s['line'], s['column']): s for s in base['sites']
              if s['branch_records'] != len(s['occurrences'])}
    active_symbols = {o['compiled_occurrence'] for s in base['sites'] for o in s['occurrences']}
    for row in report['folded']:
        key = row['path'], row['line'], row['column']
        site = extras.pop(key, None)
        require(site and site['branch_records'] == len(site['occurrences']) + 1
                and row['llvm_show'] == 'Folded - Ignored'
                and row['folded_symbol'].startswith('_R')
                and row['folded_symbol'] not in active_symbols
                and all(row['file_branch'] == [*key[1:], o['end_line'], o['end_column'], 0, 0, 0, 0, 4]
                        for o in site['occurrences']), 'S03 folded branch attribution differs')
    require(not extras and report['unresolved_file_records'] == 0
            and report['matched_function_records'] == base['compiled_branch_records']
            and len(report['folded']) + base['compiled_branch_records'] == base['file_branch_records'],
            'S03 incomplete file reconciliation')


def slots(base):
    return {f'{i}.{j}': (site, occurrence)
            for i, site in enumerate(base['sites'])
            for j, occurrence in enumerate(site['occurrences'])}


def validate_trials(root, report, base):
    require(report['inputs'] == inputs(root) and len(report['trials']) == 2
            and re.fullmatch('[0-9a-f]{64}', report['certificate_sha256']),
            'S03 matrix inputs differ')
    profiles = set()
    known = slots(base)
    for trial in report['trials']:
        require(set(trial) == set(CASES), 'S03 matrix cases differ')
        for case, row in trial.items():
            digest = row['profile_sha256']
            require(re.fullmatch('[0-9a-f]{64}', digest) and digest not in profiles,
                    'S03 duplicate or invalid profile')
            profiles.add(digest)
            require(row['outcome'] == expected(case), f'S03 {case} application outcome differs')
            require(row['counts'] and row['counts'].keys() <= known.keys()
                    and all(len(counts) == 3 and any(counts)
                            and all(type(n) is int and n >= 0 for n in counts)
                            for counts in row['counts'].values()), 'S03 invalid branch slot')
            calls = {}
            for key, (_, occurrence) in known.items():
                count = row['counts'].get(key, [0, 0, 0])[2]
                symbol = occurrence['compiled_occurrence']
                require(calls.setdefault(symbol, count) == count, 'S03 function count differs')


# The original occurrence report freezes the ordered sites and symbols. Use the
# recorded symbol to select its exact instantiation, even for shared helpers.
def prior_pairs(root, base):
    evidence = root / 'evidence/s03'
    known = slots(base)
    result = {}
    for filename, indices in (
            ('daemon-recursion-pair-e3ab05b', (8, 9)),
            ('recursion-start-pairs-d43ed0b', (165, 166, 170, 167, 168, 0)),
            ('recursion-availability-pairs-bee5a1e', (1, 11)),
            ('recursion-loopback-daemon-pair-ed0664f', (169,)),
            ('udp-d01-callsite-pair-d43ed0b', (136,)),
            ('udp-destination-daemon-pairs-804d233', (None, 138)),
            ('udp-any-daemon-pairs-eba08a9', (2, 10)),
            ('dot-policy-daemon-pairs-6398c15', (134, 135)),
            ('egress-source-daemon-pairs-72b75e2', (76, 77, 78, 80, 81, 82, 83, 84, 85))):
        report = json.loads((evidence / (filename + '.json')).read_bytes())
        pairs = report['pairs'] if 'pairs' in report else [report['pair']]
        for index, pair in zip(indices, pairs, strict=True):
            if index is None:
                continue  # D01 requires the separate call-site proof.
            key, = [key for key, (_, occurrence) in known.items()
                    if key.startswith(f'{index}.')
                    and occurrence['compiled_occurrence'] == pair['compiled_occurrence']]
            require(key not in result, 'duplicate S03 compiled occurrence')
            result[key] = pair.get('id', pair.get('site'))
    return result


# Each vector is the evaluation order of one decision. '-' is a skipped
# non-target with a fixed input established by the paired stimuli below.
# Singletons with repeated evaluations require an explicit invocation rule.
DECISIONS = (
    ('native-admission', (0, 1), (
        ('native-good', 'TT', 'native-deny', 'F-', 'Resolver configured for both clients.'),
        ('native-a', 'TT', 'native-off', 'TF', 'Explicit client admission stays true.'))),
    ('referral-availability', (4, 5), (
        ('cut-good', 'TT', 'cut-rd0', 'F-', 'Same admitted client and active resolver.'),
        ('cut-good', 'TT', 'cut-deny', 'TF', 'RD set on both requests.'))),
    ('referral-return', (6, 7), (
        ('cut-good', 'FF', 'cut-deny', 'T-', 'Both UDP questions have type A.'),
        ('cut-good', 'FF', 'cut-any', 'FT', 'Both clients can recurse and set RD.'))),
    ('native-refusal', (8, 9), (
        ('native-good', 'FF', 'native-rd0', 'T-', 'The same client is admitted by both policies.'),
        ('native-good', 'FF', 'native-deny', 'FT', 'Both ANY questions set RD.'))),
    ('canonical-upstream', (96, 97), (
        ('peer-v6', 'TF', 'peer-mapped', 'TT', 'Both upstream endpoints are IPv6 socket addresses.'),)),
    ('canonical-peer', (106, 107), (
        ('v6', 'TF', 'mapped', 'TT', 'First call is the kernel peer. Both peer and listener are IPv6 socket addresses.'),)),
    ('doh2-admission', (23, 24), (
        ('doh2-good', 'TT', 'doh2-no-alpn', 'TF', 'Both TLS handshakes completed.'),)),
    ('listener-versions', (133, 134), (
        ('dot-good', 'FF', 'doq-good', 'T-', 'Both listeners use default key exchange.'),)),
    ('stale-resolver', (161, 162), (
        ('stale-forward', 'TT', 'empty-forward', 'F-', 'Both forwarding configurations have no peers.'),
        ('stale-forward', 'TT', 'stale-peer', 'TF', 'The stale window is ten seconds.'))),
    ('source-resolver', (163, 164), (
        ('out-forward', 'TT', 'empty-forward', 'F-', 'Both forwarding configurations have no peers.'),
        ('out-forward', 'TT', 'out-peer', 'TF', 'The outbound source is 127.0.0.1.'))),
    ('source-options', (180, 181, 182, 183), (
        ('out-4', 'T-TT', 'plain', 'FF--', 'No IPv6 override, upstream or forwarding file.'),
        ('out-6', 'FTTT', 'plain', 'FF--', 'No IPv4 override, upstream or forwarding file.'),
        ('out-4', 'T-TT', 'out-peer', 'T-F-', 'Same IPv4 override, no IPv6 override or forwarding file.'),
        ('out-4', 'T-TT', 'out-forward', 'T-TF', 'Same IPv4 override, no IPv6 override or upstream.'))),
)

# Target site, cases in false/true order and the controlled input.
SINGLE = (
    (2, 'local-good', 'local-any', 'UDP fixed, only QTYPE changes.'),
    (3, 'local-good', 'local-any', 'Same authoritative owner, type A versus ANY.'),
    (10, 'native-a', 'native-good', 'Native miss with RD and permission, A versus ANY.'),
    (11, 'native-a', 'native-off', 'Same explicit allow policy with and without a resolver.'),
    (13, 'native-tls-hybrid', 'native-tls', 'Native TLS route with required versus default policy.'),
    (21, 'dot-good', 'dot-hybrid', 'Same DoT listener identity and TLS 1.2 peer.'),
    (22, 'fwd-tls', 'fwd-tls-hybrid', 'Same DoT trust input under both policies.'),
    (58, 'fwd-quic', 'fwd-quic-empty', 'DoQ CA file contains one certificate versus none.'),
    (68, 'fwd-tls', 'fwd-tls-empty', 'DoT CA file contains one certificate versus none.'),
    (69, 'fwd-tls', 'fwd-tls-hybrid', 'Same outbound DoT route and trust input.'),
    (70, 'fwd-tls', 'fwd-https', 'One TLS route with dot versus h2 ALPN.'),
    (87, 'peer-self', 'peer-v4', 'Namespace-local unicast versus loopback upstream.'),
    (88, 'peer-v6', 'peer-v4', 'Kernel-selected source for both loopback families.'),
    (98, 'plain', 'proxy', 'Plain versus trusted PROXY UDP listener.'),
    (101, 'plain', 'proxy', 'Same inner DNS packet, PROXY v2 LOCAL on the trusted listener.'),
    (102, 'proxy-drop', 'proxy', 'Same trusted peer with and without the PROXY v2 header.'),
    (103, 'plain', 'short', 'One request of valid size versus eleven bytes.'),
    (116, 'tcp-eof', 'tcp-good', 'First read returns EOF versus a frame followed by EOF.'),
    (117, 'tcp-ignore', 'tcp-good', 'One framed DNS response versus one query.'),
    (118, 'tcp-length', 'tcp-eof', 'First prefix read returns two bytes versus EOF.'),
    (119, 'tcp-good', 'tcp-length', 'One valid length versus an eleven-byte declaration.'),
    (132, 'dot-good', 'dot-empty', 'Same DoT listener with a certificate versus empty PEM.'),
    (137, 'plain', 'wild', 'First receive on the sole socket. Its bound address is immutable across polls.'),
    (140, 'wild', 'trunc', 'One datagram at the wildcard socket, valid versus larger than the receive buffer.'),
    (141, 'v6', 'link', 'Single IPv6 packet on the same wildcard listener, loopback versus link-local destination.'),
    (153, 'peer-large', 'peer-v4', 'Same 512-byte UDP budget with 32 A records versus one.'),
    (159, 'plain', 'dot-good', 'No identity versus the certificate and key for DoT.'),
    (160, 'dot-good', 'dot-hybrid', 'Only listener key exchange policy changes.'),
    (172, 'fwd-tls', 'fwd-tls-hybrid', 'One DoT forward target under each policy.'),
    (174, 'fwd-https', 'fwd-https-hybrid', 'One HTTPS forward target under each policy.'),
    (176, 'fwd-quic', 'fwd-quic-hybrid', 'One QUIC forward target under each policy.'),
    (184, 'native-tls', 'native-tls-hybrid', 'Same native TLS setup under each policy.'),
)


def trace(trial, case, indices, base):
    symbols = set()
    vector = ''
    keys = []
    for index in indices:
        site = base['sites'][index]
        matches = [(j, occurrence) for j, occurrence in enumerate(site['occurrences'])
                   if trial[case]['counts'].get(f'{index}.{j}', [0, 0, 0])[2]]
        require(len(matches) == 1, f'{case} site {index} ambiguous or missing invocation')
        j, occurrence = matches[0]
        key = f'{index}.{j}'
        symbols.add(occurrence['compiled_occurrence'])
        keys.append(key)
        yes, no, calls = trial[case]['counts'][key]
        # Attribute the first evaluation only where source order or a constant
        # input proves it. A later successful iteration cannot rescue a miss.
        if index == 116 and case == 'tcp-good':
            require([yes, no, calls] == [1, 1, 1] and trial[case]['counts']['117.5'] == [1, 0, 1],
                    'TCP first frame attribution differs')
            no = 0  # EOF exits the loop, so the single successful read came first.
        elif index == 137:
            require(yes + no == calls and (yes == 0 or no == 0), 'D02 mixed receive polls')
            yes, no = int(bool(yes)), int(bool(no))
        elif index in (106, 107):
            require([yes, no, calls] in ([2, 0, 2], [0, 2, 2]), 'mixed peer and listener outcomes')
            yes, no = yes // 2, no // 2
        require(yes + no <= 1, f'{case} site {index} repeated evaluation')
        vector += 'T' if yes else 'F' if no else '-'
    require(len(symbols) == 1, 'decision spans different compiled symbols')
    return keys, vector


def matrix_pairs(base, report):
    pairs = {}
    decisions = list(DECISIONS)
    for index, left, right, proof in SINGLE:
        decisions.append(('single', (index,), ((left, 'F', right, 'T', proof),)))
    for name, indices, tests in decisions:
        for left, a, right, b, proof in tests:
            target, = [i for i, (x, y) in enumerate(zip(a, b, strict=True))
                       if x != y and '-' not in (x, y)]
            def outcome(vector):
                if name == 'source-options':
                    return 'T' in vector[:2] and vector[2:] == 'TT'
                if name in ('referral-return', 'native-refusal', 'listener-versions'):
                    return 'T' in vector
                return all(value == 'T' for value in vector)
            require(outcome(a) != outcome(b), f'{name} decision did not change')
            key = None
            for trial in report['trials']:
                keys, first = trace(trial, left, indices, base)
                other, second = trace(trial, right, indices, base)
                require(keys == other and (first, second) == (a, b)
                        and key in (None, keys[target]), f'{name} {left}/{right} compiled trace differs')
                key = keys[target]
            require(key not in pairs, 'duplicate matrix pair')
            pairs[key] = dict(cases=[f'S03-MATRIX-{case.upper()}' for case in (left, right)],
                              operands=keys, traces=[a, b], decisions=[outcome(a), outcome(b)],
                              non_target_proof=proof)
    return pairs


def ledger(root, base, matrix):
    validate_trials(root, matrix, base)
    prior = prior_pairs(root, base)
    new = matrix_pairs(base, matrix)
    require(not prior.keys() & new.keys(), 'duplicate daemon pair')
    counts = Counter()
    open_by_scope = Counter()
    rows = []
    for key, (site, slot) in slots(base).items():
        scope = 'S03-TLS-POLICY' if 'S03-TLS-POLICY' in site['scopes'] else site['scopes'][0]
        row = dict(slot=key, owner=scope, path=site['path'], line=site['line'], column=site['column'],
                   branch_index=slot['branch_index'])
        if key in prior or key in new:
            counts[scope] += 1
            row['pair'] = prior.get(key) or new[key]
        else:
            outcomes = {value for trial in matrix['trials'] for case in trial.values()
                        for value, n in zip('TF', case['counts'].get(key, [0, 0])[:2]) if n}
            row['matrix_gap'] = {0: 'not evaluated', 1: 'missing ' + ''.join(set('TF') - outcomes),
                                 2: 'independence or invocation unproven'}[len(outcomes)]
            open_by_scope[scope] += 1
        rows.append(row)
    return dict(schema='technitiumdns-rs.s03-daemon-branch-ledger.v1',
                occurrence_sha256=matrix['inputs']['evidence/s03/release-occurrences-8c8778e.json'],
                rule='unique-cause-compatible/matrix-v1', review_status='pending independent review',
                paired=dict(counts), unpaired=dict(open_by_scope), slots=rows)
