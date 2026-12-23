"""Reconcile folded instances and verify pairs at individual daemon branch slots."""

from collections import Counter
import hashlib
import json
import re

from compare_policy_lists import require
from s03_admission_stimuli import CASES as ADMISSION, TRANSPORTS, admission_expected, admission_inputs
from s03_upstream_stimuli import CASES as UPSTREAMS, upstream_expected, upstream_inputs
from s03_listener_stimuli import CASES as LISTENERS, TCP, listener_expected, listener_inputs
from s03_open_sites import BY_SITE
from s03_stimuli import CASES, expected, inputs
from s03_stream_stimuli import CASES as STREAMS, stream_expected, stream_inputs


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


def validate_trials(root, report, base, cases, check, sources):
    require(report['inputs'] == sources(root) and len(report['trials']) == 2
            and re.fullmatch('[0-9a-f]{64}', report['certificate_sha256']),
            'S03 matrix inputs differ')
    validate_profile_counts(report, base, cases, check)


def validate_profile_counts(report, base, cases, check, empty_cases=()):
    require(len(report['trials']) == 2, 'S03 requires two trials')
    require(set(empty_cases) <= set(cases), 'unknown empty S03 case')
    profiles = set()
    known = slots(base)
    for trial in report['trials']:
        require(set(trial) == set(cases), 'S03 matrix cases differ')
        for case, row in trial.items():
            digest = row['profile_sha256']
            require(re.fullmatch('[0-9a-f]{64}', digest) and digest not in profiles,
                    'S03 duplicate or invalid profile')
            profiles.add(digest)
            require(json.dumps(row['outcome'], sort_keys=True) == json.dumps(check(case), sort_keys=True), f'S03 {case} application outcome differs')
            require((row['counts'] or case in empty_cases) and row['counts'].keys() <= known.keys()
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
        # Repeated evaluations need an explicit invocation rule. Keep all
        # other counts unchanged so an ambiguous evaluation fails below.
        if index == 115:
            # Consecutive temporary errors increment from zero. The first
            # four must log 1, 2 and 4, with the third as the sole false.
            four = case.endswith('/fourth')
            require([yes, no, calls] == ([3, 1, 1] if four else [1, 0, 1])
                    and trial[case]['counts'][f'114.{j}'] == [4 if four else 1, 0, 1],
                    'TCP backoff sequence differs')
            yes = int(not four)
        elif index == 25:
            # None exits the loop immediately. Select the first accept.
            require(calls == 1 and yes <= 1 and no <= 1, 'HTTP/2 accepts differ')
            if yes:
                no = 0
        elif index in (147, 148, 149, 150):
            # Select the successful full public encode in the small control
            # or the sole unsuccessful count check in the bounded retry.
            # Other calls (upstream, complete encoding, final retry) must all
            # have four false comparisons. Short-circuit only after a loss.
            short = (case == 'tcp/no-glue' and index > 148)
            mismatch = ((case == 'tcp/no-glue' and index == 148)
                        or (case == 'tcp/glue' and index == 150))
            require(calls == (5 if case == 'tcp/default' else 4)
                    and yes == int(mismatch) and no == calls - int(short or mismatch)
                    and trial[case]['counts']['153.0'] == ([1, 0, 1] if case == 'tcp/default' else [0, 1, 1]),
                    'UDP bounded encode attribution differs')
            no -= calls - 1
        elif index in (43, 65):
            # The first recycle starts the reaper. No expiry occurs between
            # the two accepted requests sharing one connection.
            repeated = case.endswith('/reuse')
            require(calls == 1 + repeated and yes + no == calls and (no if index == 43 else yes) == 1,
                    'pool reaper attribution differs')
            if repeated:
                yes -= int(index == 65)
                no -= int(index == 43)
        elif index in (60, 61, 62):
            require(calls == 2 and yes + no == (2 if index == 60 else 1), 'DoT checkout count differs')
            if index == 60:
                require(no == 1, 'DoT initial cache miss differs')
                no -= 1
        elif index == 144:
            # One datagram, received before the next socket read. Only the
            # multicast case has a terminal invalid-data error. Select that
            # exit versus the sole WouldBlock guard in the unicast control.
            multicast = case == 'destination/udp/multicast'
            require(yes == 1 and no == int(multicast)
                    and trial[case]['counts']['99.1'] == [int(multicast), 0, 1],
                    'UDP read retry attribution differs')
            yes -= no
        elif index in (100, 109, 130):
            # Two attempts, one peer. The first is admitted into an empty
            # listener and remains pending through the second admission.
            require(calls == 1 and no >= 1 and yes + no == 2, 'admission attempts differ')
            no -= 1
        elif index in (123, 124):
            # UDP performs no TCP-style retry. Global capacity remains
            # available. Subtract the first successful check of both guards.
            require(calls == yes + no == 2 and yes >= 1, 'slot checks differ')
            yes -= 1
        elif index == 126:
            # At the first completion the peer count is one or two.
            # Only the last completion can remove the peer entry.
            require(yes == 1 and yes + no == calls and calls in (1, 2), 'peer retirement differs')
            yes -= no
        elif index == 33:
            # The first None exits the HTTP/3 read loop.
            require(calls == no == 1 and yes <= 1, 'HTTP/3 body iterations differ')
            no -= yes
        elif index in (171, 173, 175, 177, 178, 179):
            # Trust and CLI options start absent, and are set exactly once.
            # The only false guard is the second target or flag.
            require(yes == calls == 1 and no <= 1, 'startup guard iterations differ')
            yes -= no
        elif index in (47, 116) and case.endswith('good'):
            # accept_bi Err and read_frame None both exit their loops. The
            # single successful iteration must precede any terminal outcome.
            require(calls == yes == 1 and no <= 1, 'stream first iteration differs')
            no = 0
        elif index == 35 and case.endswith('/large'):
            # The first oversized chunk immediately returns HTTP 413.
            require(yes == calls == 1 and trial[case]['outcome'] == ['h3', 413, ''],
                    'HTTP/3 terminal chunk differs')
            no = 0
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
    decisions = list(DECISIONS)
    for index, left, right, proof in SINGLE:
        decisions.append(('single', (index,), ((left, 'F', right, 'T', proof),)))
    return check_pairs(base, report, decisions, 'S03-MATRIX-')


def stream_pairs(base, report):
    decisions = []
    for mode in ('native', 'configured'):
        def single(index, transport, left, right, proof):
            prefix = f'{mode}/{transport}/'
            decisions.append(('single', (index,), ((prefix + left, 'F', prefix + right, 'T', proof),)))

        single(131, 'doq', 'alpn', 'idle', 'DoQ listener with incompatible versus matching ALPN.')
        single(47, 'doq', 'idle', 'good', 'First accept result before connection close, zero versus one request.')
        single(50, 'doq', 'prefix', 'good', 'A single octet versus a complete length prefix.')
        single(55, 'doq', 'ignore', 'good', 'A response packet versus a query, both with zero ID.')
        single(35, 'h3', 'small', 'large', 'Last chunk of a POST without Content-Length. Overflow immediately returns 413.')
        single(36, 'h3', 'post', 'mismatch', 'Same POST body, declared length correct versus one byte larger.')
        good = f'{mode}/doq/good'
        decisions.append(('doq-frame', (51, 52, 53), (
            (good, 'FFF', f'{mode}/doq/length', 'T--', 'Same 30-byte payload and zero ID, only prefix differs.'),
            (good, 'FFF', f'{mode}/doq/short', 'FT-', 'Both lengths match their payloads. Both IDs are zero.'),
            (good, 'FFF', f'{mode}/doq/id', 'FFT', 'Same length and question, only the DNS ID changes.'))))
        for transport in (('dot', 'proxy-tcp', 'tcp') if mode == 'native' else ('dot', 'proxy-tcp')):
            single(116, transport, 'eof', 'good', 'First read sees EOF versus one complete frame.')
            single(117, transport, 'ignore', 'good', 'Response versus query with the same question.')
        if mode == 'native':
            for transport in ('dot', 'proxy-tcp'):
                single(118, transport, 'length', 'eof', 'Prefix read returns two bytes versus zero.')
                single(119, transport, 'good', 'length', 'Valid frame versus an eleven-byte length.')
            single(135, 'dot', 'hybrid', 'good', 'DoT handshake succeeds versus rejection of a TLS 1.2 peer.')
            for index in (98, 101):
                decisions.append(('single', (index,), (
                    ('native/udp/good', 'F', 'native/proxy-udp/good', 'T', 'Same DNS request with PROXY disabled versus enabled.'),)))
            single(102, 'proxy-udp', 'drop', 'good', 'Same trusted client without versus with the required PROXY header.')
            single(103, 'udp', 'good', 'short', 'One whole packet versus an eleven-byte packet.')
            decisions.append(('doh2-admission', (23, 24), (
                ('native/doh2/good', 'TT', 'native/doh2/no-alpn', 'TF', 'Both TLS handshakes completed.'),)))
    return check_pairs(base, report, decisions, 'S03-STREAM-')


def admission_pairs(base, report):
    decisions = []

    def single(index, prefix, left, right, proof):
        decisions.append(('single', (index,), ((prefix + left, 'F', prefix + right, 'T', proof),)))

    for mode in ('native', 'configured'):
        for transport in TRANSPORTS:
            index = {'udp': 100, 'doq': 130}.get(transport, 109)
            single(index, f'{mode}/{transport}/', 'two', 'one',
                   'Second admission with one request or connection still pending from the same IP.')
        single(33, f'{mode}/h3/', 'empty', 'post', 'First POST body read returns end of stream versus one chunk.')
    decisions.append(('peer-capacity', (123, 124), (
        ('native/udp/two', 'TT', 'native/udp/one', 'TF',
         'Second datagram. The first awaits an upstream answer and global capacity is 128.'),)))
    single(126, 'native/tcp/', 'two', 'one', 'First task completion with two admitted clients versus one.')
    for index, guard in ((171, 'tls'), (173, 'https'), (175, 'quic')):
        single(index, f'start/{guard}/', 'two', 'one',
               'Second endpoint reuses the trust loaded for the first endpoint of the same protocol.')
    for index, guard in ((177, 'hybrid'), (178, 'v4'), (179, 'v6')):
        single(index, f'start/{guard}/', 'two', 'one',
               'The first flag sets the option. Its only repeat triggers the usage error.')
    single(144, 'destination/udp/', 'multicast', 'unicast',
           'Terminal invalid multicast destination versus the sole WouldBlock retry after unicast.')
    decisions.append(('destination', (142, 143), (
        ('destination/udp/unicast', 'FF', 'destination/udp/multicast', 'FT',
         'Both packets have a specified IPv4 destination at the wildcard listener.'),)))
    return check_pairs(base, report, decisions, 'S03-ADMISSION-')


def upstream_pairs(base, report):
    decisions = [
        ('pool-acceptance', (40, 41), (
            ('https/default', 'TT', 'https/truncated', 'TF', 'Both are fresh HTTP/2 connections within the age limit.'),)),
        ('dot-cache', (60, 61, 62), (
            ('tls/reuse', 'TTT', 'tls/closed', 'TTF', 'Second checkout finds a live entry. Only the closed peer has EOF.'),)),
        ('remove-glue', (156, 157), (
            ('tcp/glue', 'TT', 'tcp/no-glue', 'F-', 'Both questions are MX and both answers exceed 512 bytes.'),
            ('tcp/glue', 'TT', 'tcp/other', 'TF', 'Both oversized answers carry the same 32 additional addresses.'))),
        ('section-counts', (147, 148, 149, 150), (
            ('tcp/default', 'FFFF', 'tcp/no-glue', 'FT--',
             'The capped MX answer loses answers. Both responses have zero authority and additional records and no EDNS.'),
            ('tcp/default', 'FFFF', 'tcp/glue', 'FFFT',
             'The single MX answer fits. Only additional addresses are lost in the capped encoding.'))),
    ]
    for proto, indices in (('tls', (15, 16)), ('https', (19, 20))):
        decisions.append(('response-correlation', indices, (
            (proto + '/default', 'TT', proto + '/wrong', 'F-', 'Only the echoed question changes. TC is clear in both replies.'),
            (proto + '/default', 'TT', proto + '/truncated', 'TF', 'Only TC changes. Both replies echo the question and ID.'))))
    for index, left, right, proof in (
            (18, 'https/no-pool', 'https/default', 'Same HTTP/2 endpoint, connection reuse disabled versus enabled.'),
            (39, 'https/default', 'https/h1', 'Same pooled DoH endpoint, HTTP/2 versus HTTP/1.1 negotiation.'),
            (43, 'https/default', 'https/reuse', 'First versus second accepted HTTP/2 lease with one pool.'),
            (65, 'tls/reuse', 'tls/default', 'Second versus first accepted DoT lease with one pool.'),
            (73, 'tls/reuse-bound', 'tls/reuse', 'Second checkout with explicit versus unspecified local source.'),
            (74, 'tls/reuse-v6', 'tls/reuse-bound', 'Explicit IPv6 versus IPv4 source on the second checkout.'),
            (89, 'tcp/v6', 'tcp/bound', 'One connection to a namespace-local IPv6 versus IPv4 target.'),
            (90, 'tcp/default', 'tcp/bound', 'One IPv4 connection, kernel versus explicit source.'),
            (91, 'tls/default', 'https/default', 'Same authenticated endpoint, DoT versus HTTP/2.')):
        decisions.append(('single', (index,), ((left, 'F', right, 'T', proof),)))
    return check_pairs(base, report, decisions, 'S03-UPSTREAM-')


def listener_pairs(base, report):
    decisions = []
    for mode in ('native', 'configured'):
        for transport in TCP:
            prefix = f'{mode}/{transport}/'
            decisions.append(('single', (115,), (
                (prefix + 'first', 'T', prefix + 'fourth', 'F',
                 'First accept error versus the third of four consecutive errors. Logs mark retries 1, 2 and 4.'),)))
        proxy = f'{mode}/proxy-tcp/'
        decisions.append(('single', (113,), (
            (proxy + 'open', 'T', proxy + 'untrusted', 'F', 'Same immediate peer with matching versus disjoint trust.'),)))
        h2 = f'{mode}/doh2/'
        decisions.append(('single', (25,), (
            (h2 + 'empty', 'F', h2 + 'reply', 'T', 'First HTTP/2 accept sees connection end versus a request.'),)))
        decisions.append(('h2-write', (27, 28), (
            (h2 + 'reply', 'TF', h2 + 'blocked', 'TT',
             'Both response headers succeed. Only the zero stream window blocks the body until cancellation.'),)))
    return check_pairs(base, report, decisions, 'S03-LISTENER-')


def check_pairs(base, report, decisions, prefix):
    pairs = {}
    for name, indices, tests in decisions:
        for left, a, right, b, proof in tests:
            target, = [i for i, (x, y) in enumerate(zip(a, b, strict=True))
                       if x != y and '-' not in (x, y)]
            def outcome(vector):
                if name == 'source-options':
                    return 'T' in vector[:2] and vector[2:] == 'TT'
                if name in ('referral-return', 'native-refusal', 'listener-versions', 'doq-frame', 'destination', 'section-counts'):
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
            pairs[key] = dict(cases=[prefix + case.upper().replace('/', '-') for case in (left, right)],
                              operands=keys, traces=[a, b], decisions=[outcome(a), outcome(b)],
                              non_target_proof=proof)
    return pairs


def write_loop_pairs(base, matrix, streams):
    pairs = {}
    for transport in ('dot', 'proxy-tcp', 'doq', 'tcp'):
        left = f'native/{transport}/good'
        if transport == 'tcp':
            control, right, prefix = matrix, 'tcp-good', 'S03-MATRIX-'
        else:
            control, right, prefix = streams, f'configured/{transport}/good', 'S03-STREAM-'
        slot = None
        for report, case in ((streams, left), (control, right)):
            for trial in report['trials']:
                counts = trial[case]['counts']
                candidates = [k for k in counts if k.startswith('121.')]
                require(len(candidates) == 1 and slot in (None, candidates[0]),
                        'frame write instance differs')
                slot = candidates[0]
                writes, exits, entries = counts[slot]
                suffix = slot.split('.')[1]
                require(writes > 0 and exits == entries == 1
                        and counts['120.' + suffix] == [0, 1, 1]
                        and counts['122.' + suffix] == [0, writes, 1],
                        'frame write did not finish exactly once')
        require(slot in slots(base) and slot not in pairs, 'duplicate write loop')
        pairs[slot] = dict(cases=['S03-STREAM-' + left.upper().replace('/', '-'),
                                  prefix + right.upper().replace('/', '-')],
                           operands=[slot], traces=['T', 'F'], decisions=[True, False],
                           non_target_proof='First check with prefix and DNS payload versus the terminal check after all slices advance.')
    return pairs


def source_option_pairs(root, base):
    # These are the two outer is_some_and calls, distinct from the closures
    # already measured by the source-validation masking cases.
    report = json.loads((root / 'evidence/s03/egress-source-daemon-pairs-72b75e2.json').read_bytes())
    known = slots(base)
    keys = ['75.0', '79.0']
    pairs = {}
    for family, key, vector in (('ipv4', keys[0], 'T-'), ('ipv6', keys[1], 'FT')):
        cases = [f'S03-EGRESS-SOURCE-{family.upper()}-{suffix}' for suffix in ('VALID', 'UNSPECIFIED')]
        for trial in report['repetitions']:
            by_case = {row['case']: row for row in trial}
            for case, trace_vector in zip(cases, ['FF', vector], strict=True):
                for operand, state in zip(keys, trace_vector, strict=True):
                    site, slot = known[operand]
                    observed = by_case[case]['sites'][f"{site['line']}:{site['column']}"]
                    require(observed['compiled_occurrence'] == slot['compiled_occurrence']
                            and observed['function_count'] == 1
                            and (observed['true_count'], observed['false_count']) == (state == 'T', state == 'F'),
                            'source option trace differs')
        pairs[key] = dict(cases=cases, operands=keys, traces=['FF', vector], decisions=[False, True],
                          non_target_proof='Only one source family configured. The other Option is None.')
    return pairs


def ledger(root, base, matrix, streams, admission, upstreams, listeners):
    validate_trials(root, matrix, base, CASES, expected, inputs)
    validate_trials(root, streams, base, STREAMS, stream_expected, stream_inputs)
    validate_trials(root, admission, base, ADMISSION, admission_expected, admission_inputs)
    validate_trials(root, upstreams, base, UPSTREAMS, upstream_expected, upstream_inputs)
    validate_trials(root, listeners, base, LISTENERS, listener_expected, listener_inputs)
    require(upstreams['h2'] == listeners['h2'] == '4.3.0', 'S03 HTTP/2 peer differs')
    require(streams['aioquic'] == admission['aioquic'] == '1.3.0', 'S03 stream peer differs')
    reports = (matrix, streams, admission, upstreams, listeners)
    profiles = [row['profile_sha256'] for report in reports
                for trial in report['trials'] for row in trial.values()]
    require(len(profiles) == len(set(profiles)), 'S03 cross-report profile reuse')
    prior = prior_pairs(root, base)
    new = matrix_pairs(base, matrix)
    for extra in (source_option_pairs(root, base), stream_pairs(base, streams),
                  admission_pairs(base, admission), write_loop_pairs(base, matrix, streams),
                  upstream_pairs(base, upstreams), listener_pairs(base, listeners)):
        require(not new.keys() & extra.keys(), 'duplicate supplemental pair')
        new.update(extra)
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
            row['rule'] = ('masking' if int(key.split('.')[0]) in (76, 77, 78, 80, 81, 82, 83, 84, 85)
                           else 'unique-cause-compatible')
        else:
            outcomes = {value for report in reports for trial in report['trials']
                        for case in trial.values()
                        for value, n in zip('TF', case['counts'].get(key, [0, 0])[:2]) if n}
            row['matrix_gap'] = {0: 'not evaluated', 1: 'missing ' + ''.join(set('TF') - outcomes),
                                 2: 'independence or invocation unproven'}[len(outcomes)]
            row['open_obligation'] = BY_SITE[int(key.split('.')[0])]
            open_by_scope[scope] += 1
        rows.append(row)
    require(len(rows) == base['compiled_branch_records'] == sum(counts.values()) + sum(open_by_scope.values()),
            'S03 ledger does not partition the occurrence map')
    return dict(schema='technitiumdns-rs.s03-daemon-branch-ledger.v1',
                occurrence_sha256=matrix['inputs']['evidence/s03/release-occurrences-8c8778e.json'],
                review_status='pending independent review',
                gaps=dict(Counter(row['matrix_gap'] for row in rows if 'matrix_gap' in row)),
                by_rule=dict(Counter(row['rule'] for row in rows if 'pair' in row)),
                paired=dict(counts), unpaired=dict(open_by_scope), slots=rows)
