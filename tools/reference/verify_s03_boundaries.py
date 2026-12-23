"""Reconstruct selected S03 daemon invocations from repeated, isolated profiles."""

from collections import Counter
from hashlib import sha256
import json
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
import s03_credit_cases as credit
import s03_deadline_cases as deadlines
import s03_lease_cases as leases
import s03_edge_cases as edges
import s03_socket_cases as sockets
import s03_public_cases as public
import s03_pktinfo_cases as pktinfo
import verify_s03_matrix as matrix


DUAL_BUILD_GROUPS = {'faults', 'deadlines', 'public', 'pktinfo'}


def validate_counters(root, base, reports, census):
    profiles = sorted(row['profile_sha256'] for report in reports for trial in report['trials']
                      for row in trial.values())
    require(census['binary_sha256'] == base['binary_sha256']
            and census['map_sha256'] == matrix.sha(root / 'evidence/s03/current/map.json')
            and census['collector_sha256'] == matrix.sha(root / 'tools/decision-coverage/s03_counter_inventory.py')
            and re.fullmatch('[a-f0-9]{64}', census['llvm_profdata_sha256'])
            and type(census['profile_count']) is int
            and census['profile_count'] == len(set(profiles)) == len(profiles)
            and census['profiles_sha256'] == sha256(''.join(profiles).encode()).hexdigest(),
            'counter inventory inputs differ')
    symbols = {}
    for key, (_, slot) in matrix.slots(base).items():
        symbols.setdefault(slot['compiled_occurrence'], []).append(key)
    missing = set()
    multiplicity = Counter()
    for keys, row in zip(symbols.values(), census['records'], strict=True):
        require(keys == row['slots'], 'counter inventory symbol reassigned')
        if row['counters'] is None:
            missing.update(keys)
        else:
            cfg, count, copies = row['counters']
            require(isinstance(cfg, str) and re.fullmatch('0x[0-9a-f]{16}', cfg) and type(count) is int and count > 0
                    and type(copies) is int and copies > 0, 'invalid counter layout')
            multiplicity[copies] += 1
    # These are properties of the pinned binary. Do not silently convert an
    # absent record into a zero counter or combine unrelated instantiations.
    require(len(symbols) == 140 and len(missing) == 54 and multiplicity == {1: 100, 2: 13, 3: 2},
            'counter availability or multiplicity differs')
    entered = set()
    for report in reports:
        for trial in report['trials']:
            for row in trial.values():
                require(not missing.intersection(row['counts']), 'counterless slot received an observation')
                entered.update(key for key, counts in row['counts'].items() if counts[2] > 0)
    require(entered == matrix.slots(base).keys() - missing, 'observed symbol lacks an entry count')
    return missing


def validate(root, base, report, suite):
    require(report['binary_sha256'] == base['binary_sha256'] and report['inputs'] == suite.inputs(root),
            'S03 boundary inputs differ')
    matrix.validate_profile_counts(report, base, suite.CASES, suite.expected)


def pair(prefix, cases, operands, traces, decisions, proof):
    return dict(cases=[prefix + c.upper().replace('/', '-') for c in cases], operands=operands,
                traces=traces, decisions=decisions, non_target_proof=proof)


def validate_dual_build(root, base, report, suite):
    validate(root, base, report, suite)
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(report['ordinary_sha256'] == package['builds'][0]['daemon'], 'packaged daemon differs')
    if suite in (sockets, deadlines):
        require(report['strace'] == 'strace -- version 6.13', 'socket fault tool differs')
    for trial in report['trials']:
        for row in trial.values():
            require(same_record(row['ordinary'], row['outcome']), 'ordinary socket outcome differs')


def pktinfo_pairs(root, base, report):
    validate_dual_build(root, base, report, pktinfo)
    require(re.fullmatch('[a-f0-9]{64}', report['shim_sha256']), 'invalid D07 fixture identity')
    for trial in report['trials']:
        for name, row in trial.items():
            counts = row['counts']
            invalid = int(name == 'unspecified')
            # Only one of the two recvmsg calls returned a datagram. The
            # other returned WouldBlock before any packet info was inspected.
            require(counts['140.0'] == [0, 1, 2] and counts['142.0'] == [invalid, 1-invalid, 2]
                    and counts['143.0'] == [0, 1-invalid, 2] and counts['99.1'] == [invalid, 0, 1]
                    and counts.get('138.0') == (None if invalid else [1, 0, 1]),
                    'D07 packet information attribution differs')
    return {'142.0': pair('S03-PKTINFO-', pktinfo.CASES, ['142.0', '143.0'], ['FF', 'T-'], [False, True],
                          'One datagram. Both 127.0.0.1 and the simulated 0.0.0.0 are outside IPv4 multicast 224/4.')}


def public_pairs(root, base, report):
    validate_dual_build(root, base, report, public)
    for trial in report['trials']:
        for case in public.CASES:
            counts = trial[case]['counts']
            accepted = int(case == 'public')
            # Each datagram has exactly one answer and no other records.
            # encode_public_udp performs the initial check. Only the public
            # control reaches the second check inside encode_public.
            require(counts['12.0'] == [0, 1, 1] and counts['158.0'] == [1-accepted, 2*accepted, 1+accepted]
                    and counts['104.1'] == [accepted, 1-accepted, 1] and counts['105.1'] == [accepted, 0, 1],
                    'private RR rejection attribution differs')
    return {'158.0': pair('S03-PUBLIC-', ['public', 'aname'], ['158.0'], ['F', 'T'], [False, True],
                          'First public check on the sole answer. Only its type changes from A to ANAME.')}


def deadline_pairs(root, base, report):
    validate_dual_build(root, base, report, deadlines)
    require(report['h2'] == '4.3.0' and report['aioquic'] == '1.3.0', 'deadline peer differs')
    pairs = {}
    for proto, key, proof in (
            ('udp', '95.2', 'Second UDP connect following ECS refusal. Only the ready retry sends a plain question.'),
            ('tcp', '95.4', 'Sole TCP connect following the truncated UDP reply. Both first questions include ECS.'),
            ('handshake', '95.0', 'TCP connected in both cases. Expiry before TLS setup leaves the peer at EOF.'),
            ('tls', '59.0', 'Second DoT checkout after ECS refusal. Both consumed the complete first response.'),
            ('https', '38.1', 'Second HTTP/2 checkout after ECS refusal on the first stream.'),
            ('doq', '191.0', 'Second normalized DoQ query after ECS refusal. Only the ready retry opens stream 4.')):
        cases = [proto + '/ready', proto + '/expired']
        for trial in report['trials']:
            for expired, case in enumerate(cases):
                counts = trial[case]['counts']
                calls = 1 if proto in ('tcp', 'handshake') else 2
                require(counts[key] == [expired, calls - expired, calls], 'deadline check attribution differs')
                if proto == 'tcp':
                    require(counts['95.2'] == [0, 1, 1], 'initial UDP connect differs')
                if proto in ('handshake', 'tls', 'https'):
                    require(counts['95.4'] == [0, 1, 1], 'initial TCP connect differs')
                if proto in ('tls', 'https'):
                    require(counts['95.0'] == [0, 1, 1], 'initial TLS connect differs')
                if proto == 'doq':
                    require(counts['190.0'] == [0, 2, 2] and counts['195.0'] == [1-expired, 1, 2-expired]
                            and counts['197.1'] == [2-expired, 0, 2-expired], 'DoQ deadline retry differs')
        pairs[key] = pair('S03-DEADLINE-', cases, [key], ['F', 'T'], [False, True], proof)
    return pairs


def socket_pairs(root, base, report):
    validate_dual_build(root, base, report, sockets)
    prefix = 'S03-FAULT-'
    singles = []
    repeated = {}
    for mode in sockets.MODES:
        for transport in sockets.TCP:
            stem = f'{mode}/{transport}/'
            for site, left, right, proof in (
                    (108, 'local', 'open', 'One accepted stream. Only its local-address lookup fails.'),
                    (112, 'open', 'nodelay', 'The accepted socket and peer checks succeeded before TCP_NODELAY.'),
                    (114, 'fatal', 'temporary', 'The first accept returned EIO or EMFILE. Only EMFILE retries.')):
                singles.append(('single', (site,), ((stem + left, 'F', stem + right, 'T', proof),)))
            first, second = stem + 'hold', stem + 'release'
            selected = None
            for trial in report['trials']:
                # Two accepts. The first takes the only peer slot. Only the
                # second enters the yield block. The loop ends at the first
                # None, so select its first poll before the terminal None.
                for case, released in ((first, 0), (second, 1)):
                    counts = trial[case]['counts']
                    keys = [k for k in counts if k.startswith('110.')]
                    require(len(keys) == 1 and selected in (None, keys[0]), 'admission caller changed')
                    selected = keys[0]
                    j = selected.split('.')[1]
                    require([counts[f'{i}.{j}'] for i in range(108, 114)] == [
                        [2, 0, 1], [1, 1, 1], [released, 1, 1], [1-released, released, 1],
                        [0, 1+released, 1], [1+released, 0, 1]]
                        and counts['123.0'] == [3, 0, 3] and counts['124.0'] == [1+released, 2-released, 3],
                        'admission retry invocation differs')
            require(selected not in repeated, 'duplicate admission caller')
            repeated[selected] = pair(prefix, [first, second], [selected], ['F', 'T'], [False, True],
                                      'First completion poll after the second accept. Only the release case has a finished task.')
            singles.append(('single', (111,), ((first, 'T', second, 'F',
                            'One retry after the same initial denial. Releasing the first client frees the peer slot.'),)))
        udp = mode + '/udp/'
        singles.append(('single', (99,), ((udp + 'receive-error', 'F', udp + 'truncated', 'T',
                        'One wildcard receive error. EIO terminates and a truncated datagram is discarded.'),)))
    for transport in ('tcp', 'proxy-tcp'):
        stem = 'configured/' + transport + '/'
        singles.append(('single', (122,), ((stem + 'write', 'F', stem + 'zero', 'T',
                        'One nonempty framed write. The synthetic zero-byte return terminates the stream.'),)))
    stem = 'configured/udp/'
    singles.extend([
        ('single', (139,), ((stem + 'open', 'F', stem + 'short', 'T',
         'Successful full send versus a synthetic one-byte result for the same DNS reply.'),)),
        ('single', (145,), ((stem + 'send-error', 'F', stem + 'blocked', 'T',
         'The sole sendmsg returned EIO versus EAGAIN. Both precede any short-send comparison.'),)),
    ])
    for trial in report['trials']:
        for mode in sockets.MODES:
            for case, short, retry in [('open', [0, 1], [0, 0]), ('short', [1, 0], [0, 0]),
                                        ('blocked', [0, 0], [1, 0]), ('send-error', [0, 0], [0, 1])]:
                counts = trial[f'{mode}/udp/{case}']['counts']
                require(counts['139.0'] == [*short, 1] and counts['145.0'] == [*retry, 1],
                        'UDP send failure attribution differs')
        for case, denied in [('available', 0), ('full', 1)]:
            counts = trial[stem + case]['counts']
            require(counts['123.0'] == [128, denied, 128+denied]
                    and counts['124.0'] == [128, 0, 128+denied]
                    and counts['100.1'] == [denied, 128, 1], 'global slot boundary differs')
    repeated['123.0'] = pair(prefix, [stem + 'available', stem + 'full'], ['123.0', '124.0'],
                             ['TT', 'F-'], [True, False],
                             'The final RD=0 request uses a second peer with zero active work and a limit of 128.')
    simple = matrix.check_pairs(base, report, singles, prefix)
    require(not simple.keys() & repeated.keys() and len(simple) + len(repeated) == 47,
            'incomplete socket fault attribution')
    return {**simple, **repeated}


def credit_pairs(root, base, report):
    validate(root, base, report, credit)
    require(report['aioquic'] == '1.3.0', 'QUIC peer differs')
    pairs = {}
    for mode in sockets.MODES:
        h3, doq = mode + '/h3/', mode + '/doq/'
        for trial in report['trials']:
            for case, path in [('body', 'T'), ('empty', '-')]:
                _, vector = matrix.trace(trial, h3 + case, (34,), base)
                require(vector == path, 'empty DATA must not count as false')
            require(not any(k.startswith('32.') for k in trial[h3 + 'no-uni']['counts']),
                    'failed HTTP/3 setup reached request resolution')
        controls = [
            ('single', (29,), ((h3 + 'no-uni', 'F', h3 + 'good', 'T', 'Only the control grants setup stream credit.'),)),
            ('single', (32,), ((h3 + 'incomplete', 'F', h3 + 'good', 'T', 'One request stream per connection.'),)),
            ('single', (37,), ((h3 + 'good', 'F', h3 + 'blocked', 'T', 'Same GET, zero response credit only on timeout.'),)),
            ('doq-frame', (56, 57), ((doq + 'good', 'FF', doq + 'blocked', 'FT',
              'One correlated zero-ID answer per request. Only the blocked stream stalls the write.'),)),
        ]
        group = matrix.check_pairs(base, report, controls, 'S03-CREDIT-')
        require(not pairs.keys() & group.keys(), 'duplicate QUIC caller')
        pairs.update(group)
    return pairs


def lease_pairs(root, base, report):
    validate(root, base, report, leases)
    require(report['h2'] == '4.3.0', 'HTTP/2 peer differs')
    pairs = {}
    for proto, capacity, empty in [('tls', '64.0', '67.0'), ('https', '42.0', '45.0')]:
        stem = proto + '/'
        for trial in report['trials']:
            def counts(kind):
                return trial[stem + kind]['counts']

            # The HTTP/2 task polls immediately, then after ten seconds.
            # DoT first polls after ten seconds. Only the last poll can exit.
            initial = int(proto == 'https')
            require(counts('idle')[empty] == [1, initial, 1] and counts('renew')[empty] == [0, initial+1, 1],
                    'idle poll attribution differs')
            require(counts('full')[capacity] == [0, 16, 16] and counts('evict')[capacity] == [1, 16, 17],
                    'lease eviction attribution differs')
            age = counts('age')
            if proto == 'tls':
                require(counts('idle')['63.0'] == [0, 1, 1] and age['63.0'] == [1, 8, 9]
                        and age[capacity] == [0, 8, 9], 'DoT age attribution differs')
            else:
                require(counts('idle')['40.1'] == counts('idle')['41.1'] == [1, 0, 1]
                        and age['40.1'] == [8, 1, 9] and age['41.1'] == [8, 0, 9]
                        and age['19.1'] == age['20.1'] == [9, 0, 9] and age[capacity] == [0, 8, 8],
                        'HTTP/2 age or acceptance attribution differs')
        for key, left, right, proof in [
                (capacity, 'full', 'evict', 'Sixteenth versus seventeenth distinct view. Only the oldest connection closes.'),
                (empty, 'renew', 'idle', 'The ten-second poll sees a renewed lease versus the sole expired lease.')]:
            pairs[key] = pair('S03-LEASE-', [stem + left, stem + right], [key], ['F', 'T'], [False, True], proof)
    pairs['63.0'] = pair('S03-LEASE-', ['tls/idle', 'tls/age'], ['63.0'], ['F', 'T'], [False, True],
                         'First recycle versus ninth. The last response alone crosses sixty seconds on the same connection.')
    pairs['40.1'] = pair('S03-LEASE-', ['https/idle', 'https/age'], ['40.1', '41.1'], ['TT', 'F-'], [True, False],
                         'All nine responses correlate and have TC clear. Only the ninth crosses the age limit.')
    return pairs


def edge_pairs(root, base, report):
    validate(root, base, report, edges)
    require(report['h2'] == '4.3.0', 'HTTP/2 peer differs')
    pairs = {}
    for trial in report['trials']:
        for j, mode in enumerate(sockets.MODES):
            for variant, refused in (('available', 0), ('full', 1)):
                row = trial[f'{mode}/h2/{variant}']['counts']
                # The first sixteen requests are admitted. A task may outlive
                # its HTTP/2 stream, so the seventeenth can hit the task bound.
                require(row[f'25.{j}'] == [16+refused, 1, 1] and row[f'26.{j}'] == [refused, 16, 1]
                        and row[f'27.{j}'] == [1-refused, 0, 16], 'HTTP/2 task limit attribution differs')
            for variant, replied in (('query', 1), ('response', 0)):
                row = trial[f'{mode}/udp/{variant}']['counts']
                require(row[f'104.{j}'] == [replied, 1-replied, 1] and row[f'105.{j}'] == [replied, 0, 1],
                        'UDP missing reply must skip length')
        for variant, present in (('alpn', 1), ('none', 0)):
            row = trial['tls/' + variant]['counts']
            require(row['92.0'] == [present, 1-present, 1] and row['93.0'] == [1-present, 0, 1]
                    and row['94.0'] == [0, 1, 1], 'DoT accepted ALPN paths differ')
        for variant, stale in (('live', 0), ('stale', 1)):
            row = trial['tls/' + variant]['counts']
            require(row['60.0'] == [2, 1, 3] and row['61.0'] == [2-stale, stale, 3]
                    and row['62.0'] == [2-stale, 0, 3] and row['67.0'] == [0, 1, 1],
                    'DoT stale checkout must skip socket read')
    for j, mode in enumerate(sockets.MODES):
        key = f'26.{j}'
        pairs[key] = pair('S03-EDGE-', [f'{mode}/h2/available', f'{mode}/h2/full'], [key],
                          ['F', 'T'], [False, True],
                          'Final stream after one reset. The first 16 admissions succeed and only stream 33 is refused.')
    return pairs


def validate_ordinary(root, reports, ordinary):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(ordinary['daemon'] == package['builds'][0]['daemon']
            and ordinary['collector'] == matrix.sha(root / 'tools/decision-coverage/s03_ordinary.py')
            and set(ordinary['groups']) == reports.keys() - DUAL_BUILD_GROUPS, 'ordinary release identity or groups differ')
    for group, trials in ordinary['groups'].items():
        for observed, profiled in zip(trials, reports[group]['trials'], strict=True):
            require(same_record(observed, {k: v['outcome'] for k, v in profiled.items()}),
                    f'{group} ordinary and instrumented outcomes differ')
