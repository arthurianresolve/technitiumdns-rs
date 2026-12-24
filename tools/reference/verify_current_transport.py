"""Re-derive each credited slot from the current release and its own profiles."""

from collections import Counter
import json
from pathlib import Path
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_source import objects, validate_runtime_source
import s03_extra_stimuli as supplement
import s03_doq_stimuli as doq
import verify_s03_matrix as matrix
from s03_scope_audit import validate_audit
from s03_linked_counters import validate_linked
from s03_link_diagnostics import validate as validate_link_diagnostics
from s03_slice_patterns import validate as validate_slice_patterns
from s03_transport_review import review as review_extensions
from s03_shared_review import validate as validate_shared_inventory
from s03_shared_measurements import SUPPLEMENTS, validate as validate_shared_measurements
from s03_cli_review import validate as validate_cli
from s03_ecs_options import validate as validate_ecs_options
from s03_ecs_pattern_observer import validate as validate_ecs_pattern_observer
from s03_ecs_construction import validate as validate_ecs_construction
from s03_edns_coherence import validate as validate_edns_coherence
from s03_ede_observer import validate as validate_ede_observer
from s03_candidate_sources import validate_shared_candidate_sources
from s03_shared_pairs import derive as derive_shared_pairs
from s03_release_inventory import validate as validate_release_inventory
from s03_source_syntax import validate as validate_source_syntax
from s03_source_crosswalk import (
    MAPS as SOURCE_MAPS, validate as validate_source_crosswalk,
)
from verify_s03_boundaries import (
    DUAL_BUILD_GROUPS, credit_pairs, deadline_pairs, edge_pairs, lease_pairs, pktinfo_pairs, public_pairs, socket_pairs,
    validate_counters, validate_ordinary,
)


ROOT = Path(__file__).resolve().parents[2]
GROUPS = ('matrix', 'streams', 'admission', 'upstreams', 'listeners', 'sections', 'pressure', 'cold',
          'credit', 'leases', 'faults', 'edges', 'deadlines', 'public', 'pktinfo', 'doq', 'extra')
SHA = matrix.sha
MASKING = {76, 77, 78, 80, 81, 82, 83, 84, 85}


def validate_map(root, base):
    directory = root / 'tools/decision-coverage'
    original = root / 'evidence/s03/release-occurrences-8c8778e.json'
    require(base['baseline_sha256'] == SHA(original) and base['collector_sha256'] == SHA(directory / 's03_remap.py'),
            'S03 map inputs changed')
    commit = base['commit']
    require(re.fullmatch('[a-f0-9]{40}', commit), 'invalid S03 commit')
    snapshot = objects(root, commit)
    require(snapshot['crates'] == base['crate_tree'] and base['lock_sha256'] == SHA(root / 'Cargo.lock'),
            'S03 release sources or lockfile changed. Reopen current coverage.')
    validate_runtime_source({'schema': 1, 'objects': snapshot}, root, commit)
    old = json.loads(original.read_bytes())['sites']
    sites = base['sites']
    require(len(sites) == 204 and len(old) == 185, 'S03 inventory changed')
    unique, slots, active, folded = set(), set(), set(), set()
    for i, site in enumerate(sites):
        key = site['path'], site['line'], site['column']
        require(key not in unique and site['occurrences'] and site['line'] > 0 and site['column'] > 0,
                'S03 duplicate or empty site')
        unique.add(key)
        line = (root / site['path']).read_text().splitlines()[site['line'] - 1]
        require(line.strip() == site['source_line'], 'S03 source differs')
        if i < len(old):
            require(all(old[i][k] == site[k] for k in ('path', 'column', 'source_line', 'scopes')),
                    'S03 historical site identifier reassigned')
        else:
            require(site['scopes'] == ['S03-EGRESS'], 'S03 DoQ owner differs')
        instances = site['occurrences']
        require(site['branch_records'] == len(instances) + int('folded' in site), 'S03 file records differ')
        for instance in instances:
            slot = instance['compiled_occurrence'], instance['branch_index']
            require(slot not in slots and slot[0].startswith('_R') and slot[1] >= 0
                    and (instance['end_line'], instance['end_column']) > key[1:], 'S03 invalid compiled slot')
            active.add(slot[0])
            slots.add(slot)
        if 'folded' in site:
            row = site['folded']
            folded.add(row['symbol'])
            require(row['llvm_show'] == 'Folded - Ignored' and row['symbol'].startswith('_R')
                    and all(same_record(row['branch'], [*key[1:], o['end_line'], o['end_column'], 0, 0, 0, 0, 4])
                            for o in instances), 'S03 folded branch differs')
    require(not active & folded and len(slots) == base['compiled_branch_records'] == 390
            and sum(s['branch_records'] for s in sites) == base['file_branch_records'] == 489,
            'S03 file reconciliation incomplete')


def validate_reports(root, base, reports):
    directory = root / 'tools/decision-coverage'
    expected_map = SHA(root / 'evidence/s03/current/map.json')
    profiles = set()
    for group, report in zip(GROUPS, reports, strict=True):
        require(report['map_sha256'] == expected_map, 'S03 different map')
        first, second = report['trials']
        require(first.keys() == second.keys(), f'S03 {group} trial case set changed')
        for case, row in first.items():
            require(same_record(row['counts'], second[case]['counts']),
                    f'S03 {group}/{case} repeated branch or invocation counts differ')
        for trial in report['trials']:
            for row in trial.values():
                require(row['profile_sha256'] not in profiles, 'S03 profile reused across groups')
                profiles.add(row['profile_sha256'])
    require(len(profiles) == 746, 'S03 incomplete profile inventory')
    for report, cases, expected, inputs in zip(reports[:5],
            (matrix.CASES, matrix.STREAMS, matrix.ADMISSION, matrix.UPSTREAMS, matrix.LISTENERS),
            (matrix.expected, matrix.stream_expected, matrix.admission_expected, matrix.upstream_expected, matrix.listener_expected),
            (matrix.inputs, matrix.stream_inputs, matrix.admission_inputs, matrix.upstream_inputs, matrix.listener_inputs),
            strict=True):
        require(report['binary_sha256'] == base['binary_sha256']
                and report['collector_sha256'] == SHA(directory / 's03_recapture.py'), 'S03 binary or capture differs')
        matrix.validate_trials(root, report, base, cases, expected, inputs)
    require(reports[1]['aioquic'] == reports[2]['aioquic'] == '1.3.0'
            and reports[3]['h2'] == reports[4]['h2'] == '4.3.0', 'S03 peer identity differs')
    quic, extra = reports[-2:]
    require(quic['binary_sha256'] == base['binary_sha256'] and quic['aioquic'] == '1.3.0'
            and re.fullmatch('[a-f0-9]{64}', quic['certificate_sha256'])
            and quic['collector_sha256'] == SHA(directory / 's03_doq_cases.py')
            and quic['stimuli_sha256'] == SHA(root / 'tools/reference/s03_doq_stimuli.py'), 'DoQ capture inputs changed')
    matrix.validate_profile_counts(quic, base, doq.CASES, doq.expected)
    require(extra['collector_sha256'] == SHA(directory / 's03_supplement.py')
            and extra['stimuli_sha256'] == SHA(root / 'tools/reference/s03_extra_stimuli.py'), 'S03 supplement changed')
    matrix.validate_profile_counts(extra, base, supplement.CASES, supplement.expected)


def destination_pair(root, base, report, callsites):
    directory = root / 'tools/decision-coverage'
    require(callsites['collector_sha256'] == SHA(directory / 's03_current_destination.py')
            and callsites['extractor_sha256'] == SHA(directory / 's03_udp_d01_callsite.py'),
            'S03 destination attribution inputs changed')
    symbol, = base['sites'][136]['occurrences']
    for row, (n, case) in zip(callsites['observations'], [(n, c) for n in range(2) for c in ('plain', 'wild')], strict=True):
        trial = report['trials'][n][case]
        yes, no = (2, 0) if case == 'wild' else (0, 2)
        require(row['trial'] == n and case == row['case'] and row['profile_sha256'] == trial['profile_sha256']
                and same_record(row['calls'], [dict(line=30, column=17, count=1), dict(line=163, column=23, count=1)])
                and same_record(row['site'], dict(compiled_occurrence=symbol['compiled_occurrence'],
                                                  function_count=2, true_count=yes, false_count=no))
                and trial['counts']['136.0'] == [yes, no, 2], 'S03 Destination::new attribution differs')
    return {'136.0': dict(cases=['S03-MATRIX-PLAIN', 'S03-MATRIX-WILD'], operands=['136.0'],
                          traces=['F', 'T'], decisions=[False, True],
                          non_target_proof='Each of the two ingress call sites ran once with the same bind mode.')}


def extra_pairs(base, report):
    pairs = {}

    def add(indices, left, a, right, b, decide, proof):
        target, = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y and '-' not in (x, y)]
        outcomes = [decide(a), decide(b)]
        require(outcomes[0] != outcomes[1], 'S03 supplemental decision unchanged')
        for trial in report['trials']:
            for case, vector in ((left, a), (right, b)):
                for index, value in zip(indices, vector, strict=True):
                    counts = trial[case]['counts'][f'{index}.0']
                    expected = [int(value == 'T'), int(value == 'F'), 1]
                    if index == 201 and case == 'doq-twice':
                        # The first option sets the flag. Only the second can be rejected.
                        expected = [1, 1, 1]
                    require(counts == expected, f'{case} site {index} trace differs')
        keys = [f'{index}.0' for index in indices]
        require(len({base['sites'][i]['occurrences'][0]['compiled_occurrence'] for i in indices}) == 1
                and keys[target] not in pairs, 'S03 mixed or duplicate supplemental decision')
        pairs[keys[target]] = dict(cases=['S03-EXTRA-' + c.upper() for c in (left, right)],
                                   operands=keys, traces=[a, b], decisions=outcomes, non_target_proof=proof)

    def both(v):
        return v == 'TT'

    def either(v):
        return 'T' in v

    def admission(v):
        return v[0] == 'T' or v[1:] == 'TT'

    def ipv6(v):
        return 'T' in v[:3] or v[3:5] == 'TT' or v[-1] == 'T'

    add((0, 1), 'allow', 'TT', 'deny', 'F-', both, 'The same resolver is configured for both client lists.')
    add((0, 1), 'allow', 'TT', 'allow-off', 'TF', both, 'Explicit allow remains set.')
    add((8, 9), 'default', 'FF', 'rd0', 'T-', either, 'Both loopback requests are admitted.')
    add((8, 9), 'allow', 'FF', 'deny', 'FT', either, 'RD stays set.')
    add((165, 166), 'default', 'TT', 'default-off', 'F-', both, 'No policy file in either run.')
    add((165, 166), 'default', 'TT', 'allow', 'TF', both, 'Same upstream resolver.')
    add((167, 168, 169), 'allow', 'T--', 'deny', 'FF-', admission, 'Explicit policy disables the default for both loopback clients.')
    add((167, 168, 169), 'default', 'FTT', 'default-off', 'FF-', admission, 'Same empty client list and loopback source.')
    add((167, 168, 169), 'default', 'FTT', 'nonloopback', 'FTF', admission, 'Same default, no policy, only source IP changes.')
    for i in (2, 10):
        add((i,), 'default', 'F', 'any', 'T', either, 'Same UDP question except for QTYPE.')
    add((11,), 'allow', 'F', 'allow-off', 'T', either, 'Resolver disabled for the same allowed client.')
    add((170,), 'default', 'T', 'default-off', 'F', either, 'Only upstream availability changes.')
    add((201,), 'doq-on', 'T', 'doq-twice', 'F', either, 'First flag accepted, duplicate rejected by usage guard.')
    add((202, 203), 'default-off', 'F-', 'doq-missing', 'TT', both, 'No forwarding file in either invocation.')
    add((202, 203), 'doq-on', 'TF', 'doq-missing', 'TT', both, 'DoQ reuse requested in both invocations.')
    for family, vector in (('ipv4', 'T-'), ('ipv6', 'FT')):
        add((75, 79), family + '-valid', 'FF', family + '-unspecified', vector, either,
            'Only one family configured. The other option stays absent.')
    for case, vector in [('unspecified', 'T--'), ('multicast', 'FT-'), ('broadcast', 'FFT')]:
        add((76, 77, 78), 'ipv4-valid', 'FFF', 'ipv4-' + case, vector, either,
            'Single IPv4 rejection predicate, later operands masked by OR.')
    for case, vector in [('unspecified', 'T-----'), ('multicast', 'FT----'), ('mapped', 'FFT---'),
                         ('linklocal-zero', 'FFFTT-'), ('port', 'FFFF-T')]:
        add(tuple(range(80, 86)), 'ipv6-valid', 'FFFF-F', 'ipv6-' + case, vector, ipv6,
            'Single IPv6 rejection term. Both endpoints have zero scope. Short-circuited operands remain masked.')
    add(tuple(range(80, 86)), 'ipv6-linklocal-scoped', 'FFFTFF', 'ipv6-linklocal-zero', 'FFFTT-', ipv6,
        'Only the link-local scope changes. Both ports are zero.')
    return pairs


def doq_pairs(base, report):
    controls = (
        ('single', (186,), (('fresh/valid', 'F', 'pool/valid', 'T', 'One query, same trust and route, reuse disabled versus enabled.'),)),
        ('single', (187,), (('pool/prefix', 'T', 'pool/reset', 'F', 'Incomplete frame versus stream reset on the same transport.'),)),
        ('single', (197,), (('pool/valid', 'T', 'pool/prefix', 'F', 'Complete length prefix versus one byte.'),)),
        ('doq-frame', (198, 199, 200), (
            ('pool/valid', 'FFF', 'pool/length', 'T--', 'Only the declared length differs. Payload and ID are identical.'),
            ('pool/valid', 'FFF', 'pool/short', 'FT-', 'Both lengths match the actual payload and both IDs are zero.'),
            ('pool/valid', 'FFF', 'pool/id', 'FFT', 'Only the DNS ID changes.'))),
    )
    pairs = matrix.check_pairs(base, report, controls, 'S03-DOQ-')
    for trial in report['trials']:
        for variant in doq.VARIANTS:
            for index in (187, 197, 198, 199, 200):
                key = f'{index}.1'
                require(trial['pool/' + variant]['counts'].get(key) == trial['fresh/' + variant]['counts'].get(key),
                        'DoQ fresh and pooled frame outcomes differ')
        # A fresh process has an empty pool. On the first checkout both
        # lookups must miss and the close-reason check must be skipped.
        for case, counts in [('pool/valid', ([0, 1, 1], [0, 1, 1], [0, 0, 1])),
                             ('pool/hit', ([1, 1, 2], [1, 1, 2], [1, 0, 2])),
                             ('pool/reopen', ([1, 1, 2], [1, 1, 2], [0, 1, 2]))]:
            for key, expected in zip(('192.0', '195.0', '196.0'), counts, strict=True):
                require(trial[case]['counts'][key] == expected, 'DoQ checkout attribution differs')
    pairs['192.0'] = dict(cases=['S03-DOQ-POOL-VALID', 'S03-DOQ-POOL-HIT'], operands=['192.0'],
                        traces=['F', 'T'], decisions=[False, True],
                        non_target_proof='Cold slot versus second query on the same authenticated connection.')
    pairs['196.0'] = dict(cases=['S03-DOQ-POOL-HIT', 'S03-DOQ-POOL-REOPEN'], operands=['195.0', '196.0'],
                        traces=['TT', 'TF'], decisions=[True, False],
                        non_target_proof='Both second checkouts found a connection. Only one peer closed after its first reply.')
    return pairs


def check_views(root, base, record):
    require(record['case'] == 'S05-FORWARD-005' and record['daemon_sha256'] == base['binary_sha256']
            and record['reference_sha256'] == SHA(root / 'evidence/s05/resolver-doq-views-reference.json')
            and record['aioquic'] == '1.3.0', 'DoQ view evidence identity differs')
    for run, reuse in zip(record['runs'], (False, True, True, False), strict=True):
        expected = [[0], [0], [1], [0], [], [1], []] if reuse else [[0], [1], [2], [3], [], [4], []]
        require(same_record(run, dict(reuse=reuse, matching_client_replies=7, connections=2 if reuse else 5,
                                      peer_connections_by_step=expected)), 'DoQ view partition changed')


def section_pairs(root, base, report):
    require(report['binary_sha256'] == base['binary_sha256']
            and report['collector_sha256'] == SHA(root / 'tools/decision-coverage/s03_udp_sections.py'),
            'UDP section capture changed')
    # The 512-byte client receives its original question. A truncated EDNS reply
    # advertises the daemon limit and has no EDE. Only the diagnostic-only case
    # retains the A answer after stripping the option.
    question = '076578616d706c6504746573740000010001'
    answer = 'c00c000100010000003c0004c0000235'
    opt = '00002904d0000000000000'
    replies = {
        'small': '530181800001000100000000' + question + answer,
        'authority': '530183800001000000000000' + question,
        'answers': '530183800001000000000001' + question + opt,
        'diagnostic': '530183800001000000000001' + question + opt,
        'diagnostic-only': '530183800001000100000001' + question + answer + opt,
    }

    def expected(case):
        return dict(reply=replies[case], peer_requests=1, answers=32 if case in ('answers', 'diagnostic') else 1,
                    authorities=32 if case == 'authority' else 0, ede=case.startswith('diagnostic'))

    matrix.validate_profile_counts(report, base, replies, expected)
    for trial in report['trials']:
        small, authority = trial['small']['counts'], trial['authority']['counts']
        # All other encodes have four equal section counts. The only mismatch
        # on the capped retry is the authority count. Neither packet has OPT
        # or additional records, so the fourth condition would be false.
        require([small[f'{i}.0'] for i in range(147, 151)] == [[0, 5, 5]] * 4
                and [authority[f'{i}.0'] for i in range(147, 151)] == [
                    [0, 7, 7], [0, 7, 7], [1, 6, 7], [0, 6, 7]]
                and small['153.0'] == [1, 0, 1] and authority['153.0'] == [0, 1, 1],
                'UDP authority loss or short circuit differs')
        # After EDE removal the recursive retry cannot find another EDE.
        # When only the option caused overflow, the retry fits immediately.
        for case, fits, diagnostic, cloned, glue in (
                ('answers', [0, 1], [0, 1], [0, 0], [0, 1]),
                ('diagnostic', [0, 2], [1, 1], [1, 0], [0, 1]),
                ('diagnostic-only', [1, 1], [1, 0], [1, 0], [0, 0])):
            counts = trial[case]['counts']
            calls = sum(fits)
            require([counts[f'{i}.0'] for i in range(153, 157)]
                    == [[*pair, calls] for pair in (fits, diagnostic, cloned, glue)],
                    'UDP diagnostic retry attribution differs')
    return {
        '149.0': dict(cases=['S03-SECTIONS-SMALL', 'S03-SECTIONS-AUTHORITY'],
                      operands=['147.0', '148.0', '149.0', '150.0'], traces=['FFFF', 'FFT-'],
                      decisions=[False, True],
                      non_target_proof='One question and one answer fit. Both packets have zero additional records and no OPT.'),
        '154.0': dict(cases=['S03-SECTIONS-ANSWERS', 'S03-SECTIONS-DIAGNOSTIC'], operands=['154.0'],
                      traces=['F', 'T'], decisions=[False, True],
                      non_target_proof='First capped attempt with identical 32 answers and 512-byte client limit. Only the second response carries EDE.'),
    }


def pressure_pairs(root, base, pressure, cold):
    package = json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes())
    require(pressure['peer_sha256'] == package['builds'][0]['daemon'], 'DoQ peer binary differs')
    original = json.loads((root / 'evidence/s03/doq-cache-default-b83dc4c.json').read_bytes())
    for name in ('doq_cache_trials', 'doq_stream_cases'):
        path = f'tools/decision-coverage/{name}.py'
        require(original['driver_sha256'][path] == SHA(root / path), 'DoQ pressure driver changed')
    for report, collector in ((pressure, 's03_doq_pressure.py'), (cold, 's03_doq_cold.py')):
        require(report['binary_sha256'] == base['binary_sha256']
                and report['collector_sha256'] == SHA(root / 'tools/decision-coverage' / collector),
                'DoQ pressure build or collector differs')
    cases = ('doq-single', 'doq-capacity', 'doq-expiry', 'stream-prewrite', 'stream-postwrite')
    matrix.validate_profile_counts(pressure, base, cases, original['observations']['cases'].__getitem__)
    matrix.validate_profile_counts(cold, base, ('stream-cold',),
                                   lambda _: dict(accepted=1, peer_streams=0, rcode=2))
    for trial, control in zip(pressure['trials'], cold['trials'], strict=True):
        # The pool starts empty. Distinct namespace keys miss for all 17
        # views. Only the seventeenth cold insert can evict an existing slot.
        for case, calls, evictions in [('doq-single', 1, 0), ('doq-capacity', 17, 1), ('doq-expiry', 2, 0)]:
            row = trial[case]
            require(row['outcome']['matched_reply_and_peer_counts'] == [[1, 1]] * calls
                    and row['counts']['192.0'] == [0, calls, calls]
                    and row['counts']['193.0'] == [evictions, calls - evictions, calls],
                    'DoQ capacity or expiry attribution differs')
        # Both questions wait for stream credit on the first connection.
        # Only the reused acquisition is permitted to open a replacement.
        before = trial['stream-prewrite']
        require(control['stream-cold']['counts']['194.0'] == [0, 1, 1]
                and before['counts']['194.0'] == [1, 1, 2]
                and before['counts']['195.0'] == [2, 1, 3] and before['counts']['196.0'] == [1, 1, 3]
                and before['outcome']['peer_queries'] == [[1, 1]] and before['outcome']['rcodes'] == [2, 0]
                and trial['stream-postwrite']['counts']['194.0'] == [0, 0, 1],
                'DoQ stream retry attribution differs')
    return {
        '193.0': dict(cases=['S03-PRESSURE-DOQ-SINGLE', 'S03-PRESSURE-DOQ-CAPACITY'], operands=['193.0'],
                      traces=['F', 'T'], decisions=[False, True],
                      non_target_proof='Empty pool versus seventeenth distinct view with 16 unexpired slots.'),
        '194.0': dict(cases=['S03-COLD-STREAM-COLD', 'S03-PRESSURE-STREAM-PREWRITE'], operands=['194.0'],
                      traces=['F', 'T'], decisions=[False, True],
                      non_target_proof='Sole fresh checkout versus the second blocked caller. Only its DNS question reached the replacement.'),
    }


# These groups name the evidence needed next. They do not waive conditions
# or assert that an unobserved branch is impossible in a release.
REVIEW = {
    'dispatcher or input invariant': {
        4, 5, 6, 7, 12, 14, 17, 54, 56, 71, 72, 86, 105, 113, 120, 125,
        146, 147, 151, 152, 155, 185, 188, 189, 190,
    },
    'dependent operand': {23, 27, 60, 61, 92, 96, 104, 106, 195},
    'protocol or socket behavior': {31, 34, 48, 49, 93, 94, 122},
    'task or pool lifetime': {30, 44, 46, 66, 127, 128, 129},
}


def obligation(index):
    if index == 61:
        return 'Checkout at 12s versus 16s changes liveness. The expired entry skips the socket read, which cannot be inferred.'
    if index in (92, 93, 94):
        return 'Negotiated dot and absent ALPN both pass. An unoffered selection would have to survive TLS before this decision can reject it.'
    if index in (104, 105):
        return 'A QR=1 packet suppresses the reply and skips the length test. No reply has no length. The encoder emits at least a DNS header.'
    if index == 34:
        return 'GET with data reaches the predicate. Empty DATA ends the h3 read loop before the predicate. Review whether an empty chunk can be returned.'
    if index in (31, 48):
        return 'QuicListener disables migration. Review whether an established peer can change IP under the pinned Quinn configuration.'
    if index in (44, 66):
        return 'The dispatcher owns the pool until shutdown. Review whether its last owner can drop while the reaper is still scheduled.'
    if index == 49:
        return 'Quinn grants 16 bidirectional streams. Establish whether a seventeenth can arrive before the biased completion poll reclaims a task.'
    if index == 122:
        return 'The TLS and Quinn writers must report Ok(0) for nonempty slices. A zero-byte TCP writev result does not establish this wrapper behavior.'
    if index == 147:
        return 'The negotiated minimum is 512 bytes. Review whether a validated single DNS question can exceed the remaining question budget.'
    if index == 155:
        return 'The EDE check succeeded. The cloned answer retains that same EDNS value. Review false-path reachability.'
    if index == 185:
        return 'The QUIC route constructs QUIC trust. Establish whether a different variant can reach this caller.'
    if index in (188, 189, 190):
        return 'The daemon encodes a bounded question and clears the ID. Direct API probes use a different executable.'
    if index == 195:
        return 'An empty slot has no connection whose close reason can be held fixed. Review the short-circuit constraint.'
    return matrix.BY_SITE[index]


def validate_pair_observations(pairs, reports):
    # Collector group names are plural in a few cases. Keep published case
    # IDs stable and reject aliases after normalizing paths and case.
    prefixes = {'streams': 'stream', 'upstreams': 'upstream', 'listeners': 'listener',
                'faults': 'fault', 'leases': 'lease', 'edges': 'edge', 'deadlines': 'deadline'}
    cases = {}
    for group, report in zip(GROUPS, reports, strict=True):
        first, second = report['trials']
        for case in first:
            label = f"S03-{prefixes.get(group, group)}-{case}".upper().replace('/', '-')
            require(label not in cases, 'S03 ambiguous case ID')
            cases[label] = first[case]['counts'], second[case]['counts']

    for target, pair in pairs.items():
        left, right = pair['cases']
        a, b = pair['traces']
        operands = pair['operands']
        require(left != right and left in cases and right in cases, 'S03 unresolved pair cases')
        require(target in operands and len(operands) == len(set(operands)) == len(a) == len(b)
                and set(a + b) <= set('TF-') and pair['non_target_proof'].strip(),
                'S03 incomplete pair vector')
        position = operands.index(target)
        require({a[position], b[position]} == {'F', 'T'}
                and all(type(value) is bool for value in pair['decisions'])
                and len(pair['decisions']) == 2 and len(set(pair['decisions'])) == 2,
                'S03 target and decision must both change')
        if int(target.split('.')[0]) not in MASKING:
            require(all(i == position or x == y or '-' in (x, y)
                        for i, (x, y) in enumerate(zip(a, b, strict=True))),
                    'S03 evaluated non-target changed')
        # Suite-specific proofs identify the invocation. This cross-check
        # only tests whether each trace is possible under both raw totals.
        for label, trace in ((left, a), (right, b)):
            for counts in cases[label]:
                for key, state in zip(operands, trace, strict=True):
                    require(key in counts, 'S03 pair operand missing from profile')
                    yes, no, calls = counts[key]
                    observed = {'T': yes, 'F': no, '-': calls - yes - no}
                    require(calls > 0 and observed[state] > 0, 'S03 trace contradicts profile')


def _ledger_from_validated_map(root, base, reports, destination, census):
    validate_reports(root, base, reports)
    missing = validate_counters(root, base, reports, census)
    (main, streams, admission, upstreams, listeners, sections, pressure, cold,
     credit, leases, faults, edges, deadlines, public, pktinfo, quic, extra) = reports
    pairs = {}
    controls = (
        ('listener-versions', (133, 134), (
            ('dot-good', 'FF', 'dot-hybrid', 'FT', 'DoT fixed, only hybrid policy changes.'),)),
        ('single', (135,), (
            ('dot-good', 'T', 'dot-hybrid', 'F', 'Same TLS 1.2 peer under both policies.'),)),
        ('single', (138,), (
            ('plain', 'F', 'wild', 'T', 'Same destination and reply, concrete versus wildcard binding.'),)),
    )
    for group in (matrix.matrix_pairs(base, main), matrix.stream_pairs(base, streams),
                  matrix.admission_pairs(base, admission), matrix.upstream_pairs(base, upstreams),
                  matrix.listener_pairs(base, listeners), matrix.write_loop_pairs(base, main, streams),
                  matrix.check_pairs(base, main, controls, 'S03-MATRIX-'), extra_pairs(base, extra), doq_pairs(base, quic),
                  section_pairs(root, base, sections), pressure_pairs(root, base, pressure, cold),
                  credit_pairs(root, base, credit), lease_pairs(root, base, leases), socket_pairs(root, base, faults),
                  edge_pairs(root, base, edges), deadline_pairs(root, base, deadlines),
                  public_pairs(root, base, public), pktinfo_pairs(root, base, pktinfo),
                  destination_pair(root, base, main, destination)):
        require(not pairs.keys() & group.keys(), 'duplicate S03 slot credit')
        pairs.update(group)
    known = matrix.slots(base)
    require(not missing.intersection(pairs), "S03 counterless slot credited")
    require(pairs.keys() <= known.keys(), 'S03 orphaned pair')
    validate_pair_observations(pairs, reports)
    paired, unpaired, rules, gaps = Counter(), Counter(), Counter(), Counter()
    rows = []
    reviews = Counter()
    for key, (site, slot) in known.items():
        index = int(key.split('.')[0])
        scope = 'S03-TLS-POLICY' if 'S03-TLS-POLICY' in site['scopes'] else site['scopes'][0]
        row = dict(slot=key, owner=scope, path=site['path'], line=site['line'], column=site['column'],
                   branch_index=slot['branch_index'])
        if key in pairs:
            row['rule'] = 'masking' if index in MASKING else 'unique-cause-compatible'
            row['pair'] = pairs[key]
            rules[row['rule']] += 1
            paired[scope] += 1
        elif key in missing:
            gap = 'no profile counter'
            # Give reviewers the other instantiations at this span, without
            # assigning a profile or carrying a pair across symbols.
            alternatives = [f'{index}.{j}' for j in range(len(site['occurrences']))
                            if f'{index}.{j}' not in missing]
            row.update(matrix_gap=gap, per_trial=None, review_needed='instrumentation',
                       other_measured_slots_at_span=alternatives,
                       open_obligation='The linked ELF has a coverage map but no profile record for this symbol. Review code generation and caller identity before assigning a disposition.')
            gaps[gap] += 1
            unpaired[scope] += 1
        else:
            # All per-case triples matched in both trials. Count each case once.
            # The collector omits a slot only when all three counters are zero.
            triples = (case['counts'].get(key, [0, 0, 0]) for report in reports
                       for case in report['trials'][0].values())
            yes, no, entries = map(sum, zip(*triples, strict=True))
            if not (yes or no):
                gap = 'not evaluated'
                row['function_entered'] = bool(entries)
            elif yes and no:
                gap = 'independence or invocation unproven'
            else:
                gap = 'missing F' if yes else 'missing T'
            review, = [name for name, sites in REVIEW.items() if index in sites]
            row.update(matrix_gap=gap, review_needed=review,
                       per_trial=dict(true=yes, false=no, function_entries=entries),
                       open_obligation=obligation(index))
            gaps[gap] += 1
            unpaired[scope] += 1
        if 'review_needed' in row:
            reviews[row['review_needed']] += 1
        rows.append(row)
    require(sum(reviews.values()) == sum(unpaired.values()), 'incomplete S03 review queue')
    require(len(rows) == base['compiled_branch_records'] == sum(paired.values()) + sum(unpaired.values()),
            'S03 ledger partition differs')
    return dict(schema='technitiumdns-rs.s03-daemon-branch-ledger.v3', review_status='pending independent review',
                occurrence_sha256=main['map_sha256'], release_coverage_percent=None, release_denominator=None,
                by_rule=dict(rules), paired=dict(paired), unpaired=dict(unpaired), gaps=dict(gaps), review_needed=dict(reviews), slots=rows)


def derive(root):
    folder = root / 'evidence/s03/current'

    def read(name):
        return json.loads((folder / f'{name}.json').read_bytes())

    base = read('map')
    # Span checks must use the exact source layout recorded by the map.
    validate_map(root, base)
    audit = read('scopes')
    validate_audit(root, base, audit)
    check_views(root, base, read('doq-views'))
    reports = {name: read(name) for name in GROUPS}
    validate_ordinary(root, reports, read('ordinary'))
    census = read('counters')
    validate_slice_patterns(root, base, read('slice-patterns'))
    linked = read('linked')
    validate_linked(base, census, linked)
    transport = read('transport-extensions')
    shared = read('shared-inventory')
    validate_shared_inventory(root, base, audit, transport, linked, shared)
    result = _ledger_from_validated_map(root, base, list(reports.values()), read('destination'), census)
    extension = review_extensions(
        root, base, audit, transport, reports, linked,
        http=read('http'), proxy=read('proxy'), http_upstream=read('http-upstream'),
        bind=read('bind'), dot_live=read('dot-live'), proxy_fields=read('proxy-fields'),
    )
    require(same_record(extension, read('transport-review')), 'S03 supplementary transport review differs')
    validate_cli(root, base, transport, linked, read('cli'))
    validate_ecs_options(root, base, transport, linked, shared, read('ecs-options'))
    shared_reports = {**reports, **{name: read(name) for name in SUPPLEMENTS}}
    measurements = read('shared-measurements')
    validate_shared_measurements(root, base, shared, transport, shared_reports, measurements)
    release = read('release-inventory')
    validate_release_inventory(root, base, audit, [base, transport, shared], linked, release)
    validate_link_diagnostics(root, base, read('link-diagnostics'))
    source = read('source-syntax')
    validate_source_syntax(root, base, release, source)
    validate_ecs_construction(root, source, read('ecs-construction'))
    crosswalk = read('source-crosswalk')
    validate_source_crosswalk(root, source, release, {name: read(name) for name in SOURCE_MAPS}, crosswalk)
    validate_ede_observer(root, base, shared, source, crosswalk, read('ede-options'))
    validate_edns_coherence(root, source, shared, crosswalk, read('edns-coherence'))
    validate_ecs_pattern_observer(root, base, shared, source, crosswalk, read('ecs-pattern-hardware'))
    require(same_record(derive_shared_pairs(root, shared, measurements, shared_reports, source, crosswalk), read('shared-pairs')),
            'S03 shared condition-pair review differs')
    validate_shared_candidate_sources(source, shared, crosswalk, read('shared-pairs'), root=root)
    return result


def verify_current_transport(root):
    folder = root / 'evidence/s03/current'
    paths = sorted(folder.glob('*.json'))
    expected = {*GROUPS, 'map', 'destination', 'ledger', 'doq-views', 'counters', 'ordinary', 'scopes', 'linked',
                'transport-extensions', 'transport-review', 'http', 'proxy', 'http-upstream', 'bind', 'dot-live',
                'proxy-fields', 'shared-inventory', 'shared-measurements', 'shared-pairs', 'release-inventory',
                'source-syntax', 'source-crosswalk', 'cli', 'option-patterns', 'link-diagnostics', 'slice-patterns',
                'ecs-options', 'ecs-pattern-hardware', 'ecs-construction', 'ede-options', 'edns-coherence'}
    require({p.stem for p in paths} == expected, 'unexpected current S03 files')
    verify_group(root, paths, '2c127fb576d374226652d6d8682ce13129d2ae49471c83202eabdd196993795c', 'S03 refreshed release')
    require(same_record(derive(root), json.loads((folder / 'ledger.json').read_bytes())), 'S03 current ledger differs')


if __name__ == '__main__':
    verify_current_transport(ROOT)
