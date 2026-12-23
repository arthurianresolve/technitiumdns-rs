"""Reconstruct shared decision pairs at their actual compiled occurrences."""

from collections import Counter

from compare_policy_lists import require
from s03_linked_counters import selected
from s03_cli_pairs import (
    SINGLETONS as CLI_SINGLETONS, COMPOUNDS as CLI_COMPOUNDS, NESTED,
    loops as cli_loop_pairs, validate_completion as validate_cli_completion,
)
from s03_boolean import compile_formula, evaluate
from s03_invocation_pairs import derive as homogeneous_pairs
from s03_listener_pairs import derive as listener_pairs
from s03_correlation_pair import derive as correlation_pair
from s03_ecs_options import pair as ecs_absence_pair
from s03_ede_pairs import pair as ede_length_pair
from s03_stimuli import expected as matrix_expected, question
from s03_extra_stimuli import expected as extra_expected, query as extra_query
from s03_deadline_cases import QUERY as deadline_query, expected as deadline_expected, inputs as deadline_inputs
from verify_s03_matrix import sha, slots


# Each selected guard is a singleton outside a loop in its containing
# function. Its sole entry and evaluation are checked separately in both
# trials. Helpers called by the guard retain their own source obligations.
SINGLETONS = (
    ('47.0', 'BACKEND-EDNS-BUDGET', ('matrix', 'native-tls'), ('matrix', 'native-good'),
     'The precomputed plain-fallback flag selects split versus full EDNS budget. Its producing expression remains separate.'),
    ('224.0', 'FORWARD-SHARING-ELIGIBILITY', ('http-upstream', 'h1/maximum-body'), ('matrix', 'peer-v4'),
     'The conservative query-eligibility helper rejects the large-response question and admits the ordinary A question; its internal decisions remain separate.'),
    ('260.0', 'FORWARD-SHARED-REFRESH-FAILURE', ('matrix', 'peer-v4'), ('http-upstream', 'h2/status'),
     'A complete A answer establishes a refresh; the independently rejected upstream HTTP status does not.'),
    ('283.1', 'FORWARD-WORKER-DEADLINE-RESET', ('http-upstream', 'h1/maximum-body'), ('matrix', 'peer-v4'),
     'The nonsharing question uses caller-owned work; the eligible A question uses a detached shared worker.'),
    ('297.1', 'FORWARD-CLIENT-ECS-RENDERING', ('matrix', 'peer-v4'), ('deadlines', 'udp/ready'),
     'The first client has no ECS; the refusal/retry control retains its original client ECS for reply rendering.'),
    ('302.1', 'FORWARD-REPLY-CACHEABLE', ('matrix', 'peer-large'), ('matrix', 'peer-v4'),
     'The multi-answer reply has no admitted simple-cache TTL; the one-record A reply has one.'),
    ('317.1', 'FORWARD-UDP-TCP-FALLBACK', ('deadlines', 'tcp/ready'), ('matrix', 'peer-v4'),
     'Both UDP replies fully decode and reach the Some arm. The deadline fixture sets TC in a complete one-question packet; the ordinary A reply has TC clear. The enclosing Some/None pattern remains separate.'),
    ('326.0', 'FORWARD-IO-TIMEOUT', ('http-upstream', 'h2/status'), ('deadlines', 'udp/expired'),
     'An invalid HTTP response produces a non-timeout I/O error; the expired UDP operation produces a timeout error.'),
    ('329.0', 'WIRE-DECODE-WORK', ('matrix', 'plain'), ('http', 'h2/get-minimum'),
     'The ordinary packet passes bounded decode work; the minimum HTTP-carried packet violates its declared DNS layout.'),
    ('330.0', 'WIRE-DECODE-TRAILING', ('matrix', 'plain'), ('http', 'h2/get-maximum'),
     'The ordinary packet is consumed exactly; the maximum HTTP body leaves trailing DNS bytes.'),
    ('331.0', 'WIRE-DECODE-ECS-WIRE', ('matrix', 'plain'), ('deadlines', 'handshake/expired'),
     'The ordinary decoded query has no OPT; the handshake-deadline query carries EDNS.'),
    ('343.0', 'WIRE-ECS-CAP-PRESENCE', ('matrix', 'peer-v4'), ('deadlines', 'udp/ready'),
     'Only the ECS refusal/retry client supplies a subnet for source-prefix capping.'),
    ('383.0', 'WIRE-EDNS-CLIENT-PRESENCE', ('matrix', 'native-a'), ('deadlines', 'udp/expired'),
     'The native A client has no EDNS; the expired ECS client negotiated an OPT container.'),
    ('490.0', 'WIRE-DECODE-MINIMUM-SIZE', ('matrix', 'plain'), ('http', 'h2/get-minimum'),
     'The ordinary DNS section counts fit the payload; the minimum HTTP-carried packet declares sections that cannot fit.'),
    ('499.0', 'WIRE-EXTENDED-RESPONSE-CODE', ('matrix', 'plain'), ('deadlines', 'handshake/expired'),
     'Merge OPT response-code bits only for the decoded EDNS query; the ordinary query has no OPT.'),
    ('500.0', 'DNS-UDP-UPSTREAM-PRESENCE', ('matrix', 'plain'), ('matrix', 'out-peer'),
     'Optional default UDP upstream is absent versus configured. The guard checks only its presence.'),
    ('508.0', 'DNS-PROXY-TRUST-CONSISTENCY', ('matrix', 'plain'), ('proxy', 'rule/none'),
     'Ordinary DNS has no PROXY endpoint or rules; a PROXY endpoint without rules violates the consistency comparison.'),
    ('509.0', 'DNS-CLASSIC-LISTENER', ('matrix', 'proxy'), ('matrix', 'plain'),
     'PROXY-only versus ordinary DNS ingress changes the optional classic listener.'),
    ('510.0', 'DNS-PROXY-TRUST-ACTIVATION', ('matrix', 'plain'), ('matrix', 'proxy'),
     'Ordinary DNS has no PROXY rules; the trusted PROXY case installs its configured rule set.'),
    ('511.0', 'DNS-PROXY-UDP-ACTIVATION', ('faults', 'native/proxy-tcp/open'), ('matrix', 'proxy'),
     'Both cases install PROXY trust; only the datagram case has a configured PROXY UDP endpoint.'),
    ('512.0', 'DNS-PROXY-TCP-ACTIVATION', ('matrix', 'proxy'), ('faults', 'native/proxy-tcp/open'),
     'Both cases install PROXY trust; only the stream case has a configured PROXY TCP endpoint.'),
    ('513.0', 'DNS-DOT-LISTENER', ('matrix', 'doh2-good'), ('matrix', 'dot-good'),
     'Both cases configure a TLS identity. Only the DoT case activates its optional DoT listener.'),
    ('514.0', 'DNS-DOH2-LISTENER', ('matrix', 'dot-good'), ('matrix', 'doh2-good'),
     'Both cases configure a TLS identity. Only the HTTP/2 case activates its optional HTTP/2 listener.'),
    ('542.0', 'FWD-TLS-BOOTSTRAP-PRESENCE', ('matrix', 'fwd-tls'), ('dot-live', 'idle'),
     'The numeric TLS endpoint has no explicit bootstrap suffix; the named DoT liveness route supplies one.'),
    ('663.0', 'START-NATIVE-RESOLVER', ('matrix', 'plain'), ('matrix', 'native-good'),
     'The native case supplies a resolver configuration path; the ordinary case has none.'),
    ('667.0', 'START-NATIVE-AUTHORITY', ('matrix', 'plain'), ('matrix', 'native-good'),
     'The computed native-mode flag controls authority lifecycle setup. Its producing expression remains a separate obligation.'),
    ('668.0', 'START-DISPATCHER-MODE', ('matrix', 'plain'), ('matrix', 'native-good'),
     'Native setup produces an authority handle; ordinary setup leaves it absent and selects the configured dispatcher.'),

)

SINGLETONS += CLI_SINGLETONS


COMPOUNDS = (
    ('1.0', 'ENGINE-PACKET-ADMISSION', ('1.0', '2.0'), 'or',
     ('matrix', 'peer-v4'), ('matrix', 'tcp-ignore'), ('FF', 'T-'), ('FF', 'TF'),
     'Both fixed packets have no SIG or TSIG records. The response-direction control changes only the first predicate; signature detection is a pure read of decoded records.'),
    ('1.1', 'ENGINE-PACKET-ADMISSION', ('1.1', '2.1'), 'or',
     ('matrix', 'native-a'), ('edges', 'native/udp/response'), ('FF', 'T-'), ('FF', 'TF'),
     'Both native packets are unsigned. The QR response control skips signature detection; the fixed packet contains no message signature.'),
    ('43.0', 'BACKEND-PLAIN-FALLBACK-POLICY', ('43.0', '44.0', '45.0', '46.0'), 'and',
     ('matrix', 'native-tls'), ('matrix', 'native-good'), ('F---', 'TTTT'), ('FTTT', 'TTTT'),
     'Both native route fixtures disable validation and ECS and use the same default peer budget above two seconds. These immutable configuration values remain fixed when TLS replaces UDP.'),
    ('288.1', 'FORWARD-REPLY-CORRELATION', ('288.1', '289.1'), 'or',
     ('matrix', 'peer-v4'), ('upstreams', 'tls/wrong'), ('FF', 'T-'), ('FF', 'TF'),
     'Both controlled replies have TC clear. The TLS wrong-ID reply changes correlation; the skipped truncation predicate is a pure read of its independently fixed header.'),
    ('289.1', 'FORWARD-REPLY-CORRELATION', ('288.1', '289.1'), 'or',
     ('matrix', 'peer-v4'), ('upstreams', 'tls/truncated'), ('FF', 'FT'), ('FF', 'FT'),
     'Both complete replies match their original questions and IDs. Only the controlled TLS response sets TC; both operands are evaluated.'),
    ('296.1', 'FORWARD-REPLY-CACHE-ELIGIBILITY', ('295.1', '296.1'), 'and',
     ('http-upstream', 'h1/maximum-body'), ('matrix', 'peer-v4'), ('TF', 'TT'), ('TF', 'TT'),
     'Both exchanges use the peer cache rather than route-cache-only work. The query eligibility result changes and both operands are evaluated.'),
    ('313.1', 'FORWARD-UDP-TRUNCATED-HEADER', ('312.1', '313.1', '314.1'), 'and',
     ('matrix', 'peer-v4'), ('deadlines', 'tcp/ready'), ('TF-', 'TTT'), ('TFT', 'TTT'),
     'Both controlled UDP responses contain a complete standard-query header with opcode zero. Only the TC bit differs. The skipped opcode comparison is a pure read of the independently fixed header.'),
    ('431.0', 'WIRE-POSITIVE-CACHE-RESPONSE', tuple(f'{i}.0' for i in range(426, 435)), 'or',
     ('matrix', 'peer-v4'), ('sections', 'authority'), ('FFFFFFFFF', 'FFFFFT---'), ('FFFFFFFFF', 'FFFFFTFFF'),
     'Both replies have the same valid flags, one question and one A answer, with no additional section. The authority fixture adds 32 NS records; all three skipped remaining comparisons remain false.'),
    ('433.0', 'WIRE-POSITIVE-CACHE-RESPONSE', tuple(f'{i}.0' for i in range(426, 435)), 'or',
     ('matrix', 'peer-v4'), ('matrix', 'peer-large'), ('FFFFFFFFF', 'FFFFFFFT-'), ('FFFFFFFFF', 'FFFFFFFTF'),
     'Both fixed responses are correlated unsigned NOERROR, with TC and AD clear, no authority/additional records and exactly one question. Only answer count fails; the skipped question-count comparison remains false.'),
    ('440.0', 'WIRE-POSITIVE-CACHE-IDENTITY', tuple(f'{i}.0' for i in range(436, 442)), 'or',
     ('public', 'public'), ('public', 'aname'), ('FFFFFF', 'FFFFT-'), ('FFFFFF', 'FFFFTF'),
     'The independently defined public responses differ only in RR type. Both retain the same IN A question, answer owner/class and TTL 60. The skipped zero-TTL check is therefore false.'),
    ('506.0', 'DNS-PROXY-LISTENER-PRESENCE', ('506.0', '507.0'), 'or',
     ('matrix', 'plain'), ('matrix', 'proxy'), ('FF', 'T-'), ('FF', 'TF'),
     'Neither fixed argument list configures PROXY TCP. Only the PROXY UDP option is present in the proxy case; optional endpoint presence is immutable during validation.'),
    ('507.0', 'DNS-PROXY-LISTENER-PRESENCE', ('506.0', '507.0'), 'or',
     ('matrix', 'plain'), ('faults', 'native/proxy-tcp/open'), ('FF', 'FT'), ('FF', 'FT'),
     'Neither case configures PROXY UDP. The stream fixture adds PROXY TCP; both optional-presence predicates are evaluated.'),
    ('608.0', 'CLI-NATIVE-MODE', ('607.0', '608.0', '609.0'), 'or',
     ('matrix', 'plain'), ('matrix', 'native-off'), ('FFF', 'FT-'), ('FFF', 'FTF'),
     'Neither argument list supplies a resolver path or authority-state path. Native-off supplies only the authority manifest among these three options; the skipped state-path predicate stays false.'),
    ('661.0', 'START-NATIVE-MODE', ('660.0', '661.0', '662.0'), 'or',
     ('matrix', 'plain'), ('matrix', 'native-off'), ('FFF', 'FT-'), ('FFF', 'FTF'),
     'The parsed runtime configurations have no resolver or authority-state path. The native-off authority manifest changes the second predicate; these optional configuration fields are immutable.'),
    ('522.0', 'DNS-NATIVE-CLIENT-ADMISSION', ('522.0', '523.0'), 'and',
     ('matrix', 'cut-deny'), ('matrix', 'native-good'), ('F-', 'TT'), ('FT', 'TT'),
     'Cut-deny has no blocking-client restriction, so the skipped is_none_or result is true. Native-good has an explicit matching blocking prefix and observes true. Both membership checks read fixed networks and the captured client address.'),
    ('11.0', 'ENGINE-BLOCKING-PRESENCE', ('10.0', '11.0'), 'or',
     ('matrix', 'peer-v4'), ('extra', 'allow'), ('FF', 'FT'), ('FF', 'FT'),
     'Both ordinary-dispatcher cases evaluate classic blocking presence as false. Only the advanced-policy presence changes; both operands are evaluated once in each trial.'),
    ('11.1', 'ENGINE-BLOCKING-PRESENCE', ('10.1', '11.1'), 'or',
     ('admission', 'native/udp/one'), ('matrix', 'native-off'), ('FF', 'FT'), ('FF', 'FT'),
     'Both native-dispatcher cases evaluate classic blocking presence as false. The authority-only fixture installs the empty advanced-policy group; the admission fixture has no blocking policy. Both operands are evaluated once in each trial.'),
    ('15.0', 'ENGINE-CNAME-ELIGIBILITY', ('15.0', '16.0', '17.0'), 'and',
     ('matrix', 'peer-v4'), ('extra', 'allow'), ('F--', 'TTT'), ('FTT', 'TTT'),
     'Both fixtures send the identical ordinary A query and independently prescribe the same complete, correlated, unsigned A response with no SIG or TSIG. Only the computed CNAME-policy eligibility changes. The skipped correlation and unsigned predicates are pure reads of these fixed query/response bytes and remain true.'),
    ('293.1', 'FORWARD-ECS-REFUSED-RETRY', ('293.1', '294.1'), 'and',
     ('deadlines', 'tcp/ready'), ('deadlines', 'udp/expired'), ('F-', 'TT'), ('FT', 'TT'),
     'Both independently specified first upstream queries carry the same canonical ECS option. The peer validates complete bytes before recording udp/ecs and tcp/ecs. TCP fallback preserves ECS and yields NOERROR; delayed UDP yields REFUSED. The immutable upstream_ecs_request local is Some in this sole outer-loop evaluation on both sides, so its skipped is_some result stays true.'),
)

COMPOUNDS += CLI_COMPOUNDS


def constructor_pairs(known, measurements, reports):
    keys = ('50.0', '53.0', '72.0')
    identities = ('BACKEND-RETRY-BUDGET', 'BACKEND-PROVIDER-ECS-POLICY', 'BACKEND-TLS-CONFIG')
    require(len({known[key][1]['compiled_occurrence'] for key in keys}) == 1
            and all(known[key][0]['source_review']['decision_id'] == identity
                    and known[key][0]['source_review']['status'] == 'proposed critical'
                    for key, identity in zip(keys, identities, strict=True)),
            'S03 constructor compiled or source identity differs')
    expected = {'native-tls': ([0, 1, 1], [1, 0, 1], [1, 0, 1]),
                'native-good': ([1, 1, 2], [1, 1, 2], [0, 2, 2])}
    for trial in reports['matrix']['trials']:
        for case, triples in expected.items():
            counts = measurements['profiles'][trial[case]['profile_sha256']]
            require(all(counts.get(key) == triple for key, triple in zip(keys, triples, strict=True)),
                    'S03 constructor invocation order is unproven')
    # These synchronous fixtures disable validation and ECS. Backend::build
    # therefore calls make only for normal, then (UDP only) plain fallback.
    # No unchecked or ECS-refusal constructor can contribute an invocation.
    definitions = (
        ('50.0', 'native-tls', False, 'sole normal constructor',
         'native-good', True, 'second constructor: plain fallback'),
        ('53.0', 'native-good', False, 'second constructor: plain fallback',
         'native-tls', True, 'sole normal constructor'),
        ('72.0', 'native-good', False, 'first constructor: normal client',
         'native-tls', True, 'sole normal constructor'),
    )
    result = {}
    for key, left, a, left_call, right, b, right_call in definitions:
        endpoints = []
        for case, condition, invocation in ((left, a, left_call), (right, b, right_call)):
            observations = [dict(trial=n, profile_sha256=trial[case]['profile_sha256'], invocation=invocation,
                                 condition=condition, decision=condition)
                            for n, trial in enumerate(reports['matrix']['trials'])]
            endpoints.append(dict(case_id=case_id('matrix', case), observations=observations))
        site, occurrence = known[key]
        result[key] = dict(rule='unique-cause-compatible', decision_id=site['source_review']['decision_id'],
                           compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                           endpoints=endpoints, non_target_proof='Singleton guard. Both fixed route fixtures disable '
                           'validation and ECS. TLS constructs only normal make(false,false,true); UDP constructs '
                           'normal followed by plain make(false,true,false). The three independently measured guards '
                           'confirm one versus two entries and the source-ordered plain/ECS/TLS outcomes. No asynchronous '
                           'request executes during these synchronous constructors.')
    return result


def case_id(group, case):
    prefix = {'http-upstream': 'UPHTTP', 'deadlines': 'DEADLINE', 'faults': 'FAULT',
              'upstreams': 'UPSTREAM', 'edges': 'EDGE'}.get(group, group.upper())
    return 'S03-' + prefix + '-' + case.upper().replace('/', '-')


def decision_trace(completion, operator):
    require(operator in ('and', 'or') and completion and set(completion) <= set('TF'),
            'S03 shared compound completion differs')
    continuing = 'T' if operator == 'and' else 'F'
    active, trace = True, ''
    for value in completion:
        trace += value if active else '-'
        active = active and value == continuing
    outcome = all(value == 'T' for value in completion) if operator == 'and' else 'T' in completion
    return trace, outcome


def compound_pair(known, measurements, reports, definition):
    key, decision_id, operands, operator, left, right, traces, completions, proof = definition
    require(key in operands and len(operands) == len(set(operands)) and left != right and proof.strip(),
            'S03 shared compound target or endpoints differ')
    position = operands.index(key)
    require(all(len(value) == len(operands) for value in (*traces, *completions))
            and {value[position] for value in traces} == {'T', 'F'}
            and all(a == b for i, (a, b) in enumerate(zip(*completions, strict=True)) if i != position),
            'S03 shared compound evaluated target or fixed non-target differs')
    sites = [known[operand] for operand in operands]
    require(all(site['source_review']['decision_id'] == decision_id
                and site['source_review']['status'] == 'proposed critical' for site, _ in sites)
            and len({occurrence['compiled_occurrence'] for _, occurrence in sites}) == 1,
            'S03 shared compound source or compiled identity differs')
    outcomes, endpoints = [], []
    for (group, case), trace, completion in zip((left, right), traces, completions, strict=True):
        actual_trace, outcome = decision_trace(completion, operator)
        require(actual_trace == trace, 'S03 shared compound short-circuit trace differs')
        observations = []
        for trial, cases in enumerate(reports[group]['trials']):
            digest = cases[case]['profile_sha256']
            counts = measurements['profiles'][digest]
            for operand, state in zip(operands, trace, strict=True):
                require(counts.get(operand) == {'F': [0, 1, 1], 'T': [1, 0, 1], '-': [0, 0, 1]}[state],
                        'S03 shared compound requires isolated evaluated or skipped operands')
            observations.append(dict(trial=trial, profile_sha256=digest, invocation='sole function entry',
                                     states=trace, logical_completion=completion, decision=outcome))
        endpoints.append(dict(case_id=case_id(group, case), observations=observations))
        outcomes.append(outcome)
    require(len(set(outcomes)) == 2, 'S03 shared compound decision did not change')
    _, occurrence = known[key]
    return dict(rule='unique-cause-compatible', decision_id=decision_id,
                compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                operands=list(operands), endpoints=endpoints, non_target_proof=proof)


def nested_pair(known, measurements, reports, source, crosswalk, definition):
    key, identity, operands, left, right, completions, proof = definition
    require(key in operands and left != right and proof.strip() and len(completions) == 2
            and all(isinstance(value, str) and len(value) == len(operands) and set(value) <= {'T', 'F'}
                    for value in completions), 'S03 nested target, endpoints or completion differs')
    position = operands.index(key)
    require({value[position] for value in completions} == {'T', 'F'}
            and all(a == b for index, (a, b) in enumerate(zip(*completions, strict=True)) if index != position),
            'S03 nested completion changes a non-target or not the target')
    require(all(known[operand][0]['source_review']['decision_id'] == identity
                and known[operand][0]['source_review']['status'] == 'proposed critical' for operand in operands),
            'S03 nested source classification differs')
    source_fact, formula = compile_formula(source, crosswalk, known, operands)
    outcomes, endpoints = [], []
    for (group, case), completion in zip((left, right), completions, strict=True):
        trace, outcome = evaluate(formula, completion)
        require(trace[position] in ('T', 'F'), 'S03 nested target was skipped')
        observations = []
        for trial, cases in enumerate(reports[group]['trials']):
            digest = cases[case]['profile_sha256']
            counts = measurements['profiles'][digest]
            for operand, state in zip(operands, trace, strict=True):
                require(counts.get(operand) == {'T': [1, 0, 1], 'F': [0, 1, 1], '-': [0, 0, 1]}[state],
                        'S03 nested source trace requires isolated evaluated or skipped operands')
            observations.append(dict(trial=trial, profile_sha256=digest, invocation='sole function entry',
                                     states=trace, logical_completion=completion, decision=outcome))
        endpoints.append(dict(case_id=case_id(group, case), observations=observations))
        outcomes.append(outcome)
    require(len(set(outcomes)) == 2, 'S03 nested decision did not change')
    occurrence = known[key][1]
    return dict(rule='unique-cause-compatible', decision_id=identity, operands=list(operands),
                compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                source_fact=source_fact, source_formula=formula, endpoints=endpoints, non_target_proof=proof)


def validate_ecs_retry_completion(root, report):
    require(report['inputs'] == deadline_inputs(root) and len(report['trials']) == 2,
            'S03 ECS retry completion capture inputs or trials changed')
    require(deadline_query[10:12] == b'\0\1'
            and deadline_query.endswith(bytes.fromhex('00002904d000000000000b0008000700011800c00002')),
            'S03 ECS retry completion lacks its independently fixed canonical ECS query')
    for case, requests in (('tcp/ready', ['udp/ecs', 'tcp/ecs']), ('udp/expired', ['udp/ecs'])):
        wanted = deadline_expected(case)
        require(wanted['requests'] == requests
                and all(trial[case]['outcome'] == wanted for trial in report['trials']),
                'S03 ECS retry completion packet or peer work differs')


def derive(root, shared, measurements, reports, source, crosswalk):
    known, pairs = slots(shared), {}
    validate_ecs_retry_completion(root, reports['deadlines'])
    # The skipped predicates in the CNAME eligibility pair are pure reads of
    # these independently prescribed, byte-identical unsigned exchanges.
    plain, policy = matrix_expected('peer-v4'), extra_expected('allow')
    require(question('peer-v4') == extra_query('allow') and plain[1] == policy[0]
            and all(trial['peer-v4']['outcome'] == plain for trial in reports['matrix']['trials'])
            and all(trial['allow']['outcome'] == policy for trial in reports['extra']['trials']),
            'S03 CNAME fixed packet completion is unproven')
    for key, decision_id, left, right, reason in SINGLETONS:
        require(key not in pairs and left != right, 'S03 shared singleton reused slot or case')
        site, occurrence = known[key]
        require(site['source_review']['decision_id'] == decision_id
                and site['source_review']['status'] == 'proposed critical',
                'S03 shared singleton source identity differs')
        observations = []
        for (group, case), triple in ((left, [0, 1, 1]), (right, [1, 0, 1])):
            endpoints = []
            for trial, cases in enumerate(reports[group]['trials']):
                digest = cases[case]['profile_sha256']
                require(measurements['profiles'][digest].get(key) == triple,
                        'S03 shared singleton requires one entry and one evaluation')
                endpoints.append(dict(trial=trial, profile_sha256=digest, invocation='sole function entry',
                                      condition=bool(triple[0]), decision=bool(triple[0])))
            observations.append(dict(case_id=case_id(group, case), observations=endpoints))
        pairs[key] = dict(rule='unique-cause-compatible', decision_id=decision_id,
                          compiled_occurrence=occurrence['compiled_occurrence'],
                          branch_index=occurrence['branch_index'], endpoints=observations,
                          non_target_proof='This decision has one condition. ' + reason)
    for definition in COMPOUNDS:
        key = definition[0]
        require(key not in pairs, 'S03 shared compound slot credited twice')
        pairs[key] = compound_pair(known, measurements, reports, definition)
    for definition in NESTED:
        key = definition[0]
        require(key not in pairs, 'S03 nested slot credited twice')
        validate_cli_completion(definition)
        pairs[key] = nested_pair(known, measurements, reports, source, crosswalk, definition)
    constructors = constructor_pairs(known, measurements, reports)
    require(not pairs.keys() & constructors.keys(), 'S03 constructor slot credited twice')
    pairs.update(constructors)
    loops = cli_loop_pairs(known, measurements, reports)
    require(not pairs.keys() & loops.keys(), 'S03 CLI loop slot credited twice')
    pairs.update(loops)
    homogeneous = homogeneous_pairs(root, source, crosswalk, known, measurements, reports, case_id)
    require(not pairs.keys() & homogeneous.keys(), 'S03 homogeneous slot credited twice')
    pairs.update(homogeneous)
    listeners = listener_pairs(root, source, crosswalk, known, measurements, reports, case_id)
    require(not pairs.keys() & listeners.keys(), 'S03 listener loop slot credited twice')
    pairs.update(listeners)
    correlation = correlation_pair(root, source, crosswalk, known, measurements, reports, case_id)
    require(not pairs.keys() & correlation.keys(), 'S03 correlation call slot credited twice')
    pairs.update(correlation)
    ecs = ecs_absence_pair(root, source, crosswalk, known, measurements, reports, case_id)
    require(not pairs.keys() & ecs.keys(), 'S03 ECS absence slot credited twice')
    pairs.update(ecs)
    ede = ede_length_pair(root, shared, source, crosswalk, measurements, reports)
    require(not pairs.keys() & ede.keys(), 'S03 EDE length slot credited twice')
    pairs.update(ede)
    missing = {key for ref, keys in selected(shared).items()
               if measurements['records'][ref] is None for key in keys}
    rows, totals = {}, Counter()
    for key, (site, occurrence) in known.items():
        trials = []
        if key not in missing:
            for trial in range(2):
                values = (measurements['profiles'][row['profile_sha256']].get(key, [0, 0, 0])
                          for report in reports.values() for row in report['trials'][trial].values())
                trials.append(list(map(sum, zip(*values, strict=True))))
            if key in pairs:
                status = 'candidate pair'
            elif not all(row[0] + row[1] for row in trials):
                status = 'not evaluated'
            elif not all(row[0] for row in trials):
                status = 'missing true'
            elif not all(row[1] for row in trials):
                status = 'missing false'
            else:
                status = 'both outcomes without a pair'
        else:
            require(key not in pairs, 'S03 shared counterless singleton credited')
            status = 'no linked counter'
        row = dict(decision_id=site['source_review']['decision_id'], scopes=site['source_review']['scopes'],
                   path=site['path'], line=site['line'], column=site['column'],
                   compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                   status=status, trials=trials or None)
        if key in pairs:
            row['pair'] = pairs[key]
        rows[key] = row
        totals[status] += 1
    require(len(pairs) == totals['candidate pair'] and sum(totals.values()) == len(known),
            'S03 shared pair partition differs')
    return dict(schema='technitiumdns-rs.s03-shared-pairs.v1', review_status='pending independent review',
                release_denominator=None, release_coverage_percent=None,
                inputs={p: sha(root / p) for p in ('tools/reference/s03_shared_pairs.py',
                                                  'tools/reference/s03_boolean.py',
                                                  'tools/reference/s03_invocation_pairs.py',
                                                  'tools/reference/s03_listener_pairs.py',
                                                  'tools/reference/s03_correlation_pair.py',
                                                  'tools/reference/s03_ecs_options.py',
                                                  'tools/reference/s03_ede_pairs.py',
                                                  'tools/reference/s03_candidate_sources.py',
                                                  'evidence/s03/current/ede-options.json',
                                                  'tools/reference/s03_option_patterns.py',
                                                  'tools/reference/s03_cli_pairs.py',
                                                  'tools/reference/s03_cli_cases.py',
                                                  'tools/reference/s03_stimuli.py',
                                                  'tools/reference/s03_extra_stimuli.py',
                                                  'tools/reference/s03_deadline_cases.py',
                                                  'tools/decision-coverage/s03_deadlines.py',
                                                  'evidence/s03/current/shared-measurements.json',
                                                  'evidence/s03/current/map.json',
                                                  'evidence/s03/current/source-syntax.json',
                                                  'evidence/s03/current/option-patterns.json',
                                                  'evidence/s03/current/source-crosswalk.json')},
                totals=dict(totals), slots=rows)
