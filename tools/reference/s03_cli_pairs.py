"""CLI candidate pairs with fixed argument inputs and source-ordered loop proofs."""

from compare_policy_lists import require
from s03_cli_cases import CASES


SINGLETONS = (
    ('588.0', 'CLI-REQUEST-TIMEOUT-BOUND', ('cli', 'timeout/ready'), ('cli', 'timeout/low'),
     'The independently prescribed 1000 ms value passes the single range guard; 99 ms is rejected before startup. The 60001 ms case separately checks the upper boundary.'),
    ('601.0', 'CLI-PROXY-WAITER-PRESENCE', ('cli', 'base'), ('cli', 'proxy/missing'),
     'Only the optional proxy-waiter setting is added to the same basic DNS command. The Some arm is entered before its independently expected missing-proxy rejection. Pattern observer qualification remains pending.'),
    ('604.0', 'CLI-PROXY-WAITER-BOUND', ('cli', 'proxy/ready'), ('cli', 'proxy/bound'),
     'Both commands configure proxy TCP and one proxy waiter. Changing the per-peer slot limit from two to one changes the sole comparison and produces the prescribed rejection.'),
)


def _compounds():
    result = []
    for operands, identity, stem in (
        (('590.0', '591.0'), 'CLI-REQUIRES-BACKOFF', 'backoff'),
        (('595.0', '596.0'), 'CLI-REQUIRES-HEALTH', 'health'),
        (('597.0', '598.0'), 'CLI-REQUIRES-DOH-REUSE', 'doh-reuse'),
        (('599.0', '600.0'), 'CLI-REQUIRES-PADDING', 'padding'),
        (('605.0', '606.0'), 'CLI-CA-FORWARDING-DEPENDENCY', 'ca'),
    ):
        result.extend((
            (operands[0], identity, operands, 'and', ('cli', 'base'), ('cli', stem+'/missing'),
             ('F-', 'TT'), ('FT', 'TT'),
             'Both immutable command lines omit forwarding configuration. Adding only the feature flag or CA path changes the first condition. The skipped forwarding-absence predicate remains true by independent option presence.'),
            (operands[1], identity, operands, 'and', ('cli', stem+'/forwarding'), ('cli', stem+'/missing'),
             ('TF', 'TT'), ('TF', 'TT'),
             'Feature/CA-path presence is true in both fixed commands. Only forwarding configuration presence changes. Both conditions are evaluated once in each trial; these configuration guards make no claim about exercising the selected DNS protocol.'),
        ))
    for operands, identity, stem, middle, last in (
        (('592.0', '593.0', '594.0'), 'CLI-REQUIRES-SIEVE', 'sieve', 'forwarding', 'udp'),
        (('622.0', '623.0', '624.0'), 'CLI-STALE-PEER-REQUIREMENT', 'stale', 'udp', 'forwarding'),
    ):
        result.extend((
            (operands[0], identity, operands, 'and', ('cli', 'base'), ('cli', stem+'/missing'),
             ('F--', 'TTT'), ('FTT', 'TTT'),
             'Both commands omit the two possible peer configurations. Adding only the feature option changes eligibility; both skipped peer-absence checks are independently true, pure reads of unchanged optional arguments.'),
            (operands[1], identity, operands, 'and', ('cli', stem+'/'+middle), ('cli', stem+'/missing'),
             ('TF-', 'TTT'), ('TFT', 'TTT'),
             'The feature is present in both commands. Only the first peer configuration is added; the other peer remains absent, including when its pure presence check is skipped.'),
            (operands[2], identity, operands, 'and', ('cli', stem+'/'+last), ('cli', stem+'/missing'),
             ('TTF', 'TTT'), ('TTF', 'TTT'),
             'The feature and first peer-absence predicates are true and evaluated in both commands. Only the second possible peer configuration is added; all three operands are evaluated once.'),
        ))
    for operands, identity in ((('607.0', '608.0', '609.0'), 'CLI-NATIVE-MODE'),
                               (('660.0', '661.0', '662.0'), 'START-NATIVE-MODE')):
        result.extend((
            (operands[0], identity, operands, 'or', ('cli', 'base'), ('cli', 'native/resolver'),
             ('FFF', 'T--'), ('FFF', 'TFF'),
             'Only resolver-configuration presence changes. Both fixed commands omit authority and state options. Their skipped Some predicates are independently false, pure reads of immutable optional arguments.'),
            (operands[2], identity, operands, 'or', ('cli', 'base'), ('cli', 'native/state'),
             ('FFF', 'FFT'), ('FFF', 'FFT'),
             'Both commands omit resolver and authority options and evaluate both predicates as false. Only the state option changes; its private fixture contains independently prescribed committed generation one. All three operands are evaluated.'),
        ))
    result.append(('603.0', 'CLI-PROXY-WAITER-LISTENER', ('602.0', '603.0'), 'and',
                   ('cli', 'proxy/ready'), ('cli', 'proxy/missing'), ('TF', 'TT'), ('TF', 'TT'),
                   'Both commands supply one proxy waiter and omit proxy UDP. Proxy TCP presence is the only changing input to this two-condition listener guard; both operands are evaluated once.'))
    return tuple(result)


COMPOUNDS = _compounds()


def nested_definitions():
    native = tuple(f'{index}.0' for index in range(610, 622))
    limits = tuple(f'{index}.0' for index in range(625, 631))
    result = [
        ('610.0', 'CLI-NATIVE-LEGACY-ISOLATION', native,
         ('cli', 'udp-peer'), ('cli', 'native/legacy-peer'), ('FFT'+'F'*9, 'TFT'+'F'*9),
         'Only native-mode eligibility changes. Both immutable commands supply the same UDP peer and omit forwarding, CA, stale, source-address, ECS-cap and resolver-limit options. Every skipped legacy-option presence value is independently fixed by these argument lists.'),
        ('612.0', 'CLI-NATIVE-LEGACY-ISOLATION', native,
         ('cli', 'native/resolver'), ('cli', 'native/legacy-peer'), ('T'+'F'*11, 'TFT'+'F'*9),
         'Both commands use resolver-only native mode. Only the legacy UDP peer is added. Every other legacy option is absent in both fixed argument lists, including when its pure presence check is skipped.'),
    ]
    for index, name in ((611, 'forwarding'), (614, 'stale'), (615, 'outbound-v4'),
                        (616, 'outbound-v6'), (617, 'ecs-v4'), (618, 'ecs-v6'),
                        (619, 'active'), (620, 'waiters'), (621, 'cache')):
        completion = list('T'+'F'*11)
        completion[index-610] = 'T'
        result.append((f'{index}.0', 'CLI-NATIVE-LEGACY-ISOLATION', native,
                       ('cli', 'native/resolver'), ('cli', 'native/legacy-'+name),
                       ('T'+'F'*11, ''.join(completion)),
                       'Both commands use the same resolver-only native configuration. Only the selected legacy option is added; all other legacy options remain absent. The argument definitions independently establish every skipped presence predicate.'))
    for key, name, completion in (('626.0', 'active', 'TTFFTT'),
                                  ('627.0', 'waiters', 'TFTFTT'),
                                  ('628.0', 'cache', 'TFFTTT')):
        result.append((key, 'CLI-RESOLVER-LIMIT-DEPENDENCY', limits,
                       ('cli', 'base'), ('cli', 'limits/'+name+'-missing'), ('TFFFTT', completion),
                       'Both commands omit native configuration and both possible peers. Only the selected resolver-limit option is supplied. Other limit options stay absent; skipped peer-absence checks are independently true, pure reads of unchanged optional arguments.'))
    result.extend((
        ('629.0', 'CLI-RESOLVER-LIMIT-DEPENDENCY', limits,
         ('cli', 'limits/active-udp'), ('cli', 'limits/active-missing'), ('TTFFFT', 'TTFFTT'),
         'Both commands are non-native, supply the same active-work limit and omit other limits and forwarding. Only UDP-peer presence changes; the skipped forwarding-absence predicate remains independently true.'),
        ('630.0', 'CLI-RESOLVER-LIMIT-DEPENDENCY', limits,
         ('cli', 'limits/active-forwarding'), ('cli', 'limits/active-missing'), ('TTFFTF', 'TTFFTT'),
         'Both commands are non-native, supply the same active-work limit and omit other limits and UDP. Only forwarding-configuration presence changes. Every non-target value is fixed by the argument definitions.'),
        ('631.0', 'CLI-INGRESS-LIMIT-DEPENDENCY', ('631.0', '632.0', '633.0'),
         ('cli', 'no-listener'), ('cli', 'timeout/no-listener'), ('FFT', 'TFT'),
         'Both commands omit all DNS listeners and per-peer slots. Only the fixed request-timeout option is added. Listener absence is independently true even when its pure check is skipped.'),
        ('632.0', 'CLI-INGRESS-LIMIT-DEPENDENCY', ('631.0', '632.0', '633.0'),
         ('cli', 'no-listener'), ('cli', 'slots/no-listener'), ('FFT', 'FTT'),
         'Both commands omit all DNS listeners and the request-timeout option. Only the fixed per-peer slot option is added. Listener absence is independently true even when its pure check is skipped.'),
        ('633.0', 'CLI-INGRESS-LIMIT-DEPENDENCY', ('631.0', '632.0', '633.0'),
         ('cli', 'timeout/ready'), ('cli', 'timeout/no-listener'), ('TFF', 'TFT'),
         'Both commands supply the same 1000 ms request timeout and omit per-peer slots. Only DNS-listener presence changes. The skipped slots-presence predicate is independently false in both fixed commands.'),
    ))
    return tuple(result)


NESTED = nested_definitions()


def argument_completion(operands, case):
    definition = CASES[case]
    legacy_flags = ('--forwarding-config', '--upstream-udp', '--forwarding-ca', '--serve-stale-seconds',
                    '--outbound-v4', '--outbound-v6', '--ecs-max-v4', '--ecs-max-v6',
                    '--resolver-active', '--resolver-waiters', '--forwarder-cache-entries')
    native_flags = ('--resolver-config', '--authority-config', '--authority-state')
    listener_flags = ('--dns-listen', '--dot-listen', '--doh2-listen', '--doh3-listen', '--doq-listen',
                      '--proxy-udp-listen', '--proxy-tcp-listen')
    value_flags = {*legacy_flags, *native_flags, *listener_flags, '--dns-request-timeout-ms', '--dns-slots-per-peer'}
    tokens, options = iter(definition['options']), set()
    for flag in tokens:
        require(flag in value_flags and flag not in options, 'S03 CLI fixed-input option is unsupported or repeated')
        require(next(tokens, None) is not None, 'S03 CLI fixed-input option has no value')
        options.add(flag)
    native = bool(options & set(native_flags))
    native_values = [native, *(flag in options for flag in legacy_flags)]
    limits = [not native, '--resolver-active' in options, '--resolver-waiters' in options,
              '--forwarder-cache-entries' in options, '--upstream-udp' not in options,
              '--forwarding-config' not in options]
    listener = definition['listener'] == 'dns' or bool(options & set(listener_flags))
    ingress = ['--dns-request-timeout-ms' in options, '--dns-slots-per-peer' in options, not listener]
    values = {**dict(zip((f'{n}.0' for n in range(610, 622)), native_values, strict=True)),
              **dict(zip((f'{n}.0' for n in range(625, 631)), limits, strict=True)),
              **dict(zip(('631.0', '632.0', '633.0'), ingress, strict=True))}
    require(set(operands) <= values.keys(), 'S03 CLI completion has an unsupported input predicate')
    return ''.join('T' if values[key] else 'F' for key in operands)


def validate_completion(definition):
    _, _, operands, left, right, completions, _ = definition
    for (group, case), completion in zip((left, right), completions, strict=True):
        require(group == 'cli' and case in CASES, 'S03 CLI completion case differs')
        require(argument_completion(operands, case) == completion,
                f'S03 CLI {case} fixed-input completion differs')


def loops(known, measurements, reports):
    result = {}
    for key, identity, counts, proof in (
        ('554.0', 'CLI-ARGUMENT-ITERATION', {'base': [2, 1, 1], 'timeout/ready': [3, 1, 1]},
         'The fixed commands contain two and three value-taking options. Each option is consumed by one successful while-let evaluation; neither command contains a help/early-return option. The single false evaluation terminates the only argument loop. Compare its first successful evaluation in base with its final terminating evaluation in timeout/ready.'),
        ('669.0', 'START-SERVICE-DRAIN', {'base': [3, 1, 1], 'timeout/ready': [3, 1, 1]},
         'Both fixed commands start only admin, UDP and TCP services. The controlled SIGTERM starts shutdown and each successful exit joins one service. The sole false evaluation terminates the only root drain loop after all three joins. Compare the first join in base with the final empty-set evaluation in timeout/ready.'),
    ):
        site, occurrence = known[key]
        require(site['source_review']['decision_id'] == identity
                and site['source_review']['status'] == 'proposed critical',
                'S03 CLI loop source identity differs')
        endpoints = []
        for case, condition, case_identifier in (
            ('base', True, 'S03-CLI-BASE'),
            ('timeout/ready', False, 'S03-CLI-TIMEOUT-READY'),
        ):
            observations = []
            for trial, cases in enumerate(reports['cli']['trials']):
                digest = cases[case]['profile_sha256']
                require(measurements['profiles'][digest].get(key) == counts[case],
                        'S03 CLI loop invocation sequence is unproven')
                observations.append(dict(trial=trial, profile_sha256=digest, condition=condition,
                                         decision=condition, loop_counts=counts[case],
                                         invocation='first loop evaluation' if condition else 'final terminating evaluation'))
            endpoints.append(dict(case_id=case_identifier, observations=observations))
        result[key] = dict(rule='unique-cause-compatible', decision_id=identity,
                           compiled_occurrence=occurrence['compiled_occurrence'], branch_index=occurrence['branch_index'],
                           endpoints=endpoints, non_target_proof='Singleton while-let, with source-ordered evaluations. '
                           + proof + ' Exact per-case totals and one function entry are required in both trials. '
                           'Pattern observer qualification and independent pair review remain pending.')
    return result
