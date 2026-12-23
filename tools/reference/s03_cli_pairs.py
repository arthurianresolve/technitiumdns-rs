"""CLI candidate pairs with fixed argument inputs and source-ordered loop proofs."""

from compare_policy_lists import require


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

