"""Independent synthetic listener rules, wire expectations and pair proposals."""

from hashlib import sha256
import json


SOURCE = 'crates/tdns-policy/src/selector.rs'
NAME = 'policy.lab.example.com'
PORT = 54053
QUIET_MS = 100
SPANS = [[97, 8, 97, 28], [97, 32, 97, 64], [103, 13, 103, 41], [103, 45, 103, 85]]
SOURCE_SPANS = {
    '030ead3948f102e51866bd174920bc0cd809bbfd12fb285d7d34063ddf360904': SPANS,
    '15729126642957231b4d0731c5fa18d2f566b5d195a55062195f0439c0b24229':
        [[98, 8, 98, 28], [98, 32, 98, 64], [104, 13, 104, 41], [104, 45, 104, 85]],
}
EXPRESSIONS = ['expected.port() != 0', 'expected.port() != actual.port()',
               'expected.ip() == actual.ip()', 'expected.scope_id() == actual.scope_id()']
COMMON_ARGV = ['--admin-listen', '127.0.0.1:0', '--dns-listen']
CASES = {
    'port-any': dict(family=4, address='127.0.0.1', port=0, scope=0, group='selected',
                     trace=[False, None, None, None]),
    'port-wrong': dict(family=4, address='127.0.0.1', port=54054, scope=0, group='fallback',
                       trace=[True, True, None, None]),
    'port-equal': dict(family=4, address='127.0.0.1', port=PORT, scope=0, group='selected',
                       trace=[True, False, None, None]),
    'ipv6-equal': dict(family=6, address='::1', port=PORT, scope=0, group='selected',
                       trace=[True, False, True, True]),
    'ipv6-ip': dict(family=6, address='::2', port=PORT, scope=0, group='fallback',
                    trace=[True, False, False, None]),
    'ipv6-scope': dict(family=6, address='::1', port=PORT, scope=1, group='fallback',
                       trace=[True, False, True, False]),
}
PAIRS = [('port-any', 'port-wrong', 0, 'port_reject'),
         ('port-equal', 'port-wrong', 1, 'port_reject'),
         ('ipv6-equal', 'ipv6-ip', 2, 'ipv6_match'),
         ('ipv6-equal', 'ipv6-scope', 3, 'ipv6_match')]
RULE = 'unique-cause-compatible candidate; source-bound completion proof requires independent review'


def condition_spans(source):
    """Keep archived spans and the documented source revision distinct."""
    digest = sha256(source).hexdigest()
    if digest not in SOURCE_SPANS:
        raise ValueError('unregistered listener condition source')
    return SOURCE_SPANS[digest]


def identifier(name):
    return 32101 + list(CASES).index(name)


def listener(name):
    return f'127.0.0.1:{PORT}' if CASES[name]['family'] == 4 else f'[::1]:{PORT}'


def endpoint(name):
    case = CASES[name]
    address = case['address']
    if case['family'] == 6:
        address = '[' + address + (f'%{case["scope"]}' if case['scope'] else '') + ']'
    return f'{address}:{case["port"]}'


def arguments(name):
    return [*COMMON_ARGV, listener(name), '--blocking-config', 'policy.json']


def policy(name):
    return dict(cache_directory='feeds', clients=['127.0.0.0/8', '::1/128'], advanced=dict(
        listeners=[dict(endpoint=endpoint(name), group='selected')],
        networks=[dict(network='127.0.0.0/8', group='fallback'), dict(network='::1/128', group='fallback')],
        groups=[dict(name=group, reporting=True, block=[NAME], response=dict(kind='nx_domain'))
                for group in ('selected', 'fallback')]))


def policy_bytes(name):
    return (json.dumps(policy(name), sort_keys=True, separators=(',', ':'))+'\n').encode()


def expected_reply(name):
    return dict(id=identifier(name), kind=16, flags=0x8100, ttl=30,
                value=f'source=advanced-blocking-app; group={CASES[name]["group"]}; domain={NAME}')


def expected_counts(name):
    return [[0, 0] if value is None else [int(value), int(not value)] for value in CASES[name]['trace']]


def logical_inputs(name, decision):
    case = CASES[name]
    if decision == 'port_reject':
        return [case['port'] != 0, case['port'] != PORT]
    if decision != 'ipv6_match' or case['family'] != 6:
        raise ValueError('listener pair has the wrong decision domain')
    return [case['address'] == '::1', case['scope'] == 0]


def pair_proposals():
    result = []
    for left, right, condition, decision in PAIRS:
        first, second = logical_inputs(left, decision), logical_inputs(right, decision)
        target = condition % 2
        if ([i for i in range(2) if first[i] != second[i]] != [target]
                or all(first) == all(second)
                or CASES[left]['trace'][condition] is None or CASES[right]['trace'][condition] is None):
            raise ValueError('listener pair does not isolate its target condition')
        result.append(dict(cases=[left, right], condition=condition, decision=decision,
                           fixed_inputs=[first, second], outcomes=[all(first), all(second)], rule=RULE))
    return result
