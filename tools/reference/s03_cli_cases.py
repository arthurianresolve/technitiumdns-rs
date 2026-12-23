"""Independent synthetic configuration inputs and process expectations."""

from verify_s03_matrix import sha


FORWARDING = {
    'networkGroupMap': {'127.0.0.1/32': 'one'},
    'forwarders': [{'name': 'peer', 'forwarderProtocol': 'Udp',
                    'forwarderAddresses': ['127.0.0.1:54054'], 'dnssecValidation': False}],
    'groups': [{'name': 'one', 'forwardings': [{'domains': ['example.test'], 'forwarders': ['peer']}]}],
}
RESOLVER = {'views': [{'clients': '127.0.0.1/32', 'default': {
    'mode': 'udp', 'address': '127.0.0.1:54054', 'validate': False}}]}
AUTHORITY = {'generation': 1, 'zones': []}
FWD = ('--forwarding-config', '@forwarding')
UDP = ('--upstream-udp', '127.0.0.1:54054')
PROXY = ('--proxy-tcp-listen', '127.0.0.1:0', '--proxy-trust', '127.0.0.1')


def case(options=(), error=None, listener='dns', exit_code=2, seed_state=False):
    return dict(options=list(options), error=error, listener=listener, exit_code=exit_code, seed_state=seed_state)


CASES = {
    'base': case(),
    'forwarding': case(FWD),
    'udp-peer': case(UDP),
    'native/resolver': case(('--resolver-config', '@resolver')),
    'native/authority': case(('--authority-config', '@authority')),
    'native/state': case(('--authority-state', '@state'), seed_state=True),
    'native/empty-state': case(('--authority-state', '@state'), 'authority state has no committed generation', exit_code=1),
    'native/legacy-peer': case(('--resolver-config', '@resolver', *UDP),
                               'native resolver/authority configuration cannot use legacy resolver flags'),
}

for name, flag, error in (
    ('backoff', '--forwarder-question-backoff', '--forwarder-question-backoff requires --forwarding-config'),
    ('health', '--forwarder-health', '--forwarder-health requires --forwarding-config'),
    ('doh-reuse', '--forwarder-doh-reuse', '--forwarder-doh-reuse requires --forwarding-config'),
    ('padding', '--forwarder-edns-padding', '--forwarder-edns-padding requires --forwarding-config'),
):
    CASES[name + '/missing'] = case((flag,), error)
    CASES[name + '/forwarding'] = case((flag, *FWD))

CASES.update({
    'ca/missing': case(('--forwarding-ca', '@ca'), '--forwarding-ca requires --forwarding-config'),
    'ca/forwarding': case(('--forwarding-ca', '@ca', *FWD)),
    'sieve/missing': case(('--forwarder-cache-sieve',), '--forwarder-cache-sieve requires an explicit resolver peer'),
    'sieve/forwarding': case(('--forwarder-cache-sieve', *FWD)),
    'sieve/udp': case(('--forwarder-cache-sieve', *UDP)),
    'stale/missing': case(('--serve-stale-seconds', '10'), '--serve-stale-seconds requires a resolver peer'),
    'stale/forwarding': case(('--serve-stale-seconds', '10', *FWD)),
    'stale/udp': case(('--serve-stale-seconds', '10', *UDP)),
    'timeout/ready': case(('--dns-request-timeout-ms', '1000')),
    'timeout/low': case(('--dns-request-timeout-ms', '99'), 'DNS request timeout must be 100..60000 ms'),
    'timeout/high': case(('--dns-request-timeout-ms', '60001'), 'DNS request timeout must be 100..60000 ms'),
    'timeout/no-listener': case(('--dns-request-timeout-ms', '1000'),
                               'DNS ingress limits require a DNS listener', listener=None),
    'slots/ready': case(('--dns-slots-per-peer', '2')),
    'slots/no-listener': case(('--dns-slots-per-peer', '2'),
                             'DNS ingress limits require a DNS listener', listener=None),
    'proxy/missing': case(('--proxy-client-waiters', '1'), '--proxy-client-waiters requires a proxy listener'),
    'proxy/ready': case((*PROXY, '--proxy-client-waiters', '1', '--dns-slots-per-peer', '2'), listener='proxy'),
    'proxy/bound': case((*PROXY, '--proxy-client-waiters', '1', '--dns-slots-per-peer', '1'),
                        '--proxy-client-waiters must be smaller than --dns-slots-per-peer', listener='proxy'),
})

for version, address in (('v4', '127.0.0.1'), ('v6', '::1')):
    flag = '--outbound-' + version
    CASES['outbound/' + version + '-missing'] = case((flag, address), 'outbound source selection requires a resolver peer')
    CASES['outbound/' + version + '-udp'] = case((flag, address, *UDP))

for name, flag in (('active', '--resolver-active'), ('waiters', '--resolver-waiters'),
                   ('cache', '--forwarder-cache-entries')):
    CASES['limits/' + name + '-missing'] = case((flag, '2'), 'resolver limits require a resolver peer')
    CASES['limits/' + name + '-udp'] = case((flag, '2', *UDP))

CASES['no-listener'] = case(listener=None)
CASES['limits/active-forwarding'] = case(('--resolver-active', '2', *FWD))
for name, options in (
    ('forwarding', FWD),
    ('stale', ('--serve-stale-seconds', '10')),
    ('outbound-v4', ('--outbound-v4', '127.0.0.1')),
    ('outbound-v6', ('--outbound-v6', '::1')),
    ('ecs-v4', ('--ecs-max-v4', '24')),
    ('ecs-v6', ('--ecs-max-v6', '56')),
    ('active', ('--resolver-active', '2')),
    ('waiters', ('--resolver-waiters', '2')),
    ('cache', ('--forwarder-cache-entries', '2')),
):
    CASES['native/legacy-' + name] = case(('--resolver-config', '@resolver', *options),
                                        'native resolver/authority configuration cannot use legacy resolver flags')


def expected(name):
    definition = CASES[name]
    error, listener = definition['error'], definition['listener']
    labels = {'dns': ['DNS'], 'proxy': ['PROXY TCP'], None: []}[listener]
    return dict(exit=definition['exit_code'] if error else 0, stderr='tdnsd: ' + error + '\n' if error else '',
                readiness=[] if error else ['admin', *labels])


def inputs(root):
    paths = ('tools/decision-coverage/s03_cli.py', 'tools/reference/s03_cli_cases.py',
             'tools/reference/s03_cli_review.py', 'tools/decision-coverage/s03_matrix.py',
             'tools/reference/verify_s03_matrix.py', 'tools/reference/s03_linked_counters.py',
             'tools/decision-coverage/s03_daemon_loopback_policy.py')
    return {path: sha(root / path) for path in paths}
