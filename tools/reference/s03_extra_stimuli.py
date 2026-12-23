"""Controlled changes to the S03 recursion, source validation and DoQ options."""

from s03_stimuli import question

SOURCES = {
    'ipv4-valid': '127.0.0.1', 'ipv4-unspecified': '0.0.0.0', 'ipv4-multicast': '224.0.0.1',
    'ipv4-broadcast': '255.255.255.255', 'ipv6-valid': '::1', 'ipv6-unspecified': '::',
    'ipv6-multicast': 'ff02::1', 'ipv6-mapped': '::ffff:192.0.2.1', 'ipv6-linklocal-zero': 'fe80::1',
    'ipv6-linklocal-scoped': '[fe80::1%1]:0', 'ipv6-port': '[::1]:53',
}
CASES = (*SOURCES, 'default', 'nonloopback', 'allow', 'deny', 'allow-off', 'default-off', 'rd0', 'any',
         'doq-on', 'doq-off', 'doq-missing', 'doq-twice')


def query(case):
    return question('plain')[:-4] + bytes.fromhex('00ff0001') if case == 'any' else question(case)


def expected(case):
    if case in SOURCES:
        return 'ready' if case in ('ipv4-valid', 'ipv6-valid', 'ipv6-linklocal-scoped') else 'invalid source'
    if case.startswith('doq-'):
        return {'doq-missing': 'missing forwarding', 'doq-twice': 'usage'}.get(case, 'ready')
    answer = case in ('default', 'allow')
    flags = {'any': '8380', 'rd0': '8085'}.get(case, '8180' if answer else '8105')
    reply = '5301' + flags + '0001' + ('0001' if answer else '0000') + '00000000' + query(case)[12:].hex()
    return [reply + ('c00c000100010000003c0004c0000235' if answer else ''), int(answer)]
