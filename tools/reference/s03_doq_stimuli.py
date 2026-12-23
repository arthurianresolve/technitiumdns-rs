"""Independent client and peer expectations for controlled DoQ frame cases."""

from s03_upstream_stimuli import questions

VARIANTS = ('valid', 'prefix', 'length', 'short', 'id', 'reset')
CASES = tuple(f'{mode}/{variant}' for mode in ('fresh', 'pool') for variant in VARIANTS) + ('pool/hit', 'pool/reopen')


def queries(case):
    return list(questions('reuse' if case in ('pool/hit', 'pool/reopen') else 'default'))


def expected(case):
    mode, variant = case.split('/')
    valid = variant in ('valid', 'hit', 'reopen')
    replies = [('530181800001000100000000' + query[12:].hex() + 'c00c000100010000003c0004c0000235'
                if valid else '530181820001000000000000' + query[12:].hex()) for query in queries(case)]
    connections = {'hit': [0, 0], 'reopen': [0, 1]}.get(variant, [0])
    return dict(replies=replies, query_connections=connections, handshakes=max(connections) + 1,
                alpn='doq', zero_ids=True, reuse=mode == 'pool')
