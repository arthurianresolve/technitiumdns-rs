"""Independent synthetic EDE inputs and expected filtering outcomes."""

from s03_ecs_options import QUESTION, opt

EDE = bytes.fromhex('000f0002000f')
SHORT = bytes.fromhex('000f000100')
OTHER = bytes.fromhex('00100003000102')
CASES = {'valid': EDE, 'short': SHORT, 'compact-valid': SHORT + EDE,
         'compact-short': SHORT + SHORT, 'other': OTHER}
RETAINED = {'valid': EDE, 'short': b'', 'compact-valid': EDE, 'compact-short': b'', 'other': OTHER}
WINDOW_MS = 300


def query(case):
    if case not in CASES:
        raise ValueError('unknown EDE case')
    return bytes.fromhex('5e0101000001000000000001') + QUESTION + opt(b'')


def answer(options):
    return (bytes.fromhex('5e0181800001000100000001') + QUESTION
            + bytes.fromhex('c00c000100010000003c0004c0000235') + opt(options))


def peer_reply(case):
    return answer(CASES[case])


def expected(case):
    return dict(response_hex=answer(RETAINED[case]).hex(), query_hex=query(case).hex(),
                peer_queries=[query(case).hex()], peer_replies=[peer_reply(case).hex()],
                observation_window_ms=WINDOW_MS, reply_source_matches=True, exit=0, stderr='')
