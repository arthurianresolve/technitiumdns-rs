"""Synthetic DoH responses and independent downstream DNS expectations."""

from hashlib import sha256
from s03_upstream_stimuli import questions, upstream_expected, upstream_inputs


KINDS = ('valid', 'status', 'type', 'no-type', 'gzip', 'identity', 'no-length', 'zero-length',
         'huge-length', 'empty', 'age0', 'age10', 'age-empty', 'age-bad', 'age-overflow', 'age-duplicate')
CASES = (*(f'{proto}/{kind}' for proto in ('h2', 'h1') for kind in KINDS),
         'h1/trailers', 'h1/maximum-body', 'h1/oversized-body')
LARGE = ('h1/maximum-body', 'h1/oversized-body')


def inputs(root):
    paths = ('tools/decision-coverage/s03_http_upstream.py', 'tools/reference/s03_http_upstream_cases.py')
    return {**upstream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def question(case):
    packet = next(questions('default'))
    if case in LARGE:
        packet = packet[:-4] + bytes.fromhex('000a0001')
    return packet


def response(case, packet):
    query = question(case)
    if (len(packet) < len(query) or packet[12:len(query)].lower() != query[12:]
            or packet[2] & 0x80 or not packet[2] & 1 or packet[4:6] != b'\0\1'):
        raise ValueError('unexpected upstream DNS question')
    kind = case.split('/')[1]
    record = bytes.fromhex('c00c000100010000003c0004c0000235')
    if case in LARGE:
        size = (65536 if kind == 'oversized-body' else 65535) - len(query) - 12
        record = bytes.fromhex('c00c000a00010000003c') + size.to_bytes(2, 'big') + bytes(size)
    body = packet[:2] + bytes.fromhex('81800001000100000000') + packet[12:len(query)] + record
    fields = [(b':status', b'500' if kind == 'status' else b'200'),
              (b'content-type', b'text/plain' if kind == 'type' else b'application/dns-message')]
    if kind == 'no-type':
        fields.pop()
    if kind in ('empty', 'zero-length', 'trailers'):
        body = b''
    if kind not in ('no-length', 'empty', 'trailers', 'oversized-body'):
        value = {'zero-length': b'0', 'huge-length': b'65536'}.get(kind, str(len(body)).encode())
        fields.append((b'content-length', value))
    if kind == 'huge-length':
        body = b''
    if kind in ('gzip', 'identity'):
        fields.append((b'content-encoding', kind.encode()))
    ages = {'age0': [b'0'], 'age10': [b'10'], 'age-empty': [b''], 'age-bad': [b'1x'],
            'age-overflow': [b'18446744073709551616'], 'age-duplicate': [b'0', b'0']}
    fields.extend((b'age', value) for value in ages.get(kind, []))
    if kind == 'trailers':
        fields.extend([(b'transfer-encoding', b'chunked'), (b'trailer', b'x-probe')])
    return fields, body


def expected(case):
    proto, kind = case.split('/')
    query = question(case)
    good = kind in ('valid', 'identity', 'no-length', 'age0', 'age10')
    reply = upstream_expected('https/default' if good else 'https/wrong')['replies'][0]
    if kind == 'age10':
        reply = reply.replace('0000003c', '00000032')
    if case in LARGE:
        flags = '8380' if kind == 'maximum-body' else '8182'
        reply = '5301' + flags + '0001000000000000' + query[12:].hex()
    fields, body = response(case, query)
    return dict(alpn='h2' if proto == 'h2' else 'http/1.1', peer_source='192.0.2.1',
                method='POST', path='/dns-query', peer_question=query[12:].hex(),
                response_headers=[[k.decode(), v.decode()] for k, v in fields],
                response_bytes=len(body), requests=1, client=reply)
