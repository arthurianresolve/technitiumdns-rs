"""S03 upstream inputs and independent downstream wire expectations."""

import hashlib

from s03_stimuli import inputs

CASES = (
    *(f'{proto}/{variant}' for proto in ('tcp', 'tls', 'https')
      for variant in ('default', 'bound', 'v6')),
    'tls/reuse', 'tls/reuse-bound', 'tls/reuse-v6', 'tls/closed', 'tls/truncated', 'tls/wrong',
    'https/reuse', 'https/h1', 'https/no-pool', 'https/truncated', 'https/wrong',
    'tcp/glue', 'tcp/other', 'tcp/no-glue',
)


def upstream_inputs(root):
    paths = ('tools/decision-coverage/s03_upstreams.py', 'tools/reference/s03_upstream_stimuli.py')
    return {**inputs(root), **{path: hashlib.sha256((root / path).read_bytes()).hexdigest()
                              for path in paths}}


def addresses(variant):
    if variant.endswith('v6'):
        return '2001:db8::1', '2001:db8::2'
    return '192.0.2.1', '192.0.2.2' if variant.endswith('bound') else '192.0.2.1'


def questions(variant):
    kind = {'glue': 15, 'other': 2, 'no-glue': 15}.get(variant, 1)
    names = (b'a', b'b') if variant.startswith('reuse') or variant == 'closed' else (b'a',)
    for name in names:
        yield (bytes.fromhex('530101000001000000000000') + b'\x01' + name
               + b'\x07forward\x07example\0' + bytes([0, kind, 0, 1]))


def upstream_expected(case):
    proto, variant = case.split('/')
    replies = []
    for query in questions(variant):
        flags = '8180'
        record = 'c00c000100010000003c0004c0000235'
        if variant in ('truncated', 'wrong'):
            flags, record = '8182', ''
        elif variant in ('other', 'no-glue'):
            flags, record = '8380', ''
        elif variant == 'glue':
            record = 'c00c000f00010000003c0007000a026d78c00c'
        replies.append('5301' + flags + '0001' + ('0001' if record else '0000') + '00000000'
                       + query[12:].hex() + record)
    negotiated = {'tcp': None, 'tls': 'dot', 'https': 'http/1.1' if variant == 'h1' else 'h2'}[proto]
    return dict(replies=replies, source=addresses(variant)[1], alpn=negotiated,
                connections=2 if variant == 'closed' else 1, requests=len(replies))
