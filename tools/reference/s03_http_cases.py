"""Independent synthetic HTTP ingress cases for the pinned S03 daemon."""

import base64
from hashlib import sha256

from s03_stimuli import question, expected as dns_expected
from s03_stream_stimuli import stream_inputs


KINDS = (
    'get', 'get-port', 'get-minimum', 'get-maximum', 'wrong-path', 'duplicate', 'encoded-limit', 'decoded-limit',
    'no-query', 'missing-dns', 'invalid-base64', 'get-short', 'get-body', 'get-empty-data',
    'post', 'post-declared', 'post-minimum', 'post-maximum', 'post-empty', 'post-short', 'post-limit', 'declared-limit',
    'missing-type', 'wrong-type', 'mixed-type', 'method', 'response-packet',
)
CASES = tuple(f'{proto}/{kind}' for proto in ('h2', 'h3') for kind in KINDS) + ('h2/reset-write',)


def inputs(root):
    paths = ('tools/decision-coverage/s03_http.py', 'tools/reference/s03_http_cases.py')
    return {**stream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def request(case):
    _, kind = case.split('/')
    query = question('plain')
    path = b'/dns-query?dns=' + base64.urlsafe_b64encode(query).rstrip(b'=')
    method, authority, extra, chunks = b'GET', b's03.invalid', [], []
    if kind == 'get-port':
        authority += b':443'
    elif kind == 'wrong-path':
        path = b'/other?dns=' + path.split(b'dns=')[1]
    elif kind == 'duplicate':
        path += b'&dns=' + path.split(b'dns=')[1]
    elif kind == 'encoded-limit':
        path = b'/dns-query?dns=' + b'A' * 5465
    elif kind == 'decoded-limit':
        path = b'/dns-query?dns=' + base64.urlsafe_b64encode(bytes(4097)).rstrip(b'=')
    elif kind == 'no-query':
        path = b'/dns-query'
    elif kind == 'missing-dns':
        path = b'/dns-query?other=one'
    elif kind == 'invalid-base64':
        path = b'/dns-query?dns=!'
    elif kind in ('get-minimum', 'get-maximum'):
        # Both malformed DNS messages pass HTTP size admission. DNS replies
        # FORMERR for the missing question or trailing bytes.
        payload = query[:12] if kind == 'get-minimum' else query.ljust(4096, b'\0')
        path = b'/dns-query?dns=' + base64.urlsafe_b64encode(payload).rstrip(b'=')
    elif kind == 'get-short':
        path = b'/dns-query?dns=' + base64.urlsafe_b64encode(query[:11]).rstrip(b'=')
    elif kind in ('get-body', 'get-empty-data'):
        chunks = [b'x' if kind == 'get-body' else b'']
    elif kind.startswith('post') or kind in ('declared-limit', 'missing-type', 'wrong-type', 'mixed-type'):
        method, path, chunks = b'POST', b'/dns-query', [query]
        if kind != 'missing-type':
            content_type = {'wrong-type': b'text/plain', 'mixed-type': b'Application/DNS-Message'}.get(kind, b'application/dns-message')
            extra.append((b'content-type', content_type))
        if kind in ('post-declared', 'declared-limit'):
            extra.append((b'content-length', b'4097' if kind == 'declared-limit' else str(len(query)).encode()))
        if kind == 'post-empty':
            chunks = []
        elif kind in ('post-minimum', 'post-maximum'):
            chunks = [query[:12] if kind == 'post-minimum' else query.ljust(4096, b'\0')]
        elif kind == 'post-short':
            chunks = [query[:11]]
        elif kind in ('post-limit', 'declared-limit'):
            chunks = [query.ljust(4097, b'\0')]
    elif kind == 'method':
        method, path = b'PUT', b'/dns-query'
    elif kind == 'response-packet':
        payload = query[:2] + b'\x81' + query[3:]
        path = b'/dns-query?dns=' + base64.urlsafe_b64encode(payload).rstrip(b'=')
    return [(b':method', method), (b':scheme', b'https'), (b':authority', authority), (b':path', path), *extra], chunks


def expected(case):
    kind = case.split('/')[1]
    status = 200
    if kind == 'wrong-path':
        status = 404
    elif kind in ('duplicate', 'no-query', 'missing-dns', 'invalid-base64', 'get-short',
                  'get-body', 'post-empty', 'post-short'):
        status = 400
    elif kind in ('encoded-limit', 'decoded-limit', 'post-limit', 'declared-limit'):
        status = 413
    elif kind in ('missing-type', 'wrong-type'):
        status = 415
    elif kind == 'method':
        status = 405
    elif kind == 'response-packet':
        status = 503
    body = dns_expected('plain')[1] if status == 200 else ''
    if kind in ('get-minimum', 'get-maximum', 'post-minimum', 'post-maximum'):
        # ID 5301, QR and RD set, RCODE 1, all four section counts zero.
        body = '53018101' + '0000' * 4
    headers = {'cache-control': 'no-store', 'content-length': str(len(body) // 2)}
    if status == 200:
        headers['content-type'] = 'application/dns-message'
    if status == 405:
        headers['allow'] = 'GET, POST'
    if kind == 'reset-write':
        return dict(status=status, headers=headers, body='', reset=8, ping=True)
    return dict(status=status, headers=headers, body=body)
