"""S03 stream and admission expectations, shared by capture and offline replay."""

from s03_stimuli import expected, inputs
import hashlib

VARIANTS = {
    'doq': ('good', 'prefix', 'length', 'short', 'id', 'ignore', 'idle', 'alpn'),
    'h3': ('post', 'mismatch', 'large', 'small'),
    'tcp': ('good', 'ignore', 'eof'),
    'dot': ('good', 'ignore', 'eof', 'length', 'hybrid'),
    'proxy-tcp': ('good', 'ignore', 'eof', 'length'),
    'proxy-udp': ('good', 'drop'),
    'udp': ('good', 'short'),
    'doh2': ('good', 'no-alpn'),
}
CASES = tuple(f'{mode}/{transport}/{variant}' for mode in ('native', 'configured')
              for transport, variants in VARIANTS.items() for variant in variants
              if mode == 'native' or transport in ('doq', 'h3', 'dot', 'proxy-tcp'))


def stream_inputs(root):
    paths = ('tools/decision-coverage/s03_quic_peer.py', 'tools/decision-coverage/s03_streams.py',
             'tools/reference/s03_stream_stimuli.py')
    return {**inputs(root), **{path: hashlib.sha256((root / path).read_bytes()).hexdigest() for path in paths}}


def stream_expected(case):
    _, transport, variant = case.split('/')
    refused = expected('plain')[1]
    if transport == 'doq':
        if variant == 'good':
            return ['doq', '001e0000' + refused[4:]]
        if variant == 'ignore':
            return ['reset', 1]
        if variant == 'idle':
            return ['idle']
        if variant == 'alpn':
            return ['no common ALPN']
        return ['close', 2, 'missing DNS length' if variant == 'prefix' else 'invalid DNS frame']
    if transport == 'h3':
        status = {'post': 200, 'small': 200, 'large': 413, 'mismatch': 400}[variant]
        return ['h3', status, refused if status == 200 else '']
    if transport == 'doh2':
        return 'h2' if variant == 'good' else 'no ALPN'
    if variant in ('drop', 'short'):
        return 'silent'
    if transport == 'dot' and variant in ('eof', 'ignore'):
        return 'peer EOF'
    if variant == 'hybrid':
        return 'protocol version alert'
    return refused if variant == 'good' else 'closed'
