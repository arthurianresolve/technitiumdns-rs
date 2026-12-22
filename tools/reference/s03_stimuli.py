"""Independent expectations for local S03 daemon decisions."""

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAP = ROOT / 'evidence/s03/release-occurrences-8c8778e.json'
MATRIX = ROOT / 'evidence/s03/daemon-matrix.json'
CASES = (
    'peer-v4', 'peer-mapped', 'peer-v6', 'peer-self', 'peer-large', 'native-a',
    'stale-peer', 'empty-forward', 'stale-forward', 'out-forward', 'plain', 'short', 'proxy', 'proxy-drop', 'v6', 'mapped', 'link', 'wild', 'trunc',
    'tcp-good', 'tcp-ignore', 'tcp-length', 'tcp-eof',
    'dot-good', 'dot-hybrid', 'dot-empty', 'doq-good', 'doh2-good', 'doh2-no-alpn',
    'out-4', 'out-6', 'out-peer', 'native-off', 'native-good', 'native-deny', 'native-rd0',
    'native-hybrid', 'native-tls', 'native-tls-hybrid', 'cut-good', 'cut-deny', 'cut-rd0', 'cut-any', 'local-good', 'local-any',
    'fwd-tls', 'fwd-tls-hybrid', 'fwd-tls-empty', 'fwd-https', 'fwd-https-hybrid',
    'fwd-quic', 'fwd-quic-hybrid', 'fwd-quic-empty',
)


def question(case):
    name = b'\x07example\x04test\x00'
    if case.startswith('cut-'):
        name = b'\x01x\x05child\x03lab\x07example\x03com\x00'
    elif case.startswith('local-'):
        name = b'\x03www\x03lab\x07example\x03com\x00'
    flags = b'\x00' if case.endswith('rd0') else b'\x01'
    if case == 'tcp-ignore':
        flags = b'\x81'
    qtype = 255 if case.endswith('any') or case.startswith('native-tls') or case in ('native-good', 'native-hybrid', 'native-tls', 'native-tls-hybrid', 'native-deny', 'native-rd0') else 1
    packet = b'\x53\x01' + flags + bytes.fromhex('000001000000000000') + name + bytes([0, qtype, 0, 1])
    if case == 'short':
        return packet[:11]
    if case == 'trunc':
        return packet.ljust(4098, b'\0')
    if case == 'proxy':
        return b'\r\n\r\n\0\r\nQUIT\n\x20\0\0\0' + packet
    return packet


def inputs(root):
    paths = ('tools/decision-coverage/s03_matrix.py', 'tools/reference/s03_stimuli.py',
             'evidence/s03/release-occurrences-8c8778e.json', 'tools/decision-coverage/s03_daemon_loopback_policy.py')
    return {path: hashlib.sha256((root / path).read_bytes()).hexdigest() for path in paths}


def expected(case):
    errors = {
        'out-4': 'outbound source selection requires a resolver peer',
        'out-6': 'outbound source selection requires a resolver peer',
        'out-forward': 'outbound source selection requires an active resolver peer',
        'stale-forward': 'serve-stale requires an active resolver peer',
        'dot-empty': 'TLS certificate PEM is empty',
        'fwd-tls-empty': 'empty upstream CA PEM',
        'fwd-quic-empty': 'empty upstream DoQ CA PEM',
    }
    if case in errors:
        return [2 if case in ('out-4', 'out-6') else 1, None, 'tdnsd: ' + errors[case], 0]
    if case.startswith('fwd-') or case in ('doq-good', 'out-peer', 'stale-peer'):
        return [0, 'ready', '', 0]
    if case in ('short', 'trunc', 'proxy-drop'):
        return [0, 'silent', '', 0]
    if case in ('tcp-length', 'tcp-eof', 'tcp-ignore'):
        return [0, 'closed', '', 0]
    if case in ('dot-hybrid', 'doh2-good', 'doh2-no-alpn'):
        return [0, {'dot-hybrid': 'protocol version alert', 'doh2-good': 'h2',
                    'doh2-no-alpn': 'no ALPN'}[case], '', 0]

    # ID 5301, one IN question. NS owner points at child, A owner at QNAME.
    flags, answers, authority, rr = '8105', 0, 0, ''
    upstream = int(case.startswith('peer-') or case == 'native-a')
    if case.startswith('cut-') and case != 'cut-any':
        flags = {'cut-good': '8180', 'cut-rd0': '8000', 'cut-deny': '8100'}[case]
        authority, rr = 1, 'c00e000200010000003c0005026e73c00e'
    elif case in ('native-good', 'native-hybrid', 'cut-any', 'peer-large', 'local-any',
                  'native-tls', 'native-tls-hybrid'):
        flags = '8780' if case == 'local-any' else '8380'
    elif case == 'native-rd0':
        flags = '8085'
    elif upstream or case == 'local-good':
        flags = '8580' if case == 'local-good' else '8180'
        answers, rr = 1, 'c00c000100010000003c0004c0000235'
    header = f'5301{flags}0001{answers:04x}{authority:04x}0000'
    wire = question('plain' if case == 'proxy' else case)
    return [0, header + wire[12:].hex() + rr, '', upstream]
