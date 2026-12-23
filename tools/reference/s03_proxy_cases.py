"""Synthetic loopback PROXY requests and independent wire expectations."""

from hashlib import sha256
import ipaddress

from s03_stimuli import question, expected as dns_expected
from s03_stream_stimuli import stream_inputs


TCP = ('v2', 'v6', 'mapped', 'tlv', 'local', 'signature', 'command', 'length', 'protocol',
       'unspecified', 'multicast', 'tlv-short', 'tlv-length',
       'v1', 'v1-unknown', 'v1-client', 'v1-destination', 'v1-extra', 'v1-port')
UDP = (*TCP[:13], 'untrusted')
RULES = ('cidr', 'mapped', 'wide-mapped', 'v6', 'unspecified', 'multicast', 'limit', 'many', 'none')
CASES = (*(f'tcp/{c}' for c in TCP), *(f'udp/{c}' for c in UDP), *(f'rule/{c}' for c in RULES))
SIGNATURE = b'\r\n\r\n\0\r\nQUIT\n'


def inputs(root):
    paths = ('tools/decision-coverage/s03_proxy.py', 'tools/reference/s03_proxy_cases.py')
    return {**stream_inputs(root), **{p: sha256((root / p).read_bytes()).hexdigest() for p in paths}}


def rules(case):
    mode, kind = case.split('/')
    if mode == 'rule':
        if kind == 'none':
            return []
        value = {'cidr': '127.0.0.1/32', 'mapped': '::ffff:127.0.0.1/128',
                 'wide-mapped': '::ffff:127.0.0.1/80', 'v6': '2001:db8::1/128',
                 'unspecified': '0.0.0.0', 'multicast': '224.0.0.1', 'limit': '127.0.0.1', 'many': '127.0.0.1'}[kind]
        return [value] * ({'limit': 255, 'many': 256}.get(kind, 1))
    return ['127.0.0.2' if kind == 'untrusted' else '127.0.0.1']


def header(case):
    mode, kind = case.split('/')
    if mode == 'rule':
        kind = 'v2'
    if kind.startswith('v1'):
        if kind == 'v1-unknown':
            return b'PROXY UNKNOWN\r\n'
        client = b'2001:db8::1' if kind == 'v1-client' else b'192.0.2.1'
        destination = b'2001:db8::2' if kind == 'v1-destination' else b'192.0.2.2'
        return (b'PROXY TCP4 ' + client + b' ' + destination
                + (b' nope 53' if kind == 'v1-port' else b' 53001 53')
                + (b' extra' if kind == 'v1-extra' else b'') + b'\r\n')
    family = 2 if kind in ('v6', 'mapped') else 1
    client = {'v6': '2001:db8::1', 'mapped': '::ffff:192.0.2.1',
              'unspecified': '0.0.0.0', 'multicast': '224.0.0.1'}.get(kind, '192.0.2.1')
    destination = '2001:db8::2' if family == 2 else '192.0.2.2'
    address = (ipaddress.ip_address(client).packed + ipaddress.ip_address(destination).packed
               + bytes.fromhex('cf090035'))
    tlv = {'tlv': b'\xe0\0\0', 'tlv-short': b'\xe0\0', 'tlv-length': b'\xe0\0\1'}.get(kind, b'')
    data = address + tlv
    signature = b'X' + SIGNATURE[1:] if kind == 'signature' else SIGNATURE
    command = {'local': 0x20, 'command': 0x22}.get(kind, 0x21)
    protocol = 2 if mode == 'udp' else 1
    if kind == 'protocol':
        protocol = 3 - protocol
    length = 241 if kind == 'length' else len(data)
    return signature + bytes([command, (family << 4) | protocol]) + length.to_bytes(2, 'big') + data


def expected(case):
    mode, kind = case.split('/')
    error = None
    if mode == 'rule' and kind in ('unspecified', 'multicast'):
        error = (2, 'tdnsd: invalid trusted proxy address')
    elif mode == 'rule' and kind == 'none':
        error = (2, 'tdnsd: PROXY listeners and --proxy-trust must be configured together')
    elif mode == 'rule' and kind == 'many':
        error = (1, 'tdnsd: PROXY listeners require between 1 and 255 trust rules')
    if error:
        return dict(started=False, client=None, exit=error[0], stderr=error[1])
    good = (kind in ('cidr', 'mapped', 'limit') if mode == 'rule' else
            kind in ('v2', 'v6', 'mapped', 'tlv', 'local', 'v1', 'v1-unknown'))
    response = dns_expected('plain')[1] if good else ('silent' if mode == 'udp' else 'closed')
    return dict(started=True, client=response, exit=0, stderr='')
