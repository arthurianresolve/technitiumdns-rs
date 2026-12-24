"""Describe the A/OPT packet subset used by three native cache schedules."""

import hashlib
import re
import struct

from compare_policy_lists import require
from policy_report_wire import read_name, record_sections


def describe(raw):
    wire = bytes.fromhex(raw)
    require(len(wire) >= 12 and struct.unpack_from('!H', wire, 4)[0] == 1,
            'cache packet description requires exactly one question')
    name, end = read_name(wire, 12)
    kind, dns_class = struct.unpack_from('!HH', wire, end)
    sections = []
    for section in record_sections(wire):
        rows = []
        for rr in section:
            require(rr.kind in (1, 41), 'cache packet description has unsupported RDATA')
            rows.append(dict(owner=rr.owner, kind=rr.kind, dns_class=rr.dns_class,
                             ttl=rr.ttl, data_hex=rr.data.hex()))
        sections.append(rows)
    return dict(sha256=hashlib.sha256(wire).hexdigest(), octets=len(wire),
                header=list(struct.unpack_from('!6H', wire)),
                question=dict(name=name, kind=kind, dns_class=dns_class), sections=sections)


def semantic_wire(value):
    """Encode parsed fields for the existing semantic checker; retain the raw digest."""
    require(type(value) is dict and set(value) == {'sha256', 'octets', 'header', 'question', 'sections'} and
            type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']) is not None and
            type(value['octets']) is int and 12 <= value['octets'] <= 65535,
            'cache packet description identity differs')
    header = value['header']; question = value['question']; sections = value['sections']
    require(type(header) is list and len(header) == 6 and all(type(n) is int and 0 <= n <= 65535 for n in header) and
            header[2] == 1 and type(sections) is list and len(sections) == 3 and
            [len(rows) for rows in sections] == header[3:], 'cache packet description counts differ')
    require(type(question) is dict and set(question) == {'name', 'kind', 'dns_class'} and
            all(type(question[k]) is int and 0 <= question[k] <= 65535 for k in ('kind', 'dns_class')),
            'cache packet description question differs')

    def name(text):
        require(type(text) is str and text.isascii() and
                (not text or all(0 < len(label) <= 63 for label in text.split('.'))),
                'cache packet description name differs')
        encoded = b''.join(bytes([len(label)]) + label.encode('ascii') for label in text.split('.') if label) + b'\0'
        require(len(encoded) <= 255, 'cache packet description name too long')
        return encoded

    wire = struct.pack('!6H', *header) + name(question['name']) + struct.pack('!HH', question['kind'], question['dns_class'])
    minimum = len(wire)
    for rows in sections:
        for rr in rows:
            require(type(rr['kind']) is int and rr['kind'] in (1, 41) and type(rr['dns_class']) is int and
                    0 <= rr['dns_class'] <= 65535 and type(rr['ttl']) is int and 0 <= rr['ttl'] <= 0xffffffff,
                    'cache packet description RDATA differs')
            data = bytes.fromhex(rr['data_hex'])
            require((rr['kind'] == 1 and len(data) == 4) or rr['kind'] == 41,
                    'cache packet description address length differs')
            wire += name(rr['owner']) + struct.pack('!HHIH', rr['kind'], rr['dns_class'], rr['ttl'], len(data)) + data
            minimum += (1 if rr['owner'] == '' else 2) + 10 + len(data)
    require(minimum <= value['octets'] <= len(wire), 'cache packet description length differs from its fields')
    return wire.hex()
