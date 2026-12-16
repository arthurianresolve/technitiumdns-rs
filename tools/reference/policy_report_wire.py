"""Read DNS sections and source reports without using the reference server's decoder."""

import struct
from typing import NamedTuple

from compare_policy_lists import require


def read_name(wire, offset):
    """Expand a synthetic DNS name while retaining the end of its on-wire encoding."""
    labels = []
    end = None
    size = 1
    limit = len(wire)
    while offset < limit:
        length = wire[offset]
        if length == 0:
            return '.'.join(labels), end if end is not None else offset + 1
        if length & 0xC0 == 0xC0:
            require(offset + 1 < limit, 'truncated report name pointer')
            destination = (length & 0x3F) * 256 + wire[offset + 1]
            require(12 <= destination < offset, 'invalid report name pointer')
            if end is None:
                end = offset + 2
            limit, offset = offset, destination
            continue
        size += length + 1
        require(length <= 63 and size <= 255 and offset + length < limit, 'invalid report name label')
        label = wire[offset + 1:offset + 1 + length]
        require(label.isascii() and b'.' not in label, 'unexpected synthetic label')
        labels.append(label.decode('ascii').lower())
        offset += length + 1
    raise ValueError('truncated report name')


def after_name(wire, offset):
    return read_name(wire, offset)[1]


class Record(NamedTuple):
    owner: str
    kind: int
    dns_class: int
    ttl: int
    data: bytes
    offset: int


def record_sections(wire):
    require(len(wire) >= 12, 'truncated report header')
    questions, *counts = struct.unpack_from('!4H', wire, 4)
    offset = 12
    for _ in range(questions):
        offset = after_name(wire, offset) + 4
        require(offset <= len(wire), 'truncated report question')
    result = []
    for count in counts:
        rows = []
        for _ in range(count):
            owner, offset = read_name(wire, offset)
            require(offset + 10 <= len(wire), 'truncated report record')
            kind, dns_class, ttl, length = struct.unpack_from('!HHIH', wire, offset)
            offset += 10
            data = wire[offset:offset + length]
            require(len(data) == length, 'truncated report data')
            rows.append(Record(owner, kind, dns_class, ttl, data, offset))
            offset += length
        result.append(rows)
    require(offset == len(wire), 'trailing report bytes')
    return result


def sections(wire, *, answer_owner=None, authority_owner=None):
    records = record_sections(wire)
    for section, owner in zip(records[:2], (answer_owner, authority_owner)):
        if owner is not None:
            require(all(r.owner == owner and r.dns_class == 1 for r in section),
                    'resolver record owner or class differs')
    return [[(r.kind, r.ttl, r.data) for r in section] for section in records]


def report_text(answers, additionals):
    txt, ede = [], []
    for kind, _, data in answers:
        if kind != 16:
            continue
        chunks = []
        offset = 0
        while offset < len(data):
            end = offset + 1 + data[offset]
            require(end <= len(data), 'truncated TXT report')
            chunks.append(data[offset + 1:end])
            offset = end
        txt.append(b''.join(chunks).decode('utf-8'))
    for kind, _, data in additionals:
        if kind != 41:
            continue
        offset = 0
        while offset < len(data):
            require(offset + 4 <= len(data), 'truncated EDNS option')
            option, length = struct.unpack_from('!HH', data, offset)
            value = data[offset + 4:offset + 4 + length]
            require(len(value) == length, 'truncated EDNS option value')
            if option == 15:
                require(length >= 2, 'missing extended error code')
                ede.append({'code': int.from_bytes(value[:2], 'big'), 'text': value[2:].decode('utf-8')})
            offset += 4 + length
    return txt, ede
