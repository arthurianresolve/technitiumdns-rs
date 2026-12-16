"""Read DNS sections and source reports without using the reference server's decoder."""

import struct

from compare_policy_lists import require


def after_name(wire, offset):
    while offset < len(wire):
        length = wire[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            require(offset + 1 < len(wire), 'truncated report name pointer')
            destination = (length & 0x3F) * 256 + wire[offset + 1]
            require(destination < offset, 'invalid report name pointer')
            return offset + 2
        require(length <= 63, 'invalid report name label')
        offset += length + 1
    raise ValueError('truncated report name')


def sections(wire):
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
            offset = after_name(wire, offset)
            require(offset + 10 <= len(wire), 'truncated report record')
            kind, _, ttl, length = struct.unpack_from('!HHIH', wire, offset)
            offset += 10
            data = wire[offset:offset + length]
            require(len(data) == length, 'truncated report data')
            rows.append((kind, ttl, data))
            offset += length
        result.append(rows)
    require(offset == len(wire), 'trailing report bytes')
    return result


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
