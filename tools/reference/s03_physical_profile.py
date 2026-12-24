"""Audit individual LLVM 23 raw counter blocks before merging profiles.

Limited to the exact Linux x86_64 image in the 1773846f inventory. No
projection of a merged function count onto a physical copy is permitted.
"""

from hashlib import sha256
import struct

from compare_policy_lists import require
from s03_linked_counters import PROFILE


# Raw v11 header, one padded GNU build ID, and the linked data and name
# sections. Only the two relocated address fields vary across processes.
HEADER = struct.Struct('<19Q')
BUILD_ID = bytes.fromhex('cddc8ddf7e6368533b8cb414d6bd1b160323291a')
DATA_SHA = '6efb57a87932574b80e5defe49f1960892cf37fdee47ae63815b84f3ae6ddeca'
NAMES_SHA = 'd0cde254f1ec816f5b56bd9dfb618a53f79e41e0fae3c1784a8e60c55402d6ef'
BINARY_SHA = '63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c'
UINT64 = 2**64


def sections(raw):
    require(len(raw) >= HEADER.size, 'truncated physical profile header')
    h = HEADER.unpack_from(raw)
    require(h[:14] == (0xff6c70726f667281, 11, 32, 49908, 0, 99669, 0, 0, 0, 0, 0, 0, 1194851,
                       UINT64 - 0xc2aa8) and h[16:] == (0, 0, 2)
            and h[15] > 0 and (h[14]+h[15]) % UINT64 == UINT64 - 0x1279980,
            'unsupported physical profile layout')
    start = HEADER.size+h[2]
    require(raw[HEADER.size:start] == struct.pack('<Q20s4x', len(BUILD_ID), BUILD_ID),
            'physical profile build ID differs')
    counters = start+h[3]*PROFILE.size
    names = counters+h[5]*8
    end = names+h[12]
    require(len(raw) == end+(-end % 8) and not any(raw[end:]), 'physical profile length or padding differs')
    data = memoryview(raw)[start:counters]
    require(sha256(data).hexdigest() == DATA_SHA and sha256(raw[names:end]).hexdigest() == NAMES_SHA,
            'physical profile records or names differ from the executable')
    return data, memoryview(raw)[counters:names], h[13]-UINT64


def branches(mapping, values):
    """Evaluate the validated mapping's expression DAG in one block only."""
    expressions = mapping['expressions']
    require(mapping['counter_ids'] == list(range(len(values))) and len(expressions) <= 9,
            'unsupported physical counter expression domain')
    resolved = {0: 0, **{(i << 2) | 1: n for i, n in enumerate(values)}}

    def evaluate(encoded, depth=0):
        if encoded in resolved:
            return resolved[encoded]
        index, tag = divmod(encoded, 4)
        require(depth < len(expressions) and tag in (2, 3) and 0 <= index < len(expressions),
                'invalid or cyclic physical expression')
        first, second = expressions[index]
        left, right = evaluate(first, depth+1), evaluate(second, depth+1)
        result = left-right if tag == 2 else left+right
        require(0 <= result < UINT64, 'physical counter expression underflow or overflow')
        resolved[encoded] = result
        return result

    pairs = [[evaluate(r['true_counter']), evaluate(r['false_counter'])]
             for r in mapping['regions'] if r['kind'] == 4]
    require(all(sum(pair) <= values[0] for pair in pairs), 'branch count exceeds physical function entries')
    return pairs


def read(raw, disposition):
    """Use only the four symbols from a validated mapping disposition."""
    require(disposition['binary_sha256'] == BINARY_SHA, 'wrong physical profile executable')
    data, counters, delta = sections(raw)
    results = {}
    for symbol, row in disposition['functions'].items():
        mapping = row['live_mapping']
        copies = []
        for block in row['physical_counter_records']:
            index = block['physical_record']
            require(0 <= index < len(data)//PROFILE.size, 'physical record exceeds available data')
            ref, cfg, pointer, count = PROFILE.unpack_from(data, index*PROFILE.size)
            first = index*PROFILE.size + pointer - delta
            require(ref == int(mapping['name_ref'], 16) and cfg == int(mapping['cfg'], 16)
                    and block['cfg'] == mapping['cfg'] and count == block['count']
                    and first == block['first_counter']*8 and 0 <= first <= len(counters)-8*count,
                    'physical counter record attribution differs')
            values = struct.unpack_from(f'<{count}Q', counters, first)
            copies.append(dict(physical_record=index, counters=list(values), branches=branches(mapping, values)))
        results[symbol] = copies
    return results
