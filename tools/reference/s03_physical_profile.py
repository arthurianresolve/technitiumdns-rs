"""Audit individual LLVM 23 raw counter blocks before merging profiles.

Limited to explicitly pinned Linux x86_64 images. No
projection of a merged function count onto a physical copy is permitted.
"""

from dataclasses import dataclass
from hashlib import sha256
import struct

from compare_policy_lists import require
from s03_linked_counters import PROFILE


# Raw v11 header, one padded GNU build ID, and the linked data and name
# sections. Only the two relocated address fields vary across processes.
HEADER = struct.Struct('<19Q')
UINT64 = 2**64


@dataclass(frozen=True)
class Layout:
    records: int
    counters: int
    names: int
    counter_delta: int
    address_delta: int
    build_id: bytes
    data_sha: str
    names_sha: str


LAYOUTS = {
    '374c5b92165dbe46ef0cf494018d0f41174b292f3ac8b6d5a16ce6dd08a78d9c': Layout(
        50792, 101697, 1207402, 0xc6a08, 0x12f1580, bytes.fromhex('3a2ef794f5a5ce1bd48981225784b85515e960fe'),
        '514bd602ba55554aca82118cda5543f90259a0b8d1930ed0a182456f36f80e3a',
        '03c1348a8c15ec4b4a2d6140765fa8a392f7afc65fb5a220a9435f4d80b26481'),
    'd9a9bc6ca2cd1b0b9077e59a4462b3e1091412f82f9fdbbf6138c88bdd6a50c4': Layout(
        50773, 101666, 1204631, 0xc6910, 0x12ec3d8, bytes.fromhex('5ad2e80945ccbda43f6dcb7f3695e9eda2324e9d'),
        '79eb56e00f822878ad7af8490e05bd96b7bbec614ca82af640e69f70afe29fc1',
        '6d74a0b985e23afca403d1e4fbd9bc3760fb12b5ef964c4360fb5a2c5d0738c2'),
    '82353f22f09665cbae0f2f9e0697f0d1cd0c3d65fa2d7745ef076a89b824bf06': Layout(
        50092, 100148, 1198359, 0xc39a0, 0x12a1ad8, bytes.fromhex('74c3451f69fea6776be6067f57c2d2678bfff24c'),
        'b501721a6a5741b907bbd511114cd753c55c12a8add33c2fdea3ae7ad5ce1935',
        '4f548a527b9b9128403ee524214dcd4b62b5f00a6387efdd188357359910bde5'),
    '63f631dc962a1a533bec64971075fa79843605486918467d740a65e38e5ccd3c': Layout(
        49908, 99669, 1194851, 0xc2aa8, 0x1279980, bytes.fromhex('cddc8ddf7e6368533b8cb414d6bd1b160323291a'),
        '6efb57a87932574b80e5defe49f1960892cf37fdee47ae63815b84f3ae6ddeca',
        'd0cde254f1ec816f5b56bd9dfb618a53f79e41e0fae3c1784a8e60c55402d6ef'),
    '582ebd57c158ab51bbfe91ef5b940fc1ee8844e1f99e9f28af161301427c142e': Layout(
        49999, 99835, 1195731, 0xc2fd8, 0x12809e8, bytes.fromhex('10c3ab1af85d54b0f6570b796c8d64b241a32e3b'),
        '67be190b21472640721dbc4bf94a281208c51c3cc354f7cafb5e6f0cbca5b71d',
        '888ea5bac00a81741f4ca68fbffe6583097ec2b5e7efd6fac55c42ada0b241c1'),
    'b8d7a14217985e72d5cefdeed9aadcc6a171dde37da1a55265abb417648c3fae': Layout(
        50772, 101581, 1209503, 0xc6668, 0x12e58d8, bytes.fromhex('794a8871e4d283c98aa0fc450d98448e7848a35c'),
        '6a009c415a16413cb7f8318871b9162908c0d8d349de18b947f9e13a32aadbcd',
        'cf4d480ed6758b6afdfbacb719ccfdab06c90d27a2b5f738a816e87b97ecf2b5'),
    '05f4df737ba9c9f996afbb5dd18473a289791ab07666d24dc8905c79e3a86992': Layout(
        50783, 101650, 1207025, 0xc6890, 0x12ea950, bytes.fromhex('60860583797520680e7528ba649cbe32ddea0646'),
        '9e804bc362117468b091e70ffb0b8335b9a77e9f1f015bb7e2fac56a493a14da',
        '86765cbaa01c38a2c35d1d6c0183a0943b8e58e48c51756dd982c598636bc8b3'),
}


def sections(raw, binary_sha):
    require(binary_sha in LAYOUTS, 'wrong physical profile executable')
    layout = LAYOUTS[binary_sha]
    require(len(raw) >= HEADER.size, 'truncated physical profile header')
    h = HEADER.unpack_from(raw)
    require(h[:14] == (0xff6c70726f667281, 11, 32, layout.records, 0, layout.counters,
                       0, 0, 0, 0, 0, 0, layout.names,
                       UINT64 - layout.counter_delta) and h[16:] == (0, 0, 2)
            and h[15] > 0 and (h[14]+h[15]) % UINT64 == UINT64 - layout.address_delta,
            'unsupported physical profile layout')
    start = HEADER.size+h[2]
    require(raw[HEADER.size:start] == struct.pack('<Q20s4x', len(layout.build_id), layout.build_id),
            'physical profile build ID differs')
    counters = start+h[3]*PROFILE.size
    names = counters+h[5]*8
    end = names+h[12]
    require(len(raw) == end+(-end % 8) and not any(raw[end:]), 'physical profile length or padding differs')
    data = memoryview(raw)[start:counters]
    require(sha256(data).hexdigest() == layout.data_sha and sha256(raw[names:end]).hexdigest() == layout.names_sha,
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
    """Use only symbols from a validated mapping disposition."""
    data, counters, delta = sections(raw, disposition['binary_sha256'])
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
