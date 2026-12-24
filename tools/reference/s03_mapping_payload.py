"""Read the bounded LLVM 23.1.5 mapping subset used by the four S03 aliases.

This is metadata reconciliation, not an MC/DC collector. Unsupported formats,
expansions and MC/DC regions remain unsupported rather than being approximated.
"""

from hashlib import md5, sha256
import posixpath
from struct import Struct
import zlib

from compare_policy_lists import require


HEADER = Struct('<4I')
FUNCTION = Struct('<QIQQ')
VERSION = 6  # LLVM CovMapVersion::Version7, encoded as zero-based value 6.
MAX_FILENAMES = 16 * 1024 * 1024
UINT32 = 2**32 - 1


class Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def uint(self, maximum=UINT32):
        start = self.offset
        value = shift = 0
        while self.offset < len(self.data) and shift <= 63:
            byte = self.data[self.offset]
            self.offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                require(value <= maximum and (self.offset == start + 1 or byte != 0),
                        'invalid or noncanonical mapping integer')
                return value
            shift += 7
        raise ValueError('truncated or overflowing mapping integer')

    def take(self, size):
        end = self.offset + size
        require(0 <= size <= end <= len(self.data), 'truncated mapping data')
        result = self.data[self.offset:end]
        self.offset = end
        return result

    def done(self):
        require(self.offset == len(self.data), 'trailing mapping data')


def filename_table(record):
    require(len(record) >= HEADER.size, 'truncated filename header')
    count, size, coverage, version = HEADER.unpack_from(record)
    require(count == coverage == 0 and version == VERSION and
            0 < size == len(record) - HEADER.size, 'unsupported filename header')
    payload = record[HEADER.size:]
    reader = Reader(payload)
    files = reader.uint(len(payload))
    require(files > 0, 'empty filename table')
    uncompressed = reader.uint(MAX_FILENAMES)
    compressed = reader.uint(len(payload))
    if compressed:
        packed = reader.take(compressed)
        reader.done()
        try:
            stream = zlib.decompressobj()
            names = stream.decompress(packed, uncompressed + 1)
        except zlib.error as error:
            raise ValueError('invalid filename compression') from error
        require(stream.eof and not stream.unused_data and not stream.unconsumed_tail and
                len(names) == uncompressed, 'filename compression size differs')
    else:
        names = reader.take(uncompressed)
        reader.done()
    reader = Reader(names)
    decoded = []
    for _ in range(files):
        raw = reader.take(reader.uint(len(names)))
        try:
            name = raw.decode('utf-8')
        except UnicodeDecodeError as error:
            raise ValueError('invalid filename encoding') from error
        require(name and '\0' not in name, 'invalid mapping filename')
        decoded.append(name)
    reader.done()
    require(posixpath.isabs(decoded[0]), 'mapping compilation directory is not absolute')
    paths = [decoded[0], *[posixpath.normpath(posixpath.join(decoded[0], name)) for name in decoded[1:]]]
    # This is LLVM's non-security NameRef identifier, not a cryptographic claim.
    reference = int.from_bytes(md5(payload, usedforsecurity=False).digest()[:8], 'little')
    return dict(reference=f'0x{reference:016x}', sha256=sha256(record).hexdigest(), paths=paths)


def filename_tables(section):
    result = {}
    offset = 0
    while offset < len(section):
        require(offset + HEADER.size <= len(section), 'truncated filename section')
        _, size, _, _ = HEADER.unpack_from(section, offset)
        end = offset + HEADER.size + size
        require(end <= len(section), 'truncated filename table')
        record = section[offset:end]
        table = filename_table(record)
        key = table['reference']
        if key in result:
            require(result[key]['record_hex'] == record.hex(), 'conflicting filename reference')
            result[key]['section_offsets'].append(offset)
        else:
            result[key] = dict(section_offsets=[offset], record_hex=record.hex(), **table)
        aligned = min((end + 7) & ~7, len(section))
        require(not any(section[end:aligned]), 'nonzero filename alignment padding')
        offset = aligned
    return result


def decode_mapping(record, table):
    require(len(record) >= FUNCTION.size, 'truncated function mapping header')
    name, size, cfg, reference = FUNCTION.unpack_from(record)
    require(size == len(record) - FUNCTION.size and size > 0 and
            f'0x{reference:016x}' == table['reference'], 'function mapping identity differs')
    reader = Reader(record[FUNCTION.size:])
    files = reader.uint(len(reader.data))
    require(files == 1, 'unsupported expanded or multi-file mapping')
    file_index = reader.uint(len(table['paths']) - 1)
    path = table['paths'][file_index]
    count = reader.uint(len(reader.data))
    expressions = [(reader.uint(), reader.uint()) for _ in range(count)]
    expression_kinds = {}
    counter_ids = set()

    def counter(value):
        tag = value & 3
        index = value >> 2
        if tag == 0:
            require(value == 0, 'noncanonical zero counter')
        elif tag == 1:
            counter_ids.add(index)
        else:
            require(index < len(expressions), 'mapping expression index exceeds table')
            require(expression_kinds.setdefault(index, tag) == tag,
                    'mapping expression has conflicting operations')

    for operands in expressions:
        for value in operands:
            counter(value)
    regions = []
    line = 0
    for _ in range(reader.uint(len(reader.data))):
        encoded = reader.uint()
        kind, first, second = 0, encoded, 0
        if encoded & 3 == 0:
            require(not encoded & 4, 'unsupported expansion region')
            kind = encoded >> 3
            require(kind in (0, 2, 4), 'unsupported mapping region kind')
            first = 0
            if kind == 4:
                first, second = reader.uint(), reader.uint()
        counter(first)
        counter(second)
        delta, column, length, stop = (reader.uint() for _ in range(4))
        line += delta
        require(line <= UINT32 and line + length <= UINT32, 'mapping line overflow')
        if stop & (1 << 31):
            require(kind == 0, 'gap flag on a non-code region')
            kind = 3
            stop &= ~(1 << 31)
        if column == stop == 0:
            column, stop = 1, UINT32
        span = [line, column, line + length, stop]
        require(line > 0 and column > 0 and stop > 0 and tuple(span[:2]) <= tuple(span[2:]),
                'invalid mapping source span')
        regions.append(dict(kind=kind, span=span, true_counter=first, false_counter=second))
    reader.done()

    # Expressions may refer forward, but a cycle cannot represent a counter.
    active, completed = set(), set()

    for initial in range(len(expressions)):
        if initial in completed:
            continue
        pending = [(initial, False)]
        while pending:
            index, leaving = pending.pop()
            if leaving:
                active.remove(index)
                completed.add(index)
                continue
            if index in completed:
                continue
            require(index not in active, 'cyclic mapping expression')
            active.add(index)
            pending.append((index, True))
            pending.extend((value >> 2, False) for value in reversed(expressions[index])
                           if value & 3 in (2, 3))
    return dict(name_ref=f'0x{name:016x}', cfg=f'0x{cfg:016x}',
                filename_reference=f'0x{reference:016x}', filename_index=file_index,
                source_path=path, expressions=[list(row) for row in expressions],
                counter_ids=sorted(counter_ids), regions=regions)
