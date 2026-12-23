"""Reconcile the pinned Linux daemon's LLVM mappings with its linked counters."""

import argparse
from collections import Counter, defaultdict
from hashlib import md5
import json
from pathlib import Path
import re
from struct import Struct
import subprocess

from compare_policy_lists import require
from verify_s03_matrix import sha, slots


# LLVM coverage mapping v6 and the pinned nightly's x86-64 InstrProfData
# layout. Reject layout changes instead of guessing at a record stride.
FUNCTION = Struct('<QIQQ')
PROFILE = Struct('<QQq32xI12x')
SECTIONS = ('__llvm_covfun', '__llvm_prf_data', '__llvm_prf_cnts')


def selected(base):
    result = {}
    for key, (_, row) in slots(base).items():
        name = row['compiled_occurrence']
        # LLVM's NameRef is the low 64 bits of the MD5 name identifier.
        ref = md5(name.encode(), usedforsecurity=False).digest()[:8].hex()
        symbol, keys = result.setdefault(ref, (name, []))
        require(symbol == name, 'ambiguous S03 LLVM name reference')
        keys.append(key)
    return {ref: keys for ref, (_, keys) in result.items()}


def extract(binary, tool):
    output = subprocess.run([tool, '--elf-output-style=JSON', '--sections', binary],
                            check=True, capture_output=True)
    obj, = json.loads(output.stdout)
    require(not output.stderr and obj['FileSummary']['Format'] == 'elf64-x86-64', 'unexpected S03 ELF format')
    sections = {}
    with binary.open('rb') as image:
        for entry in obj['Sections']:
            section = entry['Section']
            name = section['Name']['Name']
            if name in SECTIONS:
                image.seek(section['Offset'])
                data = image.read(section['Size'])
                require(name not in sections and len(data) == section['Size'] > 0, 'invalid S03 LLVM section')
                sections[name] = (section['Address'], data)
    require(set(sections) == set(SECTIONS), 'missing S03 LLVM section')
    return [sections[name] for name in SECTIONS]


def reconcile(symbols, sections):
    (_, functions), (address, records), (start, counters) = sections
    mappings, ranges = {}, defaultdict(list)
    offset = 0
    while offset < len(functions):
        name, size, cfg, _ = FUNCTION.unpack_from(functions, offset)
        ref = name.to_bytes(8, 'little').hex()
        end = offset + FUNCTION.size + size
        require(size and end <= len(functions), 'truncated LLVM coverage mapping')
        if ref in symbols:
            require(ref not in mappings and cfg, 'ambiguous LLVM coverage mapping')
            mappings[ref] = f'0x{cfg:016x}'
        offset = (end + 7) & ~7
    require(mappings.keys() == symbols.keys(), 'missing S03 coverage mapping')

    # Check every record, including non-S03 symbols. Relative counter
    # pointers must partition the entire linked array with no gaps or aliasing.
    blocks = []
    for index, (name, cfg, delta, count) in enumerate(PROFILE.iter_unpack(records)):
        first = address + index * PROFILE.size + delta - start
        require(first >= 0 and not first % 8 and count > 0, 'invalid linked counter pointer')
        blocks.append((first, count))
        ref = name.to_bytes(8, 'little').hex()
        if ref in symbols:
            require(mappings[ref] == f'0x{cfg:016x}', 'linked control-flow hash differs')
            ranges[ref].append([first // 8, count])
    cursor = 0
    for first, count in sorted(blocks):
        require(first == cursor, 'linked counter gap or overlap')
        cursor += count * 8
    require(cursor == len(counters), 'incomplete linked counter layout')
    return dict(profile_records=len(blocks), counters=cursor // 8,
                symbols={ref: dict(cfg=mappings[ref], blocks=ranges[ref]) for ref in symbols})


def validate_linked(base, census, report):
    require(report['binary_sha256'] == base['binary_sha256'] and report['collector_sha256'] == sha(Path(__file__))
            and re.fullmatch('[0-9a-f]{64}', report['llvm_readobj_sha256'])
            and report['profile_records'] == 47512 and report['counters'] == 94417,
            'S03 linked counter inputs differ')
    symbols = selected(base)
    require(report['symbols'].keys() == symbols.keys(), 'S03 linked symbols differ')
    used = set()
    measured, missing = Counter(), []
    for (ref, keys), raw in zip(symbols.items(), census['records'], strict=True):
        row = report['symbols'][ref]
        require(raw['slots'] == keys and re.fullmatch('0x[0-9a-f]{16}', row['cfg'])
                and int(row['cfg'], 16) and isinstance(row['blocks'], list), 'S03 linked mapping differs')
        blocks = row['blocks']
        # A matching shape is a lead for caller review, never an alias.
        shape = row['cfg'], tuple(key.split('.')[0] for key in keys)
        if raw['counters'] is None:
            require(not blocks, 'S03 linked counters absent from profiles')
            missing.append(shape)
            continue
        measured[shape] += 1
        cfg, count, copies = raw['counters']
        require(row['cfg'] == cfg and len(blocks) == copies, 'S03 linked counter identity differs')
        for first, size in blocks:
            require(type(first) is int and type(size) is int and size == count
                    and 0 <= first < first + size <= report['counters'], 'S03 linked counter range differs')
            block = range(first, first + size)
            require(used.isdisjoint(block), 'S03 linked counters overlap')
            used.update(block)
    require(Counter(measured[shape] for shape in missing) == {1: 22, 3: 3},
            'S03 counterless symbol comparison differs')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    base = json.loads((args.directory / 'map.json').read_bytes())
    require(sha(args.binary) == base['binary_sha256'], 'S03 linked binary differs')
    sysroot = subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip()
    tool = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-readobj'
    report = dict(binary_sha256=base['binary_sha256'], collector_sha256=sha(Path(__file__)),
                  llvm_readobj_sha256=sha(tool), **reconcile(selected(base), extract(args.binary, tool)))
    validate_linked(base, json.loads((args.directory / 'counters.json').read_bytes()), report)
    target = args.directory / 'linked.json'
    data = json.dumps(report, indent=2) + '\n'
    if args.replay:
        require(target.read_text() == data, 'S03 linked counter replay differs')
    else:
        target.write_text(data)
