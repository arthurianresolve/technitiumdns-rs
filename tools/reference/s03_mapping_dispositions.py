"""Reconcile the fresh cohort's four duplicate names without transferring counts."""

import argparse
import copy
import gzip
from hashlib import md5, sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from compare_policy_lists import require
from runtime_source import validate_runtime_source
from s03_mapping_payload import FUNCTION, decode_mapping, filename_table, filename_tables


ROOT = Path(__file__).resolve().parents[2]
from s03_cohort import INVENTORY
REPORT = INVENTORY.parent/'mapping-dispositions.json'
TOOLS = ('tools/reference/s03_mapping_payload.py', 'tools/reference/s03_mapping_dispositions.py',
         'tools/decision-coverage/s03_refresh_inventory.py', 'tools/reference/s03_linked_counters.py')
UPSTREAM = {
    'reader': dict(version='llvmorg-23.1.5', blob='e89efe09d49e819d3b7c15424b4e87e74b704445',
                   path='llvm/lib/ProfileData/Coverage/CoverageMappingReader.cpp'),
    'format': dict(version='llvmorg-23.1.5', blob='a664b6b5fa56064ff00d73b84dc51e1f883aa447',
                   path='llvm/include/llvm/ProfileData/Coverage/CoverageMapping.h'),
}
SCOPE = 'mapping metadata only; no observations, accepted pairs, exclusions or denominator credit'


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def hexadecimal(value):
    require(type(value) is str and len(value) % 2 == 0 and re.fullmatch('[a-f0-9]+', value),
            'mapping record is not canonical hexadecimal')
    return bytes.fromhex(value)


def inventory(path=None):
    selected = INVENTORY if path is None else Path(path)
    data = json.loads(gzip.decompress(selected.read_bytes()))
    validate_runtime_source(data['build']['runtime_source'], ROOT, data['build']['source_commit'])
    return data


def derive(base, tables, records):
    selected = {name: row for name, row in base['functions'].items() if len(row['linked']['mappings']) > 1}
    require(set(records) == set(selected), 'duplicate-name census differs')
    decoded_tables = {}
    for reference, item in tables.items():
        require(set(item) == {'section_offsets', 'record_hex'} and item['section_offsets'] and
                all(type(n) is int and n >= 0 for n in item['section_offsets']) and
                item['section_offsets'] == sorted(set(item['section_offsets'])), 'filename table identity differs')
        decoded = filename_table(hexadecimal(item['record_hex']))
        require(reference == decoded['reference'], 'filename reference differs')
        decoded_tables[reference] = decoded
    functions, used = {}, set()
    for name, original in selected.items():
        mappings = original['linked']['mappings']
        require(len(records[name]) == len(mappings) == 2, 'unsupported mapping multiplicity')
        decoded = []
        source_paths = {row['path'] for row in original['branches']}
        require(len(source_paths) == 1, 'unsupported multi-source duplicate function')
        path, = source_paths
        for item, expected in zip(records[name], mappings, strict=True):
            require(set(item) == {'section_offset', 'record_hex'} and
                    type(item['section_offset']) is int and item['section_offset'] == expected['section_offset'],
                    'function record offset differs')
            raw = hexadecimal(item['record_hex'])
            require(sha256(raw).hexdigest() == expected['mapping_sha256'], 'function record digest differs')
            name_ref, _, _, reference = FUNCTION.unpack_from(raw)
            require(name_ref.to_bytes(8, 'little').hex() == original['name_ref'] ==
                    md5(name.encode(), usedforsecurity=False).digest()[:8].hex(), 'function NameRef differs')
            reference = f'0x{reference:016x}'
            require(reference in decoded_tables, 'filename table missing')
            used.add(reference)
            row = decode_mapping(raw, decoded_tables[reference])
            require(row['cfg'] == expected['cfg'] and row['source_path'].endswith('/'+path),
                    'decoded CFG or source file differs')
            branches = [r for r in row['regions'] if r['kind'] == 4]
            require([r['span'] for r in branches] == [r['span'] for r in original['branches']],
                    'decoded branch occurrences differ from exported inventory')
            row['source_path'] = path
            row['section_offset'] = item['section_offset']
            decoded.append(row)
        live = [r for r in decoded if int(r['cfg'], 16)]
        placeholders = [r for r in decoded if not int(r['cfg'], 16)]
        require(len(live) == len(placeholders) == 1, 'multiple or missing measurable CFGs')
        live, = live
        placeholder, = placeholders
        require(not placeholder['expressions'] and not placeholder['counter_ids'] and
                all(r['true_counter'] == r['false_counter'] == 0 for r in placeholder['regions']),
                'zero-CFG mapping is not a zero-counter placeholder')
        physical = original['linked']['counter_records']
        require(physical and all(r['cfg'] == live['cfg'] and type(r['count']) is int and r['count'] > 0
                                 for r in physical) and
                live['counter_ids'] and max(live['counter_ids']) < min(r['count'] for r in physical),
                'physical counter identity or expression bounds differ')
        functions[name] = dict(source_path=path, live_mapping=live, placeholder_mapping=placeholder,
                               physical_counter_records=physical,
                               physical_attribution=('one physical counter block; no observation credit' if len(physical) == 1 else
                                   'duplicate physical counter blocks; per-copy evaluation attribution remains open'),
                               branch_indices=[r['branch_index'] for r in original['branches']])
    require(used == set(tables), 'unrelated filename table supplied')
    totals = dict(duplicate_mapping_names=len(functions),
                  explained_zero_counter_placeholders=len(functions),
                  exported_branches=sum(len(r['branch_indices']) for r in functions.values()),
                  unique_physical_symbols=sum(len(r['physical_counter_records']) == 1 for r in functions.values()),
                  duplicate_physical_symbols=sum(len(r['physical_counter_records']) > 1 for r in functions.values()),
                  counterless_functions_retained=base['totals']['counterless_functions'])
    return functions, totals


def validate(report, inventory_path=None):
    fields = {'schema', 'case', 'scope', 'review_status', 'inventory_sha256', 'binary_sha256',
              'runtime_source', 'tool_sha256', 'format_sources', 'filename_tables', 'mapping_records',
              'functions', 'totals', 'accepted_pair_credit', 'release_critical_denominator', 'release_coverage_percent'}
    require(set(report) == fields and type(report['schema']) is int and report['schema'] == 1 and
            report['case'] == 'S03-MAPPING-DISPOSITION-001' and report['scope'] == SCOPE and
            report['review_status'] == 'pending independent format, source and mapping review' and
            type(report['accepted_pair_credit']) is int and report['accepted_pair_credit'] == 0 and
            report['release_critical_denominator'] is report['release_coverage_percent'] is None,
            'mapping disposition scope or credit differs')
    selected_inventory = INVENTORY if inventory_path is None else Path(inventory_path)
    base = inventory(selected_inventory)
    require(report['inventory_sha256'] == sha(selected_inventory) and
            report['binary_sha256'] == base['build']['binary_sha256'] and
            same(report['runtime_source'], base['build']['runtime_source']) and
            report['tool_sha256'] == {p: sha(ROOT/p) for p in TOOLS} and report['format_sources'] == UPSTREAM,
            'mapping disposition inputs differ')
    functions, totals = derive(base, report['filename_tables'], report['mapping_records'])
    require(same(report['functions'], functions) and same(report['totals'], totals),
            'mapping disposition or physical attribution differs')
    return totals


def collect(work, inventory_path=None):
    selected_inventory = INVENTORY if inventory_path is None else Path(inventory_path)
    base = inventory(selected_inventory)
    binary = work/'target/release/tdnsd'
    require(sha(binary) == base['build']['binary_sha256'], 'mapping executable differs')
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    require(all(sha(llvm/name) == value for name, value in base['build']['llvm_sha256'].items()), 'LLVM tools differ')
    require(sha(ROOT/TOOLS[2]) == base['collector_sha256'] and
            sha(ROOT/TOOLS[3]) == base['helper_sha256'][TOOLS[3]], 'retained counter reader source differs')
    sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
    from s03_refresh_inventory import linked_inventory
    from s03_linked_counters import extract
    selected = {row['name_ref']: name for name, row in base['functions'].items()
                if len(row['linked']['mappings']) > 1}
    linked = linked_inventory(selected, extract(binary, llvm/'llvm-readobj'))
    require(same({key: linked[key] for key in ('profile_records', 'counters')}, base['linked_totals']) and
            all(same(linked['symbols'][reference], base['functions'][name]['linked'])
                for reference, name in selected.items()), 'raw physical counter layout differs from inventory')
    objects, = json.loads(subprocess.check_output([llvm/'llvm-readobj', '--elf-output-style=JSON', '--sections', binary]))
    require(objects['FileSummary']['Format'] == 'elf64-x86-64', 'mapping ELF format differs')
    sections = {}
    with binary.open('rb') as image:
        for entry in objects['Sections']:
            row = entry['Section']
            name = row['Name']['Name']
            if name in ('__llvm_covfun', '__llvm_covmap'):
                require(name not in sections, 'duplicate ELF mapping section')
                image.seek(row['Offset'])
                sections[name] = image.read(row['Size'])
                require(len(sections[name]) == row['Size'], 'truncated ELF mapping section')
    require(set(sections) == {'__llvm_covfun', '__llvm_covmap'}, 'ELF mapping section missing')
    all_tables = filename_tables(sections['__llvm_covmap'])
    records, used = {}, set()
    for name, row in base['functions'].items():
        if len(row['linked']['mappings']) < 2:
            continue
        records[name] = []
        for mapping in row['linked']['mappings']:
            offset = mapping['section_offset']
            _, size, _, reference = FUNCTION.unpack_from(sections['__llvm_covfun'], offset)
            raw = sections['__llvm_covfun'][offset:offset+FUNCTION.size+size]
            records[name].append(dict(section_offset=offset, record_hex=raw.hex()))
            used.add(f'0x{reference:016x}')
    tables = {reference: {k: all_tables[reference][k] for k in ('section_offsets', 'record_hex')}
              for reference in sorted(used)}
    functions, totals = derive(base, tables, records)
    return dict(schema=1, case='S03-MAPPING-DISPOSITION-001', scope=SCOPE,
                review_status='pending independent format, source and mapping review',
                inventory_sha256=sha(selected_inventory), binary_sha256=base['build']['binary_sha256'],
                runtime_source=base['build']['runtime_source'], tool_sha256={p: sha(ROOT/p) for p in TOOLS},
                format_sources=UPSTREAM, filename_tables=tables, mapping_records=records,
                functions=functions, totals=totals, accepted_pair_credit=0,
                release_critical_denominator=None, release_coverage_percent=None)


def controls(report, inventory_path=None):
    validate(report, inventory_path)
    name = next(iter(report['mapping_records']))
    mutations = [lambda r: r['mapping_records'].pop(name),
                 lambda r: r['mapping_records'][name].pop(),
                 lambda r: r['mapping_records'][name][0].update(section_offset=True),
                 lambda r: r['mapping_records'][name][0].update(record_hex='00'),
                 lambda r: r['filename_tables'].pop(next(iter(r['filename_tables']))),
                 lambda r: r['functions'][name]['physical_counter_records'].clear(),
                 lambda r: r['functions'][name].update(physical_attribution='all copies covered'),
                 lambda r: r['functions'][name]['branch_indices'].__setitem__(0, True),
                 lambda r: r.update(accepted_pair_credit=9),
                 lambda r: r.update(release_critical_denominator=9),
                 lambda r: r.update(release_coverage_percent=100),
                 lambda r: r.update(review_status='approved'),
                 lambda r: r.update(binary_sha256='0'*64)]
    for mutation in mutations:
        altered = copy.deepcopy(report)
        mutation(altered)
        try:
            validate(altered, inventory_path)
        except ValueError:
            continue
        raise ValueError('mapping disposition mutation was credited')
    return len(mutations)


def verify(inventory_path=None, report_path=None):
    selected_report = REPORT if report_path is None else Path(report_path)
    return validate(json.loads(selected_report.read_bytes()), inventory_path)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--inventory', type=Path, default=INVENTORY,
                        help='compressed inventory used by the selected mapping record')
    parser.add_argument('--output', type=Path, default=REPORT,
                        help='mapping record to write or verify')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    selected_inventory = args.inventory.resolve()
    selected_report = args.output.resolve()
    if args.write:
        require(args.work is not None, 'write requires the retained raw build')
        report = collect(args.work.resolve(), selected_inventory)
        validate(report, selected_inventory)
        selected_report.write_text(json.dumps(report, indent=2)+'\n')
    else:
        report = json.loads(selected_report.read_bytes())
        print(validate(report, selected_inventory), controls(report, selected_inventory),
              'rejection controls passed; no pair or denominator credit')
        if args.work:
            require(same(collect(args.work.resolve(), selected_inventory), report),
                    'raw ELF reconstruction differs')
            print('Raw ELF mapping and filename-table reconstruction matches; independent review remains open')
