"""Observe mapping, symbol and counter presence without inferring exclusions."""

from collections import defaultdict
from hashlib import md5
import json
import re
import subprocess

from compare_policy_lists import require
from s03_linked_counters import FUNCTION, PROFILE, extract
from verify_s03_matrix import sha


FIXTURES = 'tools/decision-coverage/source-inventory/fixtures/link_gc'
INPUTS = (FIXTURES+'/library.rs', FIXTURES+'/main.rs',
          'tools/decision-coverage/s03_link_diagnostics.py', 'tools/reference/s03_link_diagnostics.py',
          'tools/reference/s03_linked_counters.py', 'evidence/s03/current/release-inventory.json')
MODES = {'discarded': [], 'resident': ['--cfg=retain_unused'], 'called': ['--cfg=call_unused']}
FUNCTIONS = ('retained', 'inlined', 'removed')
FLAGS = ['--edition=2024', '-Copt-level=3', '-Ccodegen-units=16']
INSTRUMENTATION = ['-Cinstrument-coverage', '-Zcoverage-options=condition']
REVIEW = 'diagnostic control evidence; independent review pending'
SCOPE = 'section, symbol and profile-presence observations; no function exclusion'


def inputs(root):
    return {path: sha(root/path) for path in INPUTS}


def control_span(root, name):
    lines = (root/FIXTURES/'library.rs').read_text().splitlines()
    headers = [i for i, line in enumerate(lines) if line.startswith(f'pub fn {name}(')]
    require(len(headers) == 1, 'link-diagnostic control source function differs')
    index = headers[0]+1
    expression = 'std::hint::black_box(value)'
    require(lines[index].strip().startswith('if '+expression), 'link-diagnostic source guard differs')
    column = lines[index].index(expression)+1
    return [index+1, column, index+1, column+len(expression)]


def inspect(binary, tool, names):
    """Retain zero-hash mappings alongside their live same-name counterparts."""
    refs = {md5(name.encode(), usedforsecurity=False).digest()[:8].hex(): name for name in names}
    require(len(refs) == len(names), 'ambiguous link-diagnostic LLVM name reference')
    (_, mappings), (address, records), (start, counters) = extract(binary, tool)
    found, blocks = defaultdict(list), defaultdict(list)
    offset = 0
    while offset < len(mappings):
        require(offset+FUNCTION.size <= len(mappings), 'truncated diagnostic mapping header')
        name, size, cfg, _ = FUNCTION.unpack_from(mappings, offset)
        end = offset+FUNCTION.size+size
        require(size > 0 and end <= len(mappings), 'truncated diagnostic mapping body')
        ref = name.to_bytes(8, 'little').hex()
        if ref in refs:
            found[ref].append(f'0x{cfg:016x}')
        offset = (end+7) & ~7
    require(set(found) == set(refs), 'diagnostic coverage mappings missing')
    ranges = []
    for index, (name, cfg, delta, count) in enumerate(PROFILE.iter_unpack(records)):
        first = address+index*PROFILE.size+delta-start
        require(first >= 0 and first % 8 == 0 and count > 0, 'invalid diagnostic counter range')
        ranges.append((first, count))
        ref = name.to_bytes(8, 'little').hex()
        if ref in refs:
            require(f'0x{cfg:016x}' in found[ref], 'diagnostic profile CFG differs from mapping')
            blocks[ref].append([first//8, count])
    cursor = 0
    for first, count in sorted(ranges):
        require(first == cursor, 'diagnostic counters overlap or have gaps')
        cursor += count*8
    require(cursor == len(counters), 'diagnostic counter array not fully reconciled')
    result = subprocess.run([tool, '--elf-output-style=JSON', '--sections', '--symbols', binary],
                            capture_output=True, check=True)
    require(not result.stderr, 'unexpected symbol-reader diagnostics')
    obj, = json.loads(result.stdout)
    require(any(row['Section']['Name']['Name'] == '.symtab' for row in obj['Sections']),
            'diagnostic executable has no full symbol table')
    symbols = {row['Symbol']['Name']['Name'] for row in obj['Symbols']
               if row['Symbol']['Type']['Name'] == 'Function'
               and row['Symbol']['Section']['Name'] != 'Undefined'}
    return dict(profile_records=len(ranges), counters=cursor//8,
                functions={name: dict(name_ref=ref, coverage_cfgs=found[ref], counter_blocks=blocks[ref],
                                      code_symbol=name in symbols) for ref, name in refs.items()})


def validate_static(data, names=None):
    require(type(data['profile_records']) is int and data['profile_records'] > 0
            and type(data['counters']) is int and data['counters'] > 0
            and isinstance(data['functions'], dict), 'diagnostic static totals differ')
    used = set()
    for name, row in data['functions'].items():
        symbol = names[name] if names is not None else name
        require(row['name_ref'] == md5(symbol.encode(), usedforsecurity=False).digest()[:8].hex()
                and type(row['code_symbol']) is bool and isinstance(row['coverage_cfgs'], list)
                and all(re.fullmatch('0x[0-9a-f]{16}', cfg) for cfg in row['coverage_cfgs'])
                and len([cfg for cfg in row['coverage_cfgs'] if cfg != '0x0000000000000000']) == 1,
                'diagnostic mapping identity differs')
        for first, size in row['counter_blocks']:
            require(type(first) is int and type(size) is int and size > 0
                    and 0 <= first < first+size <= data['counters'], 'diagnostic selected counter bounds differ')
            block = set(range(first, first+size))
            require(used.isdisjoint(block), 'diagnostic selected counters alias')
            used.update(block)
    require(sum(len(row['counter_blocks']) for row in data['functions'].values()) <= data['profile_records'],
            'diagnostic selected record total exceeds the ELF inventory')


def validate(root, base, data):
    release = json.loads((root/'evidence/s03/current/release-inventory.json').read_bytes())
    linked = json.loads((root/'evidence/s03/current/linked.json').read_bytes())
    counters = json.loads((root/'evidence/s03/current/counters.json').read_bytes())
    require(data['schema'] == 'technitiumdns-rs.s03-link-diagnostics.v1'
            and data['inputs'] == inputs(root) and data['compiler'] == base['compiler']
            and data['stable_compiler'].startswith('rustc 1.99.1 ')
            and data['flags'] == FLAGS and data['instrumentation'] == INSTRUMENTATION
            and data['llvm_readobj_sha256'] == linked['llvm_readobj_sha256']
            and data['llvm_cov_sha256'] == base['llvm_cov_sha256']
            and data['llvm_profdata_sha256'] == counters['llvm_profdata_sha256']
            and data['review_status'] == REVIEW and data['scope_status'] == SCOPE
            and data['release_denominator'] is None and data['release_coverage_percent'] is None,
            'link-diagnostic provenance or coverage claim differs')
    require(data['controls'].keys() == MODES.keys(), 'link-diagnostic configurations differ')
    symbols = None
    mappings = None
    profiles = set()
    for mode, control in data['controls'].items():
        require(control['cfg'] == MODES[mode], 'link-diagnostic build configuration differs')
        functions = control['static']['functions']
        require(functions.keys() == set(FUNCTIONS), 'link-diagnostic function set differs')
        current = {name: row['symbol'] for name, row in control['identities'].items()}
        require(current.keys() == set(FUNCTIONS) and (symbols is None or symbols == current),
                'link-diagnostic library symbol identities differ across configurations')
        require(all(re.search(rf'{len(name)}{name}$', symbol) is not None for name, symbol in current.items()),
                'link-diagnostic library source ownership differs')
        validate_static(control['static'], current)
        for name, identity in control['identities'].items():
            require(set(identity) == {'symbol', 'branch_index', 'span'}
                    and type(identity['branch_index']) is int and identity['branch_index'] == 0
                    and identity['span'] == control_span(root, name)
                    and all(type(value) is int for value in identity['span']),
                    'link-diagnostic control source span or index differs')
            row = functions[name]
            require(len(row['coverage_cfgs']) == (2 if name == 'inlined' else 1)
                    and len(row['counter_blocks']) == (0 if name == 'removed' and mode == 'discarded' else 1)
                    and all(size == 2 for _, size in row['counter_blocks']),
                    'link-diagnostic control counter or mapping multiplicity differs')
        current_maps = {name: row['coverage_cfgs'] for name, row in functions.items()}
        require(mappings is None or mappings == current_maps, 'link-diagnostic source CFG changed across link configurations')
        mappings = current_maps
        require(all(re.fullmatch('[a-f0-9]{64}', control[field]) for field in ('binary_sha256', 'ordinary_sha256'))
                and control['binary_sha256'] != control['ordinary_sha256'], 'link-diagnostic build identity differs')
        symbols = current
        for name, row in functions.items():
            require(row['name_ref'] == md5(current[name].encode(), usedforsecurity=False).digest()[:8].hex(),
                    'link-diagnostic canonical name reference differs')
        # The static reader is keyed by full symbols. The collector stores
        # control rows under their short fixture names for comparison only.
        require(functions['retained']['code_symbol'] and not functions['inlined']['code_symbol']
                and functions['inlined']['counter_blocks'] and functions['retained']['counter_blocks'],
                'link-diagnostic inlining control differs')
        require(bool(functions['removed']['counter_blocks']) is (mode != 'discarded')
                and functions['removed']['code_symbol'] is (mode != 'discarded'),
                'link-diagnostic retained/discarded control differs')
        require(('0x0000000000000000' in functions['inlined']['coverage_cfgs']),
                'link-diagnostic live and zero-hash mapping control differs')
        expected_sections = ['.text']
        if mode == 'discarded':
            expected_sections.extend(['.text.'+current['removed'], '__llvm_prf_cnts', '__llvm_prf_data'])
        require(control['discarded_project_sections'] == sorted(expected_sections),
                'link-diagnostic linker removal evidence differs')
        require(len(control['trials']) == 2, 'link-diagnostic requires two trials')
        for trial in control['trials']:
            require(trial.keys() == {'true', 'false'}, 'link-diagnostic cases differ')
            for case, row in trial.items():
                expected = (23 if case == 'true' else 33) if mode == 'called' else (10 if case == 'true' else 16)
                require(row['outcome'] == row['ordinary'] == dict(exit=0, stdout=str(expected)+'\n', stderr='')
                        and all(type(row[label]['exit']) is int for label in ('outcome', 'ordinary')),
                        'link-diagnostic application outcome differs')
                require(row['profile_sha256'] not in profiles
                        and re.fullmatch('[a-f0-9]{64}', row['profile_sha256']),
                        'link-diagnostic profile reused or invalid')
                profiles.add(row['profile_sha256'])
                require(row['counts'].keys() == set(FUNCTIONS), 'link-diagnostic count set differs')
                expected_counts = [1, 0, 1] if case == 'true' else [0, 1, 1]
                for name, counts in row['counts'].items():
                    wanted = expected_counts if name != 'removed' or mode == 'called' else ([0, 0, 0] if mode == 'resident' else None)
                    require(counts == wanted and (counts is None or all(type(value) is int for value in counts)),
                            'link-diagnostic absent, zero or evaluated observation differs')
    daemon = data['daemon']
    require(daemon['binary_sha256'] == base['binary_sha256'], 'link-diagnostic daemon identity differs')
    validate_static(daemon['static'])
    require(daemon['static']['profile_records'] == release['linked']['profile_records']
            and daemon['static']['counters'] == release['linked']['counters'], 'diagnostic daemon layout differs')
    require(daemon['static']['functions'].keys() == release['functions'].keys(),
            'link-diagnostic daemon function set differs')
    for name, row in daemon['static']['functions'].items():
        prior = release['linked']['symbols'][row['name_ref']]
        require(row['counter_blocks'] == prior['blocks'] and prior['cfg'] in row['coverage_cfgs'],
                'link-diagnostic daemon linked inventory differs')
    return 24
