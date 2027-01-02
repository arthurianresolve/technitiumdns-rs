"""Validate pre-cfg source syntax facts without turning them into a denominator."""

from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import shlex

from compare_policy_lists import require
from compare_resolver_validation import same_record
from runtime_source import validate_runtime_source
from s03_release_inventory import FILE_TABLE, file_census
from s03_pattern_syntax import PATTERNS, check_shape, pattern_totals
from verify_s03_matrix import sha


TOOL = 'tools/decision-coverage/source-inventory'
INPUTS = (TOOL + '/Cargo.toml', TOOL + '/Cargo.lock', TOOL + '/src/main.rs', TOOL + '/src/pattern.rs',
          'tools/decision-coverage/s03_source_syntax.py', 'tools/reference/s03_source_syntax.py',
          'tools/reference/s03_pattern_syntax.py',
          FILE_TABLE, 'evidence/s03/current/release-inventory.json')
SCHEMA = 'technitiumdns-rs.s03-source-syntax.v2'
PARSER_SCHEMA = 'tdns-source-inventory.v2'
PATTERN_STATUS = 'structural syntax only; typed refutability and compiled checks unresolved'
DECISIONS = {'if_condition', 'while_condition', 'match_guard', 'boolean_return', 'boolean_value'}
KINDS = DECISIONS | {'function', 'closure', 'async_block', 'conditional_method', 'macro', 'attribute',
                     'propagation', 'for_loop', 'match', 'match_pattern', 'let_else', 'loop', 'break',
                     'unparsed_expression', 'unparsed_item', 'negation', 'condition_pattern',
                     'function_body', 'repeat_region'}
SUPPORT = {
    'function': 'types, cfg and callable ownership require resolution',
    'closure': 'inferred closure types are unresolved',
    'async_block': 'async return type and generated state machine unresolved',
    'conditional_method': 'callee type and conditional semantics unresolved',
    'macro': 'macro expansion is not inventoried',
    'attribute': 'cfg selection and generated code unresolved',
    'propagation': 'propagated exit requires an occurrence observer',
    'for_loop': 'iterator progress and exit unresolved',
    'match': 'pattern arms and discriminant require qualification',
    'match_pattern': 'pattern observation requires qualification',
    'condition_pattern': 'pattern observation requires qualification',
    'let_else': 'pattern observation requires qualification',
    'unparsed_expression': 'unparsed syntax',
    'unparsed_item': 'unparsed syntax',
    'negation': 'operand and output types unresolved',
    'function_body': 'syntax containment only; invocation and build participation require review',
    'repeat_region': 'repetition containment only; iteration and exit require review',
}


def inputs(root):
    return {path: sha(root / path) for path in INPUTS}


def dep_info_sources_relocated(root, binary, text):
    text = text.replace(chr(92) + chr(10), '').strip()
    require(chr(10) not in text and ': ' in text, 'S03 retained dep-info format differs')
    target, body = text.split(': ', 1)
    targets = shlex.split(target)
    expected_captured_suffix = ('.reference', 's03-inventory', 'target', 'release', 'tdnsd')
    expected_local_suffix = ('target', 'release', 'tdnsd')
    require(len(targets) == 1, 'S03 retained dep-info target differs')
    captured_target = Path(targets[0])
    local_binary = binary.resolve()
    require(captured_target.is_absolute() and captured_target.parts[-5:] == expected_captured_suffix and
            local_binary.is_relative_to(root/'.reference') and local_binary.parts[-3:] == expected_local_suffix,
            'S03 relocated dep-info build layout differs')
    captured_root = captured_target.parents[4]
    result = []
    for token in shlex.split(body):
        path = Path(token)
        if not path.is_absolute():
            continue
        try:
            relative = path.relative_to(captured_root)
        except ValueError:
            continue
        if relative.parts and relative.parts[0] == 'crates' and relative.suffix == '.rs':
            require('..' not in relative.parts, 'S03 relocated dep-info source escapes checkout')
            result.append(relative.as_posix())
    require(result and len(result) == len(set(result)), 'S03 retained dep-info source set differs')
    return sorted(result)


def dep_info_sources(root, binary, text, *, allow_relocated_artifact=False):
    if allow_relocated_artifact:
        return dep_info_sources_relocated(root, binary, text)
    text = text.replace('\\\n', '').strip()
    require('\n' not in text and ': ' in text, 'S03 retained dep-info format differs')
    target, body = text.split(': ', 1)
    targets = shlex.split(target)
    require(targets == [str(binary.resolve())], 'S03 retained dep-info target differs')
    result = []
    for token in shlex.split(body):
        path = Path(token).resolve()
        if path.is_relative_to(root / 'crates') and path.suffix == '.rs':
            result.append(path.relative_to(root).as_posix())
    require(result and len(result) == len(set(result)), 'S03 retained dep-info source set differs')
    return sorted(result)


class Source:
    def __init__(self, data):
        data.decode()
        self.data = data
        self.lines = [0, *(i+1 for i, byte in enumerate(data) if byte == 10)]

    def location(self, value):
        require(set(value) == {'bytes', 'span'} and isinstance(value['bytes'], list) and len(value['bytes']) == 2
                and all(type(n) is int for n in value['bytes']) and isinstance(value['span'], list)
                and len(value['span']) == 4 and all(type(n) is int for n in value['span']),
                'S03 source syntax location fields differ')
        start, end = value['bytes']
        require(0 <= start < end <= len(self.data), 'S03 source syntax byte range differs')
        require(all(offset == len(self.data) or self.data[offset] & 0xC0 != 0x80 for offset in (start, end)),
                'S03 source syntax splits a UTF-8 character')
        coordinates = []
        for offset in (start, end):
            line = bisect_right(self.lines, offset) - 1
            coordinates.extend((line+1, offset-self.lines[line]+1))
        require(value['span'] == coordinates, 'S03 source syntax byte columns differ')
        return start, end


def check_tree(source, tree, parent=None):
    require(isinstance(tree, dict) and set(tree) == {'location', 'node'} and isinstance(tree['node'], dict)
            and 'op' in tree['node'], 'S03 syntax tree fields differ')
    start, end = source.location(tree['location'])
    if parent is not None:
        require(parent[0] <= start < end <= parent[1], 'S03 syntax child exceeds its source expression')
    node = tree['node']
    operator = node['op']
    if operator == 'atom':
        require(set(node) == {'op'}, 'S03 source atom fields differ')
    elif operator == 'pattern':
        require(node == dict(op='pattern', support='pattern observation requires qualification'),
                'S03 source pattern cannot claim observer support')
    else:
        require(operator in ('and', 'or', 'not', 'group') and set(node) == {'op', 'children'}
                and isinstance(node['children'], list) and len(node['children']) == (2 if operator in ('and', 'or') else 1),
                'S03 source Boolean tree arity differs')
        previous = start
        for child in node['children']:
            check_tree(source, child, (start, end))
            a, b = source.location(child['location'])
            require(a >= previous, 'S03 syntax operand order differs')
            previous = b


def check_detail(kind, detail):
    if kind in ('loop', 'break'):
        require(detail is None, 'S03 source exit metadata differs')
        return
    fields = {'support'}
    if kind in ('function', 'conditional_method'):
        fields.add('name')
    if kind in ('macro', 'attribute'):
        fields.add('path')
    if kind in ('function', 'closure'):
        fields.add('explicit_bool_output')
    if kind == 'function_body':
        fields.update(('name', 'signature', 'asynchronous'))
    if kind == 'repeat_region':
        fields.add('construct')
    if kind in PATTERNS:
        fields.add('shape')
    require(isinstance(detail, dict) and set(detail) == fields and detail['support'] == SUPPORT[kind],
            'S03 source construct cannot claim resolved support')
    require(all(isinstance(detail[key], str) and detail[key].strip() for key in fields & {'name', 'path'})
            and ('explicit_bool_output' not in fields or type(detail['explicit_bool_output']) is bool),
            'S03 source construct metadata differs')
    if kind == 'function_body':
        require(type(detail['asynchronous']) is bool and isinstance(detail['signature'], dict),
                'S03 function body metadata differs')
    if kind == 'repeat_region':
        require(detail['construct'] in ('for', 'while', 'loop'), 'S03 repetition construct differs')


def record_id(path, row):
    start, end = row['location']['bytes']
    return f'{path}:{start}-{end}:{row["kind"]}'


def totals(files):
    counts = Counter(row['kind'] for file in files.values() for row in file['records'])
    return dict(files=len(files), records=sum(counts.values()), by_kind=dict(sorted(counts.items())))


def validate(root, base, release, data):
    require(data['schema'] == SCHEMA and data['pattern_status'] == PATTERN_STATUS
            and data['review_status'] == 'pending independent tool and source review'
            and data['scope_status'] == 'before cfg and macro expansion; no critical denominator'
            and data['measurement_status'] == 'no runtime observation or condition-pair credit'
            and data['dep_info_status'] == 'retained compiler input list; build reproduction gap remains'
            and data['source_commit'] == base['commit'] and data['binary_sha256'] == base['binary_sha256']
            and data['inputs'] == inputs(root) and data['parser']['syn'] == '3.0.6'
            and data['parser']['qualification_status'] == 'engineering controls passed; independent review pending'
            and data['parser']['rustc'].startswith('rustc 1.99.1 ')
            and re.fullmatch('[a-f0-9]{64}', data['parser']['sha256'])
            and re.fullmatch('[a-f0-9]{64}', data['dep_info_sha256'])
            and data['release_critical_denominator'] is None and data['release_coverage_percent'] is None,
            'S03 source syntax inputs or claim differ')
    validate_runtime_source(data['source_snapshot'], root, base['commit'])
    census = file_census(root, base['commit'])
    project = {path for path in census if path.startswith('crates/')}
    require(data['files'].keys() == project, 'S03 source syntax file universe differs')
    retained = data['retained_compiler_inputs']
    require(retained == sorted(set(retained)) and set(release['files']) <= set(retained) <= project,
            'S03 retained compiler input boundary differs')
    identities = set()
    for path, file in data['files'].items():
        require(file['source_sha256'] == sha(root / path) and file['llvm_file_records'] == census[path]
                and (type(file['llvm_file_records']) is int or file['llvm_file_records'] is None),
                'S03 source syntax file snapshot differs')
        source = Source((root / path).read_bytes())
        functions = {tuple(row['location']['bytes']): row for row in file['records'] if row['kind'] == 'function'}
        bodies = set()
        previous = None
        for row in file['records']:
            require(set(row) == {'id', 'kind', 'location', 'detail', 'source_sha256'} and row['kind'] in KINDS,
                    'S03 source syntax record fields differ')
            a, b = source.location(row['location'])
            order = a, b, row['kind']
            require((previous is None or order > previous) and row['id'] == record_id(path, row)
                    and row['id'] not in identities,
                    'S03 source syntax identity, order or occurrence differs')
            previous = order
            identities.add(row['id'])
            require(row['source_sha256'] == sha256(source.data[a:b]).hexdigest(), 'S03 source syntax occurrence source differs')
            if row['kind'] in DECISIONS:
                require(same_record(row['detail']['location'], row['location']), 'S03 source decision span differs')
                check_tree(source, row['detail'])
            else:
                check_detail(row['kind'], row['detail'])
                if row['kind'] in PATTERNS:
                    try:
                        check_shape(source, row['detail']['shape'])
                    except ValueError as error:
                        raise ValueError(f"{row['id']}: {error}") from error
                    require(same_record(row['detail']['shape']['location'], row['location']),
                            'S03 pattern root differs from its source fact')
                if row['kind'] == 'propagation':
                    require(source.data[a:b] == b'?', 'S03 source propagation token differs')
                if row['kind'] == 'function_body':
                    signature = source.location(row['detail']['signature'])
                    require(signature in functions and signature not in bodies
                            and functions[signature]['detail']['name'] == row['detail']['name']
                            and signature[1] <= a and source.data[a:b].startswith(b'{')
                            and source.data[a:b].endswith(b'}'), 'S03 function body binding differs')
                    bodies.add(signature)
    require(same_record(data['totals'], totals(data['files'])), 'S03 source syntax totals differ')
    require(same_record(data['pattern_totals'], pattern_totals(data['files'])), 'S03 pattern structure totals differ')
    return data['totals']
