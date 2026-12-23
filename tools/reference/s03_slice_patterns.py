"""Preserve the distinction between an aggregate pattern and its implicit checks."""

import json
import re

from compare_policy_lists import require
from compare_resolver_validation import same_record
from verify_s03_matrix import sha


SOURCE = 'tools/decision-coverage/source-inventory/fixtures/slice_enum_patterns.rs'
INPUTS = (SOURCE, 'tools/decision-coverage/s03_slice_patterns.py', 'tools/reference/s03_slice_patterns.py',
          'tools/decision-coverage/s03_counter_inventory.py')
FLAGS = ['--edition=2024', '-Copt-level=3', '-Ccodegen-units=16']
INSTRUMENTATION = ['-Cinstrument-coverage', '-Zcoverage-options=condition']
EMIT = ['--emit=llvm-ir,link']
SITES = {'pattern': ('pattern_shape', 0, '[Record::Subnet(value)]'),
         'length': ('explicit_shape', 0, 'options.len() != 1'),
         'variant': ('explicit_shape', 1, 'Record::Subnet(value)')}
EXPECTED = {
    'single-subnet': ('17 17\n', ([1, 0, 1], [0, 1, 1], [1, 0, 1])),
    'single-other': ('0 0\n', ([0, 1, 1], [0, 1, 1], [0, 1, 1])),
    'two-subnets': ('0 0\n', ([0, 1, 1], [1, 0, 1], [0, 0, 1])),
    'two-mixed': ('0 0\n', ([0, 1, 1], [1, 0, 1], [0, 0, 1])),
    'empty': ('0 0\n', ([0, 1, 1], [1, 0, 1], [0, 0, 1])),
}
REVIEW = 'diagnostic observer evidence; independent qualification review pending'
SCOPE = 'aggregate slice/enum pattern only; daemon implicit conditions remain unobserved'


def inputs(root):
    return {path: sha(root/path) for path in INPUTS}


def source_span(root, function, guard):
    lines = (root/SOURCE).read_text().splitlines()
    start, = [index for index, line in enumerate(lines) if line.startswith(f'fn {function}(')]
    stop = next((index for index in range(start+1, len(lines)) if lines[index].startswith('fn ')), len(lines))
    matches = [(index, lines[index].index(guard)) for index in range(start+1, stop) if guard in lines[index]]
    require(len(matches) == 1, 'slice observer source guard differs')
    line, column = matches[0]
    return [line+1, column+1, line+1, column+1+len(guard)]


def ir_structure(text, symbol):
    """Inspect this pinned control function, not arbitrary LLVM IR semantics."""
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith('define ') and f'@{symbol}(' in line]
    require(len(starts) == 1, 'slice observer IR function is missing or ambiguous')
    start, = starts
    ends = [index for index in range(start+1, len(lines)) if lines[index] == '}']
    require(ends, 'slice observer IR function is truncated')
    definitions, conditions, updates = {}, [], []
    block = None
    for line in lines[start+1:ends[0]]:
        label = re.match(r'^([a-zA-Z0-9_.]+):', line)
        if label:
            block = label[1]
        definition = re.match(r'\s*%([a-zA-Z0-9_.]+) = (.*)', line)
        if definition:
            definitions[definition[1]] = definition[2]
        condition = re.match(r'\s*br i1 %([a-zA-Z0-9_.]+), label %([a-zA-Z0-9_.]+), label %([a-zA-Z0-9_.]+)', line)
        if condition:
            conditions.append((block, *condition.groups()))
        if 'atomicrmw add' in line:
            require('__profc_'+symbol in line and 'i64 1 monotonic' in line,
                    'slice observer IR counter owner or increment differs')
            updates.append(block)
    require(len(conditions) == 2, 'slice observer IR does not have two implicit conditional branches')
    entry, length, variant_block, failure = conditions[0]
    second_block, _, true, false = conditions[1]
    require(re.fullmatch(r'icmp eq i64 %options[.]1, 1', definitions.get(length, '')) is not None
            and second_block == variant_block and failure in (true, false),
            'slice observer IR has unsupported implicit guard topology')
    success = false if true == failure else true
    require(len(updates) == 2 and updates.count(entry) == updates.count(success) == 1,
            'slice observer IR counters do not observe only entry and full success')
    return dict(conditional_branches=len(conditions), counter_updates=len(updates),
                length_equals_one=True, sequential_guards=True, shared_failure_destination=True)


def validate(root, base, data):
    counters = json.loads((root/'evidence/s03/current/counters.json').read_bytes())
    require(data['schema'] == 'technitiumdns-rs.s03-slice-enum-observer.v1'
            and data['inputs'] == inputs(root) and data['compiler'] == base['compiler']
            and data['stable_compiler'].startswith('rustc 1.99.1 ')
            and data['flags'] == FLAGS and data['instrumentation'] == INSTRUMENTATION
            and data['nightly_emit'] == EMIT and data['llvm_cov_sha256'] == base['llvm_cov_sha256']
            and data['llvm_profdata_sha256'] == counters['llvm_profdata_sha256']
            and data['daemon_binary_sha256'] == base['binary_sha256']
            and data['review_status'] == REVIEW and data['scope_status'] == SCOPE
            and data['release_denominator'] is None and data['release_coverage_percent'] is None
            and data['daemon_implicit_conditions'] is None and data['daemon_coverage_credit'] is None,
            'slice observer provenance or qualification claim differs')
    for field in ('binary_sha256', 'ordinary_sha256'):
        require(re.fullmatch('[a-f0-9]{64}', data[field]) is not None, 'slice observer artifact digest differs')
    require(data['binary_sha256'] != data['ordinary_sha256'], 'slice observer build identities alias')
    require(data['sites'].keys() == SITES.keys() and data['records'].keys() == {'pattern_shape', 'explicit_shape'},
            'slice observer function or site set differs')
    for name, (function, index, guard) in SITES.items():
        site = data['sites'][name]
        record = data['records'][function]
        require(site.keys() == {'symbol', 'branch_index', 'span'} and site['symbol'] == record['symbol']
                and re.search(rf'{len(function)}{function}$', site['symbol']) is not None
                and type(site['branch_index']) is int and site['branch_index'] == index
                and same_record(site['span'], source_span(root, function, guard)),
                'slice observer actual source occurrence differs')
        require(type(record['counters']) is int and record['counters'] == (2 if function == 'pattern_shape' else 3)
                and re.fullmatch('0x[0-9a-f]{16}', record['cfg']) is not None and int(record['cfg'], 16) != 0,
                'slice observer raw counter identity differs')
    ir = data['pattern_ir']
    require(ir['symbol'] == data['records']['pattern_shape']['symbol']
            and re.fullmatch('[a-zA-Z0-9_.-]+[.]ll', ir['module']) is not None
            and re.fullmatch('[a-f0-9]{64}', ir['sha256']) is not None
            and same_record(ir['structure'], dict(conditional_branches=2, counter_updates=2,
                                                  length_equals_one=True, sequential_guards=True,
                                                  shared_failure_destination=True)),
            'slice observer implicit control flow differs')
    require(len(data['trials']) == 2, 'slice observer requires both trials')
    profiles = set()
    for trial in data['trials']:
        require(trial.keys() == EXPECTED.keys(), 'slice observer cases differ')
        for case, row in trial.items():
            stdout, counts = EXPECTED[case]
            wanted = dict(exit=0, stdout=stdout, stderr='')
            require(same_record(row['outcome'], wanted) and same_record(row['ordinary'], wanted),
                    'slice observer application outcome differs')
            digest = row['profile_sha256']
            require(re.fullmatch('[a-f0-9]{64}', digest) is not None and digest not in profiles,
                    'slice observer profile reused or invalid')
            profiles.add(digest)
            require(row['counts'].keys() == SITES.keys()
                    and all(same_record(row['counts'][site], values)
                            for site, values in zip(SITES, counts, strict=True)),
                    'slice observer aggregate, separate or skipped observation differs')
    return 20
