#!/usr/bin/env python3
"""Validate the new inventory without transferring historical pair credit."""
import argparse
from collections import Counter, defaultdict
import copy
from functools import lru_cache
import gzip
from hashlib import md5, sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from runtime_source import validate_runtime_source
from s03_pattern_syntax import PATTERNS, check_shape
from s03_source_syntax import DECISIONS, KINDS, Source, check_detail, check_tree, record_id

ROOT = Path(__file__).resolve().parents[2]
from s03_cohort import INVENTORY as REPORT, PREVIOUS


def require(value, message):
    if not value:
        raise ValueError(message)


def uint(value):
    return type(value) is int and value >= 0


@lru_cache(maxsize=256)
def source(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)


def validate(report, *, require_current=True):
    require(set(report) == {'schema', 'build', 'collector_sha256', 'parser_sha256', 'parser_source_sha256',
                           'helper_sha256', 'status', 'review_status', 'occurrence_status', 'release_critical_denominator',
                           'release_coverage_percent', 'historical_pair_credit', 'new_pair_credit', 'retained_compiler_inputs',
                           'dep_info_sha256', 'files', 'vendor_files', 'sites', 'functions', 'linked_totals', 'totals'} and
            report['schema'] == 'technitiumdns-rs.s03-refresh-inventory.v1' and
            report['status'] == 'inventory only; current critical denominator and every new pair remain unaccepted' and
            report['review_status'] == 'pending independent source, tool, mapping and observer review' and
            report['occurrence_status'] == 'LLVM-export branch indices; multiple CFG records remain unresolved and uncredited' and
            report['release_critical_denominator'] is report['release_coverage_percent'] is None and
            type(report['historical_pair_credit']) is type(report['new_pair_credit']) is int and
            report['historical_pair_credit'] == report['new_pair_credit'] == 0, 'coverage or review claim differs')
    build = report['build']; commit = build['source_commit']
    require(type(build['schema']) is int and build['schema'] == 1 and
            type(build['runtime_source']['schema']) is int, 'build schema requires integers')
    parser_artifact = 'parser-target/debug/tdns-source-inventory'
    parser_digest = report['parser_sha256']
    retained_digests = build.get('retained_sha256')
    require(isinstance(parser_digest, str) and re.fullmatch('[a-f0-9]{64}', parser_digest) and
            isinstance(retained_digests, dict),
            'parser executable identity is malformed')
    retained_parser_digest = retained_digests.get(parser_artifact)
    require((retained_parser_digest is None and not require_current) or
            retained_parser_digest == parser_digest,
            'parser executable is not bound to the retained build')
    validate_runtime_source(build['runtime_source'], ROOT, commit, require_current=require_current)
    require(build['flags'] == '-C instrument-coverage -Z coverage-options=condition' and
            build['configuration'] == 'Linux x86_64 default-feature optimized tdnsd; optional condition mapper; no pair or denominator credit' and
            build['compiler'].startswith('rustc 1.102.0-nightly (5b7b37aef 2026-11-08)'), 'configuration or compiler differs')
    def tool_bytes(path):
        """Use current tool inputs for qualification and pinned inputs for archives."""
        return (ROOT/path).read_bytes() if require_current else source(commit, path)

    require(report['collector_sha256'] == sha256(tool_bytes('tools/decision-coverage/s03_refresh_inventory.py')).hexdigest(),
            'collector source differs')
    expected_helpers = {'tools/decision-coverage/s03_reconcile.py', 'tools/reference/s03_linked_counters.py',
                        'tools/reference/s03_source_syntax.py', 'tools/reference/runtime_source.py'}
    if require_current:
        parser_root = ROOT/'tools/decision-coverage/source-inventory'
        expected_parser = {str(p.relative_to(ROOT)) for p in parser_root.rglob('*') if p.is_file()
                           and 'target' not in p.relative_to(parser_root).parts
                           and p.suffix in ('.rs', '.toml', '.lock')}
    else:
        parser_paths = subprocess.check_output(
            ['git', 'ls-tree', '-r', '--name-only', commit, '--',
             'tools/decision-coverage/source-inventory'], cwd=ROOT, text=True
        ).splitlines()
        expected_parser = {path for path in parser_paths
                           if 'target' not in Path(path).parts
                           and Path(path).suffix in ('.rs', '.toml', '.lock')}
    require(set(report['helper_sha256']) == expected_helpers and set(report['parser_source_sha256']) == expected_parser,
            'tool source inventory missing')
    for group in ('helper_sha256', 'parser_source_sha256'):
        for path, digest in report[group].items():
            require(digest == sha256(tool_bytes(path)).hexdigest(), 'tool source input differs')
    paths = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', commit, '--', 'crates'], cwd=ROOT, text=True).splitlines()
    require(set(report['files']) == {p for p in paths if p.endswith('.rs')}, 'source file universe differs')
    retained = report['retained_compiler_inputs']
    require(retained == sorted(set(retained)) and set(retained) <= set(report['files']) and
            re.fullmatch('[a-f0-9]{64}', report['dep_info_sha256']), 'compiler input inventory differs')
    require(set(report['linked_totals']) == {'profile_records', 'counters'} and
            all(uint(v) and v > 0 for v in report['linked_totals'].values()), 'linked totals require positive integers')
    kinds = Counter(); sources = {}; ids = set()
    for path, file in report['files'].items():
        content = source(commit, path); src = Source(content); sources[path] = src
        require(file['source_sha256'] == sha256(content).hexdigest() and
                (file['llvm_file_records'] is None or uint(file['llvm_file_records'])) and
                type(file['retained_compiler_input']) is bool and file['retained_compiler_input'] == (path in retained) and
                (file['llvm_file_records'] is None or file['retained_compiler_input']) and
                file['classification'] == 'unreviewed pre-cfg source; no exclusion or pair credit' and
                file['proposed_owners'], 'source snapshot or classification differs')
        previous = None
        functions = {tuple(r['location']['bytes']): r for r in file['source_facts'] if r['kind'] == 'function'}
        bodies = set()
        for row in file['source_facts']:
            require(set(row) == {'id', 'kind', 'location', 'detail', 'source_sha256'} and row['kind'] in KINDS,
                    'source fact schema differs')
            start, end = src.location(row['location']); order = start, end, row['kind']
            require((previous is None or order > previous) and row['id'] == record_id(path, row) and row['id'] not in ids,
                    'source fact identity/order differs')
            previous = order; ids.add(row['id']); kinds[row['kind']] += 1
            require(row['source_sha256'] == sha256(content[start:end]).hexdigest(), 'source occurrence differs')
            if row['kind'] in DECISIONS:
                require(row['detail']['location'] == row['location'], 'decision span differs')
                check_tree(src, row['detail'])
            else:
                check_detail(row['kind'], row['detail'])
                if row['kind'] in PATTERNS:
                    check_shape(src, row['detail']['shape'])
                    require(row['detail']['shape']['location'] == row['location'], 'pattern root differs')
                if row['kind'] == 'propagation':
                    require(content[start:end] == b'?', 'propagation token differs')
                if row['kind'] == 'function_body':
                    signature = src.location(row['detail']['signature'])
                    require(signature in functions and signature not in bodies and
                            functions[signature]['detail']['name'] == row['detail']['name'] and
                            signature[1] <= start and content[start:end].startswith(b'{') and content[start:end].endswith(b'}'),
                            'function body binding differs')
                    bodies.add(signature)
    require(report['vendor_files'], 'vendor boundary inventory missing')
    for path, file in report['vendor_files'].items():
        require(path.startswith('vendor/') and '..' not in Path(path).parts and
                file['source_sha256'] == sha256(source(commit, path)).hexdigest() and uint(file['llvm_file_records']) and
                file['classification'] == 'vendor/project-owned patch boundary review required', 'vendor input or ownership claim differs')
    occurrences = defaultdict(list); physical = set(); ranges = []
    for name, function in report['functions'].items():
        require(function['name_ref'] == md5(name.encode(), usedforsecurity=False).digest()[:8].hex() and
                uint(function['startup_entries']), 'function identity or entries differ')
        linked = function['linked']; mappings = linked['mappings']; records = linked['counter_records']
        require(mappings and all(re.fullmatch('0x[0-9a-f]{16}', m['cfg']) and uint(m['section_offset']) and
                                re.fullmatch('[0-9a-f]{64}', m['mapping_sha256']) for m in mappings), 'coverage mapping metadata differs')
        require(len({m['section_offset'] for m in mappings}) == len(mappings), 'mapping record was merged or duplicated')
        expected = ('ambiguous; exported branches are not assigned to a CFG copy' if len(mappings) != 1 else
                    'single coverage record; no pair credit')
        require(linked['attribution'] == expected, 'CFG attribution claim differs')
        expected = ('startup only; no isolated behavior or independence credit' if records else
                    'no linked counter record; not measured zero or excluded')
        require(function['measurement_status'] == expected, 'missing counter claimed as coverage')
        for record in records:
            require(any(record['cfg'] == m['cfg'] for m in mappings) and
                    all(uint(record[k]) for k in ('first_counter', 'count', 'physical_record')) and record['count'] > 0 and
                    record['physical_record'] < report['linked_totals']['profile_records'] and record['physical_record'] not in physical and
                    record['first_counter']+record['count'] <= report['linked_totals']['counters'], 'counter record identity/range differs')
            physical.add(record['physical_record']); ranges.append((record['first_counter'], record['count']))
        indices = set()
        for branch in function['branches']:
            require(uint(branch['branch_index']) and branch['branch_index'] not in indices and
                    len(branch['span']) == 4 and all(type(n) is int and n >= 1 for n in branch['span']) and
                    uint(branch['startup_true']) and uint(branch['startup_false']), 'branch occurrence/count differs')
            indices.add(branch['branch_index'])
            occurrences[branch['path'], *branch['span']].append([name, branch['branch_index']])
    cursor = 0
    for first, count in sorted(ranges):
        require(first >= cursor, 'selected counter ranges overlap'); cursor = first+count
    sites = set(); file_counts = Counter()
    for site in report['sites']:
        key = site['path'], *site['span']
        require(key not in sites and len(site['span']) == 4 and all(type(v) is int and v >= 1 for v in site['span']), 'site identity differs')
        sites.add(key); path = site['path']; span = site['span']; src = sources[path]
        require(span[0] <= span[2] <= len(src.lines), 'site exceeds source')
        start, end = src.lines[span[0]-1]+span[1]-1, src.lines[span[2]-1]+span[3]-1
        src.location(dict(bytes=[start, end], span=span))
        require(site['compiled_occurrences'] == sorted(occurrences[key]) and
                len(site['named_folded_records']) == len(set(site['named_folded_records'])) and
                uint(site['llvm_file_records']) and uint(site['unresolved_file_records']) and
                site['llvm_file_records'] == len(site['compiled_occurrences'])+len(site['named_folded_records'])+site['unresolved_file_records'],
                'file/function/fold reconciliation differs')
        file_counts[path] += site['llvm_file_records']
    require(set(occurrences) <= sites, 'exported occurrence missing from file inventory')
    for path, file in report['files'].items():
        require(file_counts[path] == (file['llvm_file_records'] or 0), 'file census differs')
    totals = dict(source_files=len(report['files']), source_facts=sum(kinds.values()), source_kinds=dict(kinds),
                  retained_compiler_inputs=len(retained),
                  emitted_project_files=sum(f['llvm_file_records'] is not None for f in report['files'].values()),
                  llvm_file_records=sum(s['llvm_file_records'] for s in report['sites']), spans=len(sites),
                  compiled_occurrences=sum(len(s['compiled_occurrences']) for s in report['sites']),
                  named_folded_records=sum(len(s['named_folded_records']) for s in report['sites']),
                  unresolved_file_records=sum(s['unresolved_file_records'] for s in report['sites']),
                  branch_functions=len(report['functions']),
                  ambiguous_mapping_functions=sum(len(f['linked']['mappings']) != 1 for f in report['functions'].values()),
                  counterless_functions=sum(not f['linked']['counter_records'] for f in report['functions'].values()))
    require(all(uint(n) for n in report['totals'].values() if type(n) is not dict) and report['totals'] == totals,
            'inventory totals differ')
    return totals


def controls(report):
    validate(report)
    file = next(iter(report['files']))
    with_counter = next(name for name, f in report['functions'].items() if f['linked']['counter_records'])
    ambiguous = next(name for name, f in report['functions'].items() if len(f['linked']['mappings']) > 1)
    vendor = next(iter(report['vendor_files']))
    changes = [lambda r: r.update(new_pair_credit=1),
               lambda r: r.update(historical_pair_credit=False),
               lambda r: r.update(release_critical_denominator=0),
               lambda r: r.update(release_coverage_percent=0),
               lambda r: r.update(independent_review='approved'),
               lambda r: r['files'].pop(file),
               lambda r: r['files'][file].update(source_sha256='0'*64),
               lambda r: r['files'][file].update(retained_compiler_input=1),
               lambda r: r['sites'][0].update(unresolved_file_records=True),
               lambda r: r['sites'][0]['compiled_occurrences'].append(['invented function', 0]),
               lambda r: r['functions'][with_counter]['linked']['counter_records'][0].update(count=True),
               lambda r: r['functions'][ambiguous]['linked'].update(attribution='single coverage record; no pair credit'),
               lambda r: r['vendor_files'][vendor].update(classification='excluded'),
               lambda r: r.update(helper_sha256={}),
               lambda r: r['linked_totals'].update(profile_records=True)]
    for change in changes:
        altered = copy.deepcopy(report); change(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('inventory mutation was credited')
    return len(changes)


ARCHIVES = (
    (ROOT/'evidence/s03/current-refresh-b142287c', 'a3858a9343a9db450f180f766d0b57026eb9166d26841379170926f8f27692b3'),
    (ROOT/'evidence/s03/current-refresh-6dff0228', 'b90317fac9827c79507d497f2f2ecfd0831ae27cb6805fcd98bc864d1c7ba634'),
    (ROOT/'evidence/s03/current-refresh-83de0832', '450ab716747562473ae081cc84a7dcd7151961f5565e5becb8ec818bbb12d545'),
    (ROOT/'evidence/s03/current-refresh-97b09ef5', 'dc411e8de842cd871f4042e574592c84e2b94ac844309f4c123112974330637c'),
    (ROOT/'evidence/s03/current-refresh-6e772bdb', 'ab84d8519910a8e564bf134f262040998fe3541ec4a38035aa825c7621160a29'),
    (ROOT/'evidence/s03/current-refresh-7664bbfc', 'd36328872489c895a7166bdbd74ef0056deb20050055156878c5d13b3e2fbecf'),
    (ROOT/'evidence/s03/current-refresh-989de08f', '06de909b6a88885b0036409404879407175fb41c5a098113a1814789eda99f13'),
    (ROOT/'evidence/s03/current-refresh-dab34453', '54d2cdfcafbd1caff75618719d1b6f2619b2a88d8f9a7e2d3ad193e8559e4dd1'),
    (ROOT/'evidence/s03/current-refresh-10f2e50c', '781e0e1ae55397235a3066d6786366dd724783ea03a0f02fd5483f88137e625c'),
    (ROOT/'evidence/s03/current-refresh-bc8be5d9', '35bfe5dad7613544b8a8b28b4f0db6db65a9d99e4fc1362f6e56f47d2eef407d'),
    (ROOT/'evidence/s03/current-refresh-0679be00', '21cc06eaeb7d5e654b23e1410375a57ae5bae37769785bf95fdbb98dff48f6c1'),
    (ROOT/'evidence/s03/current-refresh-d6f56980', 'd00e2cce604e69537becc05fd77402818d96d23f83abddd822a96841b5db42df'),
    (ROOT/'evidence/s03/current-refresh-a7330b6f', '30b97a23d4c2a887e389afdfeab35e5d05a57133b48c99a336834729d6050304'),
    (ROOT/'evidence/s03/current-refresh-d08ea0f9',
     'd7e9476ef7f994d0d27f8ff45690ee76c8304a663d1848064ca90a17c5d5f36e'),
    (ROOT/'evidence/s03/current-refresh-13a8b0b8',
     '4d7755ca0b16eb29c27bec1f31994f436829d4dbb200c21e4abd6b64d07acd9c'),
    (ROOT/'evidence/s03/current-refresh-06127c1f',
     'd0bb54e2299d2c62a3fc58d5d190bbca6d20a18bc163c281cd9f2c46024064e1'),
    (ROOT/'evidence/s03/current-refresh-d91aae8d',
     '5b77c67fec226458380e74954093eac1b3abdf05dc584bd08b0f64f73c42ce35'),
    (ROOT/'evidence/s03/current-refresh-4ca5ab89',
     '0ec692f3d594eaa62dc9d63e5ed03586d9b76e59df790fefd91c0ffa681045d6'),
    (ROOT/'evidence/s03/current-refresh-26504c2d',
     'a106b2a97dbb1108175e53f805c0ef255cb607366c19dee96c8b8ea8cd439b6b'),
    (ROOT/'evidence/s03/current-refresh-0ffdc971', '443420f7be3708901f0f9a15c6f6284b2d652a52bcc4f36c24d938f6eed326a1'),
    (ROOT/'evidence/s03/current-refresh-1029825c', 'e8d83184a74088ffa42de1e64bf2fabaac9ecf7c3fa68d7a9e5050949c0dea8e'),
    (ROOT/'evidence/s03/current-refresh-7212323b', '5f91ea7df81154b67d84eaaee816fbabf0cfc0c44b59676c9d6863a9903ea6ab'),
    (ROOT/'evidence/s03/current-refresh-2cb17e64', '344869fbe343f745894312bc4d7e99f6f38301e620d8371bf75f8dbaa166bfd9'),
    (ROOT/'evidence/s03/current-refresh-c1ee97d7', '8687a29bcede79ea2a54033107b359207238a1465b8936c33b67fa3a2b289868'),
    (PREVIOUS, '1acf9c9557846518cda763f89c84868c4b1379dc715c2c7a4e3e3c9967d592dc'),
    (ROOT/'evidence/s03/current-refresh-875966b3', 'a7241f33252f294d3e91b760948691c78a3cfcafd926ec1c0e3ec46d2a81078b'),
    (ROOT/'evidence/s03/current-refresh-f698fba4',
     '0079c6880742770b9a7efae069d396457e09e7f23831fb3f9b2e023f810220d4'))


def verify():
    from reviewed_evidence import verify_group
    for folder, digest in ARCHIVES:
        archived = sorted(path for path in folder.iterdir() if path.suffix in ('.json', '.gz'))
        verify_group(ROOT, archived, digest, 'archived S03 source cohort')
    summary = json.loads((REPORT.parent/'summary.json').read_bytes())
    require(sha256(REPORT.read_bytes()).hexdigest() == summary['inventory_sha256'], 'submitted inventory digest differs')
    report = json.loads(gzip.decompress(REPORT.read_bytes()))
    totals = validate(report)
    require(summary['source_commit'] == report['build']['source_commit'] and
            summary['binary_sha256'] == report['build']['binary_sha256'], 'summary source or binary identity differs')
    mirrored = ('schema', 'status', 'review_status', 'occurrence_status', 'release_critical_denominator',
                'release_coverage_percent', 'historical_pair_credit', 'new_pair_credit', 'linked_totals', 'totals')
    require(json.dumps({k: summary[k] for k in mirrored}, sort_keys=True) ==
            json.dumps({k: report[k] for k in mirrored}, sort_keys=True), 'summary coverage or review claim differs')
    require(totals == summary['totals'] and report['build'] == json.loads((REPORT.parent/'build.json').read_bytes()),
            'submitted build or summary differs')
    return totals


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path); parser.add_argument('--work', type=Path)
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--relocated-artifact', action='store_true',
                        help='reconstruct from a downloaded CI artifact at a different checkout path')
    args = parser.parse_args(); report = json.loads(gzip.decompress(args.report.read_bytes()))
    print(json.dumps(validate(report), sort_keys=True))
    if args.controls:
        print(controls(report), 'inventory rejection controls passed; no pair or denominator credit')
    if args.work:
        sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
        from s03_refresh_inventory import collect
        require(collect(args.work.resolve(), allow_relocated_artifact=args.relocated_artifact) == report,
                'raw inventory reconstruction differs')
        print('Raw build, ELF, parser, LLVM exports and named-fold reconstruction match; independent review remains open')
