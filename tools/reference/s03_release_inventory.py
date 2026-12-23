"""Validate the default daemon's complete crates/ LLVM branch partition."""

from collections import Counter, defaultdict
import csv
from io import StringIO
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from runtime_source import validate_runtime_source
from s03_linked_counters import selected
from verify_s03_matrix import sha, slots


FILE_TABLE = 'evidence/s03/current/release-source-files.tsv'
FIELDS = ('path', 'source_sha256', 'llvm_file_records')
MAPS = ('map', 'transport-extensions', 'shared-inventory')
INPUTS = (FILE_TABLE, 'tools/reference/s03_release_inventory.py',
          'tools/decision-coverage/s03_release_inventory.py',
          'tools/decision-coverage/s03_reconcile.py',
          'tools/decision-coverage/s03_release_occurrences.py',
          'tools/decision-coverage/s03_daemon_loopback_policy.py',
          'tools/reference/s03_linked_counters.py', 'tools/reference/runtime_source.py',
          'tools/reference/verify_s03_matrix.py',
          *(f'evidence/s03/current/{name}.json' for name in (*MAPS, 'scopes', 'linked')))


def tracked_sources(root, commit):
    require(re.fullmatch('[a-f0-9]{40}', commit), 'S03 release source commit differs')
    paths = subprocess.check_output(['git', 'ls-tree', '-r', '-z', '--name-only', commit,
                                     '--', 'crates', 'vendor'], cwd=root).decode().split('\0')
    return {path for path in paths if path.endswith('.rs')}


def parse_file_census(root, commit, text):
    reader = csv.DictReader(StringIO(text), delimiter='\t')
    require(reader.fieldnames == list(FIELDS), 'S03 release file census fields differ')
    tracked = tracked_sources(root, commit)
    result = {}
    for row in reader:
        require(set(row) == set(FIELDS) and all(isinstance(value, str) for value in row.values()),
                'S03 release file census row differs')
        path, digest, count = (row[key] for key in FIELDS)
        require(path in tracked and path not in result and PurePosixPath(path).as_posix() == path
                and re.fullmatch('[a-f0-9]{64}', digest) and sha(root / path) == digest,
                'S03 release file census source changed or duplicated')
        require(re.fullmatch('0|[1-9][0-9]*', count) or count == 'not exported',
                'S03 release file census count differs')
        result[path] = None if count == 'not exported' else int(count)
    require(list(result) == sorted(result)
            and {path for path in result if path.startswith('crates/')}
            == {path for path in tracked if path.startswith('crates/')}
            and all(value is not None for path, value in result.items() if path.startswith('vendor/')),
            'S03 release source universe or ordering differs')
    return result


def file_census(root, commit):
    return parse_file_census(root, commit, (root / FILE_TABLE).read_text())


def inputs(root):
    return {path: sha(root / path) for path in INPUTS}


def mapping_digest(rows):
    return sha256(json.dumps(sorted(rows), separators=(',', ':')).encode()).hexdigest()


def known_records(maps):
    records, occurrences, folded = Counter(), {}, set()
    for mapping in maps:
        for site in mapping['sites']:
            path, line, column = site['path'], site['line'], site['column']
            for occurrence in site['occurrences']:
                key = occurrence['compiled_occurrence'], occurrence['branch_index']
                require(key not in occurrences, 'S03 release compiled slot duplicated')
                span = path, line, column, occurrence['end_line'], occurrence['end_column']
                occurrences[key] = span
                records[span] += 1
            names = site.get('folded', [])
            if isinstance(names, dict):
                span = (path, *names['branch'][:4])
                names = [names['symbol']]
            else:
                names = [names] if isinstance(names, str) else names
                span = (path, line, column, site.get('end_line'), site.get('end_column'))
                if names and span[-2] is None:
                    endings = {(o['end_line'], o['end_column']) for o in site['occurrences']}
                    require(len(endings) == 1, 'S03 release folded span ambiguous')
                    span = path, line, column, *endings.pop()
            if names:
                records[span] += len(names)
                folded.update(names)
    return records, occurrences, folded


def totals(census, maps, data):
    combined = dict(sites=[site for mapping in maps for site in mapping['sites']] + data['sites'])
    symbols = selected(combined)
    result = dict(project_source_files=sum(path.startswith('crates/') for path in census),
                  emitted_project_files=len(data['files']),
                  project_files_not_exported=sum(value is None for path, value in census.items()
                                                if path.startswith('crates/')),
                  emitted_files_without_branches=sum(not spans for spans in data['files'].values()),
                  source_spans=sum(len(spans) for spans in data['files'].values()),
                  file_records=sum(span[4] for spans in data['files'].values() for span in spans),
                  compiled_slots=len(slots(combined)), symbols=len(symbols),
                  folded_records=sum(span[4] for spans in data['files'].values() for span in spans)
                                 - len(slots(combined)),
                  slots_without_linked_records=sum(len(keys) for ref, keys in symbols.items()
                                                   if not data['linked']['symbols'][ref]['blocks']),
                  added_source_spans=len(data['sites']),
                  added_compiled_slots=len(slots(data)),
                  added_file_records=sum(site['file_records'] for site in data['sites']),
                  added_folded_records=sum(len(site['folded']) for site in data['sites']),
                  emitted_vendor_files=len(data['vendor_files']),
                  vendor_file_records=sum(data['vendor_files'].values()))
    return result


def validate(root, base, audit, maps, linked, data):
    require(data['schema'] == 'technitiumdns-rs.s03-release-inventory.v1'
            and data['review_status'] == 'pending independent review'
            and data['measurement_status'] == 'inventory only; no per-case measurements or pair credit'
            and data['classification_status'] == 'added source responsibilities and source-only decisions remain open'
            and data['vendor_status'] == 'project-owned patch boundary review pending'
            and data['release_critical_denominator'] is None and data['release_coverage_percent'] is None
            and data['source_commit'] == base['commit'] and data['binary_sha256'] == base['binary_sha256']
            and data['llvm_cov_sha256'] == base['llvm_cov_sha256']
            and data['llvm_readobj_sha256'] == linked['llvm_readobj_sha256']
            and data['inputs'] == inputs(root) and re.fullmatch('[a-f0-9]{64}', data['profile_sha256']),
            'S03 release inventory inputs or claim differ')
    validate_runtime_source(data['source_snapshot'], root, base['commit'])
    census = file_census(root, base['commit'])
    project = {path: count for path, count in census.items() if path.startswith('crates/') and count is not None}
    vendor = {path: count for path, count in census.items() if path.startswith('vendor/')}
    require(data['files'].keys() == project.keys() and same_record(data['vendor_files'], vendor),
            'S03 release emitted file boundary differs')
    file_records = Counter()
    for path, spans in data['files'].items():
        lines = (root / path).read_text().splitlines()
        require(spans == sorted(spans) and len({tuple(span[:4]) for span in spans}) == len(spans),
                'S03 release file spans duplicated or unordered')
        for line, col, end, stop, count in spans:
            require(all(type(value) is int and value > 0 for value in (line, col, end, stop, count))
                    and (line, col) < (end, stop) and end <= len(lines)
                    and col <= len(lines[line-1].encode()) + 1 and stop <= len(lines[end-1].encode()) + 1,
                    'S03 release file span exceeds source or has invalid multiplicity')
            file_records[path, line, col, end, stop] = count
        require(sum(span[4] for span in spans) == project[path], 'S03 release file census count changed')
    known, used, folded = known_records(maps)
    known_paths = set(audit['source_sha256'])
    require(known_paths <= project.keys()
            and Counter({key: value for key, value in file_records.items() if key[0] in known_paths}) == known,
            'S03 release prior mapping partition differs')
    expected = [(path, span) for path, spans in sorted(data['files'].items()) if path not in known_paths
                for span in spans]
    require(len(data['sites']) == len(expected), 'S03 release added span set differs')
    for site, (path, (line, col, end, stop, count)) in zip(data['sites'], expected, strict=True):
        require((site['path'], site['line'], site['column'], site['end_line'], site['end_column'], site['file_records'])
                == (path, line, col, end, stop, count)
                and all(type(site[key]) is int for key in ('line', 'column', 'end_line', 'end_column', 'file_records'))
                and len(site['occurrences']) + len(site['folded']) == count,
                'S03 release added file records do not reconcile')
        for occurrence in site['occurrences']:
            key = occurrence['compiled_occurrence'], occurrence['branch_index']
            require(key not in used and key[0].startswith('_R') and type(key[1]) is int and key[1] >= 0
                    and type(occurrence['end_line']) is int and type(occurrence['end_column']) is int
                    and (occurrence['end_line'], occurrence['end_column']) == (end, stop),
                    'S03 release added compiled occurrence differs')
            used[key] = path, line, col, end, stop
        require(site['folded'] == sorted(site['folded']) and all(name.startswith('_R') for name in site['folded']),
                'S03 release fold lacks a named symbol')
        folded.update(site['folded'])
    require(not folded.intersection(name for name, _ in used), 'S03 release live symbol called folded')
    functions = defaultdict(list)
    for (name, index), span in used.items():
        functions[name].append([index, *span])
    require(data['functions'].keys() == functions.keys(), 'S03 release function inventory differs')
    for name, rows in functions.items():
        record = data['functions'][name]
        require(type(record['exported_branch_records']) is int
                and record['exported_branch_records'] >= len(rows)
                and all(row[0] < record['exported_branch_records'] for row in rows)
                and type(record['project_branch_records']) is int and record['project_branch_records'] == len(rows)
                and record['mapping_sha256'] == mapping_digest(rows),
                'S03 release ordered function mapping differs')
    combined = dict(sites=[site for mapping in maps for site in mapping['sites']] + data['sites'])
    symbols = selected(combined)
    records = data['linked']
    require(all(records[key] == linked[key] for key in ('profile_records', 'counters'))
            and records['symbols'].keys() == symbols.keys(), 'S03 release linked array or symbol set differs')
    known_linked = {**linked['symbols'], **maps[1]['linked']['symbols'], **maps[2]['linked']['symbols']}
    occupied = set()
    for ref, record in records['symbols'].items():
        require(re.fullmatch('0x[0-9a-f]{16}', record['cfg']) and int(record['cfg'], 16)
                and isinstance(record['blocks'], list), 'S03 release linked identity differs')
        if ref in known_linked:
            require(same_record(record, known_linked[ref]), 'S03 release prior linked symbol changed')
        for first, count in record['blocks']:
            require(type(first) is int and type(count) is int and 0 <= first < first+count <= records['counters']
                    and occupied.isdisjoint(range(first, first+count)), 'S03 release linked blocks overlap or exceed array')
            occupied.update(range(first, first+count))
    require(same_record(data['totals'], totals(census, maps, data)), 'S03 release inventory totals differ')
    return data['totals']
