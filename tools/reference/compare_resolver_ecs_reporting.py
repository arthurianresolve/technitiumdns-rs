#!/usr/bin/env python3
"""Compare independent original reporting captures with frozen S05-ECS-001 wire evidence."""

import argparse
import base64
import binascii
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from compare_policy_lists import require
from compare_resolver_iterative_ecs import compare as compare_wire, validate_inputs
from compare_resolver_validation import read_trials, same_record


SOURCES = (
    'tools/reference/ResolverReporting/ResolverReporting.csproj',
    'tools/reference/ResolverReporting/Program.cs',
    'tools/reference/ResolverValidation/ValidationExchange.cs',
    'tools/reference/capture_resolver_ecs_reporting.sh',
    'tools/reference/compare_resolver_ecs_reporting.py',
    'tools/reference/compare_resolver_iterative_ecs.py',
    'tools/reference/compare_resolver_iterative.py',
    'tools/reference/compare_resolver_validation.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'tools/resolver-spike/src/validation_trials/reference_peer.rs',
    'evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json',
    'evidence/s05/resolver-iterative-unsolicited-ecs-reference.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'query log ECS', 'query log client', 'query log missing',
    'counter no-error', 'counter cached', 'cache record ECS',
    'cache record metadata observer', 'cache record address',
    'loaded assembly', 'reused process', 'query log RRSIG',
)
LOG = re.compile(
    r'^\[[^]]+ UTC\] \[(?P<source>127\.0\.0\.3[12]):(?P<port>[0-9]+)\] '
    r'\[UDP\] QNAME: (?P<name>[^;]+); QTYPE: (?P<type>[^;]+); '
    r'QCLASS: (?P<class>[^;]+); RCODE: (?P<rcode>[^;]+); '
    r'ANSWER: (?P<answer>.*)$'
)


def load_logs(directory, inputs):
    results = []
    for capture in ('a', 'b'):
        captures = []
        for index in range(len(inputs['trials'])):
            trial = directory / f'{capture}-{index}'
            files = list((trial / 'config' / 'logs').glob('*.log'))
            require(len(files) == 1, f'query log file missing or ambiguous: {trial}')
            lines = [line for line in files[0].read_text().splitlines()
                     if 'QNAME: ' + inputs['name'] + ';' in line]
            require(len(lines) == 2, f'query log missing or duplicated: {trial}')
            captures.append(lines)
        results.append(captures)
    return results


def normalize_log(line, source, address, signed):
    match = LOG.fullmatch(line)
    require(match is not None, 'query log format or client changed')
    fields = match.groupdict()
    require(fields['source'] == source and int(fields['port']) > 0,
            'query log client changed')
    answer = fields['answer']
    require(fields['name'] == 'lab.example.com' and fields['type'] == 'A'
            and fields['class'] == 'IN' and fields['rcode'] == 'NoError'
            and answer.startswith('[' + address)
            and answer[len(address) + 1:len(address) + 2] in (']', ','),
            'query log DNS result changed')
    require('; ECS: ' not in answer, 'query log ECS changed')
    if signed:
        prefix = '[' + address + ', '
        require(answer.startswith(prefix) and answer.endswith(']'),
                'query log answer signature presence changed')
        signature = answer[len(prefix):-1].split()
        require(len(signature) == 9 and signature[:4] == ['1', '15', '3', '60']
                and signature[4].isdecimal() and signature[5].isdecimal()
                and int(signature[4]) > int(signature[5])
                and signature[6].isdecimal() and 0 <= int(signature[6]) <= 65535
                and signature[7] == fields['name'] + '.',
                'query log RRSIG RDATA changed')
        try:
            decoded = base64.b64decode(signature[8], validate=True)
        except binascii.Error as error:
            raise ValueError('query log RRSIG RDATA changed') from error
        require(len(decoded) == 64, 'query log RRSIG RDATA changed')
    else:
        require(answer == '[' + address + ']',
                'query log answer signature presence changed')
    return {'source': fields['source'], 'name': fields['name'],
            'type': fields['type'], 'class': fields['class'],
            'rcode': fields['rcode'], 'address_present': True,
            'signature_present': signed, 'response_ecs': None}


def reporting(trials, logs, inputs):
    rows = []
    for index, ((header, replies), lines) in enumerate(zip(
            (trial[0] for trial in trials), logs, strict=True)):
        require(header.get('query_log_enabled') is True, 'query logging was not enabled')
        require(len(lines) == len(inputs['queries']), 'query log missing or duplicated')
        outputs = []
        for offset, (reply, line, query) in enumerate(zip(
                replies, lines, inputs['queries'], strict=True)):
            observed = reply.get('reporting')
            require(type(observed) is dict, 'reporting observation missing')
            stats = observed.get('stats')
            expected_stats = {
                'total_queries': offset + 1,
                'total_no_error': offset + 1,
                'total_recursive': 1,
                'total_cached': offset,
                'total_dropped': 0,
                'total_clients': offset + 1,
            }
            require(type(stats) is dict and set(stats) == set(expected_stats),
                    'counter observation missing or fields changed')
            for name, value in expected_stats.items():
                require(type(stats[name]) is int and stats[name] == value,
                        f'counter {name} changed: {index} {query["phase"]}: {stats[name]}')
            records = observed.get('cache_records')
            require(type(records) is list and len(records) == 1,
                    'cache record count changed')
            record = records[0]
            require(type(record) is dict and record.get('type') == 1
                    and record.get('address') == inputs['address'],
                    'cache record address changed')
            require(record.get('tag_type') == 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo'
                    and record.get('ecs_property_present') is True,
                    'cache record metadata observer missing')
            require('ecs' in record and record['ecs'] is None,
                    'cache record ECS metadata changed')
            outputs.append({'phase': query['phase'],
                            'query_log': normalize_log(line, query['client_source'], inputs['address'],
                                                       inputs['trials'][index]['validation']),
                            'stats': stats, 'cache_records': records})
        rows.append(dict(inputs['trials'][index], replies=outputs))
    return rows


def compare(first, second, logs_a, logs_b, inputs, provenance, baseline):
    wire = compare_wire(first, second, inputs, provenance)
    require(same_record(wire, baseline['trials']),
            'original reporting run differs from frozen ECS wire and peer baseline')
    a = reporting(first, logs_a, inputs)
    b = reporting(second, logs_b, inputs)
    require(same_record(a, b), 'independent original reporting process results differ')
    return a


def reject_controls(first, second, logs_a, logs_b, inputs, provenance, baseline):
    results = []

    def mutated(index, change, reason):
        a = copy.deepcopy(first)
        b = copy.deepcopy(second)
        la = copy.deepcopy(logs_a)
        lb = copy.deepcopy(logs_b)
        change(a, b, la, lb)
        try:
            compare(a, b, la, lb, inputs, provenance, baseline)
        except ValueError as error:
            require(reason in str(error), f'{CONTROLS[index]} rejected for wrong reason: {error}')
            results.append(CONTROLS[index])
            return
        raise ValueError(f'negative control accepted: {CONTROLS[index]}')

    mutated(0, lambda a, b, la, lb: lb[1].__setitem__(1, lb[1][1] + '; ECS: 198.51.100.0/24'),
            'query log ECS changed')
    mutated(1, lambda a, b, la, lb: lb[1].__setitem__(1, lb[1][1].replace('127.0.0.32:', '127.0.0.31:')),
            'query log client changed')
    mutated(2, lambda a, b, la, lb: lb[1].pop(), 'query log missing or duplicated')
    mutated(3, lambda a, b, la, lb: b[1][0][1][1]['reporting']['stats'].__setitem__('total_no_error', 0),
            'counter total_no_error changed')
    mutated(4, lambda a, b, la, lb: b[1][0][1][1]['reporting']['stats'].__setitem__('total_cached', 0),
            'counter total_cached changed')
    mutated(5, lambda a, b, la, lb: b[1][0][1][1]['reporting']['cache_records'][0].__setitem__('ecs', '198.51.100.0/24'),
            'cache record ECS metadata changed')
    mutated(6, lambda a, b, la, lb: b[1][0][1][1]['reporting']['cache_records'][0].__setitem__('ecs_property_present', False),
            'cache record metadata observer missing')
    mutated(7, lambda a, b, la, lb: b[1][0][1][1]['reporting']['cache_records'][0].__setitem__('address', '192.0.2.99'),
            'cache record address changed')
    mutated(8, lambda a, b, la, lb: b[0][0][0]['assemblies'][0].__setitem__('sha256', '0' * 64),
            'loaded assembly')
    mutated(9, lambda a, b, la, lb: b[0][0][0].__setitem__('process', a[0][0][0]['process']),
            'reused a process')
    mutated(10, lambda a, b, la, lb: lb[2].__setitem__(
        1, lb[2][1].split('ANSWER: ', 1)[0] + 'ANSWER: [192.0.2.1, arbitrary]'),
        'query log RRSIG RDATA changed')
    return results


def validate_build(build, directory, root, inputs_raw, baseline, *,
                   require_committed=False, require_current=True):
    commit = build['source_commit']
    require(len(commit) == 40 and bytes.fromhex(commit)
            and subprocess.run(['git', 'cat-file', '-e', commit + '^{commit}'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=root, check=False, capture_output=True).returncode == 0
            and build['input_sha256'] == hashlib.sha256(inputs_raw).hexdigest()
        and build['dotnet_sdk'] == '10.0.405'
        and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
        and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
        and build['peer_source_commit'] == baseline['fixture_build']['source_commit']
        and build['peer_tree_verified'] is True
        and set(build['source_sha256']) == set(SOURCES),
        'reporting build provenance changed')
    if require_current:
        for path, digest in build['source_sha256'].items():
            require(hashlib.sha256((root / path).read_bytes()).hexdigest() == digest,
                    f'reporting source digest changed: {path}')
        dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                        cwd=root, text=True).strip()
        if require_committed:
            require(build['source_committed'] is True and not dirty,
                    'reporting source is provisional or differs from committed source')
        else:
            require(type(build['source_committed']) is bool
                    and build['source_committed'] is (not bool(dirty)),
                    'reporting source committed status changed')
    else:
        require(require_committed and build['source_committed'] is True,
                'reporting archived source was provisional')
    if build['source_committed']:
        for path, digest in build['source_sha256'].items():
            recorded = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=root,
                                      check=False, capture_output=True)
            require(recorded.returncode == 0
                    and hashlib.sha256(recorded.stdout).hexdigest() == digest,
                    f'reporting source was not committed at capture: {path}')
    for name in ('peer_executable_sha256', 'runner_dll_sha256'):
        require(len(build[name]) == 64 and bytes.fromhex(build[name]),
                f'reporting {name} is missing')
    if directory is not None:
        require(hashlib.sha256((directory / 'bin' / 'ResolverReporting.dll').read_bytes()).hexdigest()
                == build['runner_dll_sha256'], 'runner DLL digest changed')


def validate_process_ids(process_ids, count):
    require(type(process_ids) is dict and set(process_ids) == {'a', 'b'}
            and all(type(process_ids[label]) is list and len(process_ids[label]) == count
                    for label in ('a', 'b')),
            'reporting process ID sets missing or incomplete')
    ids = process_ids['a'] + process_ids['b']
    require(all(type(process) is int and process > 0 for process in ids)
            and len(set(ids)) == 2 * count,
            'reporting process IDs reused or invalid')


def validate_report(report, path, root, *, require_current=True):
    raw = path.read_bytes()
    inputs = json.loads(raw)
    validate_inputs(inputs)
    baseline = json.loads((path.parent / 'resolver-iterative-unsolicited-ecs-reference.json').read_text())
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and same_record(report['provenance'], baseline['provenance'])
            and report['controls_rejected'] == list(CONTROLS)
            and report['scope'] == [
                'original query log', 'StatsManager counters', 'direct cache A-record metadata'],
            'reporting evidence identity, assembly provenance or controls changed')
    validate_process_ids(report['process_ids'], len(inputs['trials']))
    validate_build(report['fixture_build'], None, root, raw, baseline,
                   require_committed=True, require_current=require_current)
    expected = []
    for trial in inputs['trials']:
        replies = []
        for offset, query in enumerate(inputs['queries']):
            replies.append({
                'phase': query['phase'],
                'query_log': {
                    'source': query['client_source'], 'name': inputs['name'],
                    'type': 'A', 'class': 'IN', 'rcode': 'NoError',
                    'address_present': True, 'signature_present': trial['validation'],
                    'response_ecs': None,
                },
                'stats': {
                    'total_queries': offset + 1, 'total_no_error': offset + 1,
                    'total_recursive': 1, 'total_cached': offset,
                    'total_dropped': 0, 'total_clients': offset + 1,
                },
                'cache_records': [{
                    'type': 1, 'address': inputs['address'],
                    'tag_type': 'DnsServerCore.Dns.ResourceRecords.CacheRecordInfo',
                    'ecs_property_present': True, 'ecs': None,
                }],
            })
        expected.append(dict(trial, replies=replies))
    require(same_record(report['reporting'], expected),
            'normalized original reporting result changed')


def main(directory, path):
    root = path.parents[2]
    raw = path.read_bytes()
    inputs = json.loads(raw)
    validate_inputs(inputs)
    baseline = json.loads((path.parent / 'resolver-iterative-unsolicited-ecs-reference.json').read_text())
    provenance = baseline['provenance']
    first, second = read_trials(directory, inputs)
    logs_a, logs_b = load_logs(directory, inputs)
    results = compare(first, second, logs_a, logs_b, inputs, provenance, baseline)
    controls = reject_controls(first, second, logs_a, logs_b, inputs, provenance, baseline)
    build = json.loads((directory / 'provenance.json').read_text())
    validate_build(build, directory, root, raw, baseline)
    process_ids = {
        'a': [trial[0][0]['process'] for trial in first],
        'b': [trial[0][0]['process'] for trial in second],
    }
    validate_process_ids(process_ids, len(inputs['trials']))
    result = {'case': inputs['case'], 'input_sha256': build['input_sha256'],
              'provenance': provenance, 'fixture_build': build,
              'process_ids': process_ids,
              'reporting': results, 'controls_rejected': controls,
              'scope': ['original query log', 'StatsManager counters', 'direct cache A-record metadata']}
    (directory / 'resolver-ecs-reporting-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    if build['source_committed']:
        validate_report(result, path, root)
    print('Four paired original reporting trials agreed across eight fresh processes; '
          'eleven cause-specific controls rejected.')
    print('Source provenance:', 'committed' if build['source_committed'] else 'provisional-uncommitted')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', nargs='?', type=Path)
    parser.add_argument('inputs', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report is not None:
        require(args.run is None and args.inputs is None,
                '--report cannot be combined with a raw run')
        path = args.report.parent / 'resolver-iterative-unsolicited-ecs-inputs.json'
        validate_report(json.loads(args.report.read_text()), path, path.parents[2],
                        require_current=False)
        print('Committed original reporting evidence verified offline.')
    else:
        require(args.run is not None and args.inputs is not None,
                'raw run and input path are required')
        main(args.run, args.inputs)
