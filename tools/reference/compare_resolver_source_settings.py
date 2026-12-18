#!/usr/bin/env python3
"""Compare isolated original-server source-setting API and peer observations."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-source-settings-inputs.json'
S00 = ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'
S04 = ROOT / 'evidence/s04/core-wire-reference.json'
SOURCES = (
    'tools/reference/SourceSettings/SourceSettings.csproj',
    'tools/reference/SourceSettings/Program.cs',
    'tools/reference/capture_resolver_source_settings.sh',
    'tools/reference/compare_resolver_source_settings.py',
    'evidence/s05/resolver-source-settings-inputs.json',
    'evidence/s00/review-2026-12-15/reproduction.json',
    'evidence/s04/core-wire-reference.json',
)
CONTROLS = (
    'setting response changed',
    'setting readback changed',
    'peer source changed',
    'client outcome changed',
    'process identity reused',
    'loaded assembly digest changed',
    'source digest changed',
    'runner digest changed',
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def expected_assemblies():
    s00 = json.loads(S00.read_bytes())['build_sha256']
    rows = json.loads(S04.read_bytes())['provenance']['assemblies']
    expected = {row['identity'].split(', ', 1)[0]: row for row in rows}
    names = ('DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')
    require(expected['DnsServerCore']['sha256'] == s00['DnsServerCore']
            and expected['TechnitiumLibrary.Net']['sha256'] == s00['TechnitiumLibrary.Net'],
            'S00 and S04 reference assembly digests differ')
    return [expected[name] for name in names]


def validate_header(header, spec):
    require(type(header.get('process')) is int and header['process'] > 0
            and header.get('runtime') == '.NET 10.0.16'
            and header.get('culture') == 'en-US'
            and header.get('case_id') == spec['case']
            and header.get('peer_observer_control') is True
            and header.get('initial_login_status') == 'ok'
            and header.get('web') == spec['web']
            and header.get('dns') == spec['dns']
            and header.get('peer') == spec['peer']
            and header.get('assemblies') == expected_assemblies(),
            'source-setting process, reference assembly or observer identity differs')


def validate_row(row, scenario, spec):
    require(row.get('scenario') == scenario['id']
            and row.get('family') == scenario['family']
            and row.get('value') == scenario['value'],
            f"source-setting scenario differs: {scenario['id']}")
    setting = row.get('setting')
    require(type(setting) is dict and type(setting.get('status')) is str
            and (setting.get('error') is None or type(setting.get('error')) is str)
            and (scenario['id'] == 'removed' or type(setting.get('http_status')) is int),
            f"source-setting API response is untyped: {scenario['id']}")
    readback = row.get('readback')
    require(type(readback) is list and all(type(item) is str for item in readback),
            f"source-setting readback is untyped: {scenario['id']}")
    dns = row.get('dns')
    if not scenario['query']:
        require(dns is None, f"unexpected DNS trial: {scenario['id']}")
        return
    require(type(dns) is dict and type(dns.get('timed_out')) is bool
            and type(dns.get('peer_requests')) is int
            and 0 <= dns['peer_requests'] <= 3
            and type(dns.get('late_peer_request')) is bool
            and type(dns.get('peer_sources')) is list
            and len(dns['peer_sources']) == dns['peer_requests']
            and all(item in ('127.0.0.1', spec['local_address'],
                             spec['selected_address'], spec['peer'].split(':')[0])
                    for item in dns['peer_sources']),
            f"source-setting DNS/peer observation is untyped: {scenario['id']}")
    if not dns['timed_out']:
        require(type(dns.get('rcode')) is int and 0 <= dns['rcode'] <= 15
                and (dns.get('answer') is None or type(dns['answer']) is str)
                and type(dns.get('edns_present')) is bool
                and type(dns.get('ede')) is list
                and all(type(item.get('code')) is int and type(item.get('text')) is str
                        for item in dns['ede']),
                f"source-setting client response is untyped: {scenario['id']}")


def read_capture(path, spec):
    lines = [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]
    require(len(lines) == len(spec['scenarios']) + 1,
            f'source-setting capture row count differs: {path}')
    header, *rows = lines
    validate_header(header, spec)
    for row, scenario in zip(rows, spec['scenarios'], strict=True):
        validate_row(row, scenario, spec)
    return header, rows


def validate_source(source):
    commit = source.get('source_commit')
    digests = source.get('source_sha256')
    require(type(commit) is str and len(commit) == 40
            and type(digests) is dict and set(digests) == set(SOURCES)
            and source.get('dotnet_sdk') == '10.0.405'
            and source.get('technitium_library_commit') == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and source.get('dns_server_commit') == '9c16176002f17d88a255180d2668169411dc39e7'
            and type(source.get('runner_dll_sha256')) is str
            and len(source['runner_dll_sha256']) == 64,
            'source-setting source provenance differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'source-setting source commit is not an ancestor')
    for name in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digests[name]
                and sha(ROOT / name) == digests[name],
                f'source-setting source digest differs: {name}')


def normalize(header, rows):
    return {'process_id': header['process'], 'runtime': header['runtime'],
            'culture': header['culture'], 'assemblies': header['assemblies'],
            'case_id': header['case_id'], 'web': header['web'],
            'dns': header['dns'], 'peer': header['peer'],
            'peer_observer_control': header['peer_observer_control'],
            'initial_login_status': header['initial_login_status'],
            'rows': rows}


def same(a, b):
    require(a['process_id'] != b['process_id'], 'source-setting process identity reused')
    require({key: value for key, value in a.items() if key != 'process_id'}
            == {key: value for key, value in b.items() if key != 'process_id'},
            'source-setting independent observations differ')


def validate_runner(source, folder):
    require(source['runner_dll_sha256'] == sha(folder / 'bin/SourceSettings.dll'),
            'source-setting runner digest differs')


def controls(first, second, source, folder):
    edits = (
        (CONTROLS[0], lambda row: row['rows'][0]['setting'].__setitem__('status', 'changed')),
        (CONTROLS[1], lambda row: row['rows'][0].__setitem__('readback', ['203.0.113.99'])),
        (CONTROLS[2], lambda row: row['rows'][0]['dns'].__setitem__('peer_sources', ['203.0.113.99'])),
        (CONTROLS[3], lambda row: row['rows'][0]['dns'].__setitem__('timed_out', not row['rows'][0]['dns']['timed_out'])),
        (CONTROLS[4], lambda row: row.__setitem__('process_id', first['process_id'])),
        (CONTROLS[5], lambda row: row['assemblies'][0].__setitem__('sha256', '0' * 64)),
    )
    for label, edit in edits:
        altered = copy.deepcopy(second)
        edit(altered)
        try:
            same(first, altered)
        except ValueError as error:
            require('observations differ' in str(error) or 'identity reused' in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'source-setting control accepted: {label}')
    changed = copy.deepcopy(source)
    changed['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_source(changed)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'{CONTROLS[6]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'source-setting control accepted: {CONTROLS[6]}')
    changed = copy.deepcopy(source)
    changed['runner_dll_sha256'] = '0' * 64
    try:
        validate_runner(changed, folder)
    except ValueError as error:
        require('runner digest differs' in str(error),
                f'{CONTROLS[7]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'source-setting control accepted: {CONTROLS[7]}')


def report(folder, spec):
    source = json.loads((folder / 'provenance.json').read_bytes())
    validate_source(source)
    validate_runner(source, folder)
    first = normalize(*read_capture(folder / 'reference-a.jsonl', spec))
    second = normalize(*read_capture(folder / 'reference-b.jsonl', spec))
    same(first, second)
    controls(first, second, source, folder)
    result = {'case': spec['case'], 'input_sha256': sha(INPUT),
              'provenance': source,
              'process_ids': [first['process_id'], second['process_id']],
              'result': {key: value for key, value in first.items() if key != 'process_id'},
              'controls_rejected': list(CONTROLS)}
    (folder / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def validate_report(path):
    spec = json.loads(INPUT.read_bytes())
    result = json.loads(Path(path).read_bytes())
    require(result.get('case') == spec['case'] and result.get('input_sha256') == sha(INPUT)
            and type(result.get('process_ids')) is list
            and len(result['process_ids']) == 2
            and all(type(pid) is int and pid > 0 for pid in result['process_ids'])
            and result['process_ids'][0] != result['process_ids'][1]
            and result.get('controls_rejected') == list(CONTROLS),
            'source-setting report identity differs')
    validate_source(result['provenance'])
    normalized = result['result']
    validate_header({**normalized, 'process': result['process_ids'][0]}, spec)
    require(len(normalized['rows']) == len(spec['scenarios']),
            'source-setting report row count differs')
    for row, scenario in zip(normalized['rows'], spec['scenarios'], strict=True):
        validate_row(row, scenario, spec)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', nargs='?', type=Path)
    parser.add_argument('inputs', nargs='?', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.report:
        validate_report(args.report)
        print('Source-setting original report verified offline.')
        return
    require(args.folder and args.inputs and args.inputs.resolve() == INPUT,
            'source-setting comparison requires run folder and frozen inputs')
    print(json.dumps(report(args.folder, json.loads(INPUT.read_bytes())), indent=2))


if __name__ == '__main__':
    main()
