"""Validate isolated listener observations without granting reviewed MC/DC credit."""

import argparse
import copy
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools/decision-coverage'))
import s03_listener_socket as capture
import s03_physical_profile
from runtime_source import same_runtime_source

cases = capture.cases
from s03_cohort import CURRENT
REPORT = CURRENT/'listener-socket.json'
REPORT_SHA256 = {
    'current-refresh-b882dd79': 'fd3066a97096b7d53b897662efea057dd255c6dcd0dc051ddf94b963b920b69c',
    'current-refresh-281598fe': 'f39677017c8b741c09c2ff3e394cc7c8a8b31f528c073cfec321bad10c2a16d0',
    'current-refresh-4c99e593': 'bedf3bc301df81471075846a480028569273658e2a87dd196707dbf6614c3ec6',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value)


def response_digests(case, query):
    """Allow literal owners and compression at each matching question label."""
    expected = cases.expected_reply(case)
    header = struct.pack('!6H', expected['id'], expected['flags'], 1, 1, 0, 0)
    value = expected['value'].encode('ascii')
    record = struct.pack('!HHIHB', expected['kind'], 1, expected['ttl'], len(value)+1, len(value)) + value
    owner = query[12:-4]
    owners = [owner]
    offset = 0
    while offset < len(owner):
        owners.append(owner[:offset] + struct.pack('!H', 0xc000 | (12+offset)))
        offset += 1 + owner[offset]
    return {sha256(header + query[12:] + name + record).hexdigest() for name in owners}


def validate_application(app, case):
    require(set(app) == {'reply', 'query_sha256', 'response_sha256', 'destination', 'source', 'client',
            'initial_counters', 'final_counters', 'final_snapshot_reads', 'quiet_ms', 'native_exit',
            'trailing_stdout', 'trailing_stderr', 'input_unchanged', 'udp_rebound', 'tcp_rebound'},
            'listener application fields differ')
    destination = ['127.0.0.1', cases.PORT] if cases.CASES[case]['family'] == 4 else ['::1', cases.PORT, 0, 0]
    require(same(app['reply'], cases.expected_reply(case)) and same(app['destination'], destination) and
            same(app['source'], destination), 'listener application reply or source differs')
    query = capture.wire.question(cases.identifier(case), cases.NAME, 16)
    require(app['query_sha256'] == sha256(query).hexdigest() and digest(app['response_sha256']) and
            app['response_sha256'] in response_digests(case, query),
            'listener packet identities differ')
    client = app['client']
    require(type(client) is list and len(client) == len(destination) and
            client[0] == ('127.0.0.2' if len(destination) == 2 else '::1') and
            type(client[1]) is int and 0 < client[1] <= 65535 and
            (len(client) == 2 or same(client[2:], [0, 0])), 'listener kernel client identity differs')
    require(same(app['initial_counters'], {event: 0 for event in capture.wire.EVENTS}) and
            same(app['final_counters'], {event: int(event in ('received', 'dispatched', 'replied'))
                                        for event in capture.wire.EVENTS}), 'listener counter observations differ')
    require(type(app['final_snapshot_reads']) is int and 1 <= app['final_snapshot_reads'] <= 1000 and
            type(app['quiet_ms']) is int and app['quiet_ms'] == cases.QUIET_MS and
            type(app['native_exit']) is int and app['native_exit'] == 0 and
            app['trailing_stdout'] == app['trailing_stderr'] == '' and
            all(app[key] is True for key in ('input_unchanged', 'udp_rebound', 'tcp_rebound')),
            'listener completion, quiet interval or cleanup differs')


def validate(report):
    fields = {*capture.REPORT_FIELDS, 'build_source_commit', 'runtime_source', 'inventory_sha256',
        'mapping_sha256', 'ordinary_record_sha256', 'binary_sha256', 'collector_sha256', 'helper_sha256',
        'source_sha256', 'compiled_occurrence', 'live_cfg', 'physical_counter', 'namespace', 'parent_namespace',
        'definitions', 'spans', 'expressions', 'pairs', 'observations'}
    require(set(report) == fields and
            same({key: report[key] for key in capture.REPORT_FIELDS}, capture.REPORT_FIELDS),
            'listener scope, schema or acceptance claim differs')
    base, _, ordinary, name, compiled = capture.binding()
    require(report['build_source_commit'] == base['build']['source_commit'] and
        same_runtime_source(ROOT, ordinary['source_commit'], base['build']['source_commit']) and
            same(report['runtime_source'], base['build']['runtime_source']) and
            report['inventory_sha256'] == capture.sha(capture.mapping.INVENTORY) and
            report['mapping_sha256'] == capture.sha(capture.mapping.REPORT) and
            report['ordinary_record_sha256'] == capture.sha(capture.ORDINARY) and
            report['binary_sha256'] == dict(instrumented=base['build']['binary_sha256'], ordinary=ordinary['binary_sha256']) and
            report['collector_sha256'] == capture.sha(ROOT/'tools/decision-coverage/s03_listener_socket.py') and
            report['helper_sha256'] == {p: capture.sha(ROOT/p) for p in capture.HELPERS} and
            report['source_sha256'] == capture.sha(ROOT/cases.SOURCE), 'listener source or executable bindings differ')
    require(report['compiled_occurrence'] == name and report['live_cfg'] == compiled['live_mapping']['cfg'] and
            same(report['physical_counter'], compiled['physical_counter_records'][0]) and
            same(report['spans'], cases.condition_spans((ROOT/cases.SOURCE).read_bytes()))
            and report['expressions'] == cases.EXPRESSIONS,
            'listener compiled occurrence or physical block differs')
    require(all(type(report[key]) is str and re.fullmatch(r'net:\[\d+\]', report[key])
                for key in ('namespace', 'parent_namespace')) and report['namespace'] != report['parent_namespace'],
            'listener namespace isolation is missing')
    require(same(report['definitions'], cases.CASES) and same(report['pairs'], cases.pair_proposals()),
            'listener fixture or independence proposal differs')
    order = [(repeat, case, role) for repeat in range(2) for case in cases.CASES for role in ('instrumented', 'ordinary')]
    require([(r['repeat'], r['case'], r['role']) for r in report['observations']] == order,
            'listener case/repeat/role schedule is incomplete')
    seen = set()
    wire_identity = {}
    for row in report['observations']:
        role = row['role']
        fields = {'repeat', 'case', 'role', 'process', 'argv', 'policy_sha256', 'application', 'case_verdict'}
        if role == 'instrumented':
            fields |= {'function_entries', 'counts', 'raw_sha256', 'raw_archive_sha256', 'export_sha256', 'export_archive_sha256'}
        require(set(row) == fields and type(row['repeat']) is int and row['case_verdict'] == 'pass',
                'listener observation fields or verdict differ')
        actor = row['process']
        require(set(actor) == {'pid', 'start_ticks', 'namespace', 'binary_sha256'} and
                all(type(actor[key]) is int and actor[key] > 0 for key in ('pid', 'start_ticks')) and
                actor['namespace'] == report['namespace'] and actor['binary_sha256'] == report['binary_sha256'][role],
                'listener actual process or executable identity differs')
        identity = actor['pid'], actor['start_ticks']
        require(identity not in seen, 'listener process identity reused')
        seen.add(identity)
        require(row['argv'] == cases.arguments(row['case']) and
                row['policy_sha256'] == sha256(cases.policy_bytes(row['case'])).hexdigest(),
                'listener actual configuration inputs differ')
        validate_application(row['application'], row['case'])
        app = row['application']
        require(wire_identity.setdefault(row['case'], app['response_sha256']) == app['response_sha256'],
                'listener ordinary/instrumented or repeated wire outcome differs')
        if role == 'instrumented':
            require(type(row['function_entries']) is int and row['function_entries'] == 1 and
                    same(row['counts'], cases.expected_counts(row['case'])),
                    'listener invocation attribution or primitive evaluations differ')
            require(all(digest(row[key]) for key in ('raw_sha256', 'raw_archive_sha256', 'export_sha256', 'export_archive_sha256')),
                    'listener raw artifact binding is missing')
    return len(report['pairs'])


def controls(report):
    validate(report)
    mutations = [lambda r: r['observations'].pop(),
        lambda r: r['observations'][0].update(function_entries=2),
        lambda r: r['observations'][0]['counts'][1].__setitem__(1, 1),
        lambda r: r['observations'][0]['counts'][0].__setitem__(1, True),
        lambda r: r['observations'][1].update(counts=[[0, 1]]*4),
        lambda r: r['observations'][0]['process'].update(binary_sha256='0'*64),
        lambda r: r['observations'][0].update(case_verdict='fail'),
        lambda r: r['observations'][0]['application']['reply'].update(ttl=29),
        lambda r: r['observations'][0]['application']['final_counters'].update(replied=0),
        lambda r: r['observations'][0]['application']['final_counters'].update(replied=True),
        lambda r: r['observations'][0]['application']['source'].__setitem__(1, 54054),
        lambda r: r['observations'][0]['application'].update(udp_rebound=False),
        lambda r: r['observations'][0]['application'].update(quiet_ms=0),
        lambda r: r['observations'][1]['application'].update(response_sha256='0'*64),
        lambda r: r['observations'][0]['argv'].append('--tls-require-hybrid'),
        lambda r: r['observations'][0].update(policy_sha256='0'*64),
        lambda r: r['observations'][1].update(process=copy.deepcopy(r['observations'][0]['process'])),
        lambda r: r.update(parent_namespace=r['namespace']),
        lambda r: r['pairs'][0]['fixed_inputs'][0].__setitem__(1, False),
        lambda r: r['pairs'][0].update(condition=1),
        lambda r: r['pairs'][0].update(rule='accepted unique cause'),
        lambda r: r.update(live_cfg='0x0000000000000000'),
        lambda r: r['physical_counter'].update(physical_record=0),
        lambda r: r.update(accepted_pair_credit=4),
        lambda r: r.update(release_critical_denominator=4),
        lambda r: r.update(release_coverage_percent=100)]
    for mutation in mutations:
        altered = copy.deepcopy(report)
        mutation(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('listener evidence mutation was credited')
    return len(mutations)


def audit(report, work, binary):
    validate(report)
    require(capture.sha(binary) == report['binary_sha256']['instrumented'], 'listener raw audit executable differs')
    base, disposition, *_ = capture.binding()
    llvm = capture.llvm_tools(base)
    profiles = 0
    for row in report['observations']:
        folder = work/f'{row["repeat"]}-{row["case"]}-{row["role"]}'
        wire = json.loads((folder/'wire.json').read_bytes())
        require(set(wire) == {'query_hex', 'response_hex', 'process', 'argv', 'application'} and
                same(wire['process'], row['process']) and wire['argv'] == row['argv'] and
                same(wire['application'], row['application']) and
                (folder/'policy.json').read_bytes() == cases.policy_bytes(row['case']), 'listener retained application data differs')
        query = bytes.fromhex(wire['query_hex'])
        reply = bytes.fromhex(wire['response_hex'])
        require(query == capture.wire.question(cases.identifier(row['case']), cases.NAME, 16) and
                sha256(reply).hexdigest() == row['application']['response_sha256'] and
                same(capture.wire.answer(reply, query, 16, cases.expected_reply(row['case'])['value']), row['application']['reply']),
                'listener retained wire observation differs')
        if row['role'] == 'ordinary':
            require(not (folder/'case.profraw').exists() and not (folder/'case.profraw.gz').exists(),
                    'ordinary listener case borrowed a profile')
            continue
        archive = folder/'case.profraw.gz'
        raw = gzip.decompress(archive.read_bytes())
        export_archive = folder/'export.json.gz'
        retained = gzip.decompress(export_archive.read_bytes())
        require(capture.sha(archive) == row['raw_archive_sha256'] and sha256(raw).hexdigest() == row['raw_sha256'] and
                capture.sha(export_archive) == row['export_archive_sha256'] and sha256(retained).hexdigest() == row['export_sha256'],
                'listener retained profile/export identity differs')
        block, = s03_physical_profile.read(raw, disposition, binary=binary)[report['compiled_occurrence']]
        require(block['physical_record'] == report['physical_counter']['physical_record'] and
                block['counters'][0] == 1 and block['branches'] == row['counts'],
                'listener physical block differs from the submitted observations')
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            temporary = Path(temporary)
            (temporary/'case.profraw').write_bytes(raw)
            subprocess.run([llvm/'llvm-profdata', 'merge', temporary/'case.profraw', '-o', temporary/'case.profdata'],
                           check=True, capture_output=True)
            exported = subprocess.check_output([llvm/'llvm-cov', 'export', binary,
                f'-instr-profile={temporary/"case.profdata"}', f'-name={report["compiled_occurrence"]}'])
        require(exported == retained and capture.function_counts(exported, report['compiled_occurrence'],
                                                                 report['spans']) == row['counts'],
                'listener actual raw invocation/evaluations differ')
        profiles += 1
    return profiles


def read_report(path=None):
    pinned_selection = path is None
    path = REPORT if path is None else Path(path)
    data = path.read_bytes()
    if pinned_selection:
        expected = REPORT_SHA256.get(path.parent.name)
        require(expected is not None and sha256(data).hexdigest() == expected,
                'submitted listener report digest differs')
    return json.loads(data)


def verify(report_path=None):
    return validate(read_report(report_path))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path, nargs='?')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    report = read_report(args.report)
    print(validate(report), 'listener candidates and', controls(report), 'rejection controls passed; independent review remains open')
    if args.work or args.binary:
        require(args.work and args.binary, 'listener raw audit requires both work directory and executable')
        print(audit(report, args.work.resolve(), args.binary.resolve()), 'raw profiles and all 24 application/wire observations reconstructed')
