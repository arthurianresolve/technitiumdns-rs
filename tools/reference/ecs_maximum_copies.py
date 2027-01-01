#!/usr/bin/env python3
"""Attribute native ECS-family checks to physical counter records."""

import argparse
from contextlib import contextmanager
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from replay_native_ecs_private import capture_scenario, require_isolated_namespace
from replay_resolver_service import daemon as stock_daemon
from runtime_source import capture_runtime_source, same_runtime_source, validate_runtime_source
from s03_cohort import CURRENT, ROOT
from s03_physical_profile import read as read_physical


SELF = 'tools/reference/ecs_maximum_copies.py'
SOURCES = (
    SELF,
    'tools/reference/replay_native_ecs_private.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'tools/reference/runtime_source.py',
    'tools/reference/s03_physical_profile.py',
    'tools/reference/s03_cohort.py',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
)
REPORT = CURRENT / 'ecs-maximum-copies.json'
SYMBOL_SUFFIX = 'Pool11ecs_maximum'
PHYSICAL_RECORDS = (5017, 5722)
LAYOUTS = {
    'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14':
        ((5259, 5977), [1288, 12, 1288, 29]),
    '5f259ecb3f5ede5bb2aae4938e665497de2095fa350f3d9b7d21264924d7267b':
        ((5286, 6006), [1255, 12, 1255, 29]),
    'c2d2da797076c854e1cb32e70df62d8b8d5a3561ebca2128d9ef01e246f4b76d':
        ((5286, 6006), [1255, 12, 1255, 29]),
    '4da0716d0e5eee702850f793fd5c62a2978f7ad8441c65d5f644d674a57b9b71':
        ((5259, 5977), [1288, 12, 1288, 29]),
    '50a3a033dfa1f7d9c1ba36cfe74878b4a7a93d28693eaecd35b0fb0e1e2293b5':
        ((5259, 5977), [1288, 12, 1288, 29]),
    '307b98c2855cb493e269b6a67334d14b703f88d38794dbf2bc19e6de10f6716b':
        ((5027, 5744), [1137, 12, 1137, 29]),
    '4f59bcf2ecdbb539e688ad0b54cf33cd4590a0020c3069372ff5b2543ebc35a5':
        ((5153, 5870), [1137, 12, 1137, 29]),
    '8dfff0f0972b48ca1f8f0b6e87abcdd8f0751c22f9cd05231f82328702079d1b':
        ((5027, 5744), [1137, 12, 1137, 29]),
    '9761f3b2bba50e1574e967ffd3d64f0ae35635e2d66b84d149201fe943a49bb9':
        ((5027, 5744), [1137, 12, 1137, 29]),
    'ae9c8f213582bc3ad9dcc99f4c10e3fd0430eeb5015d23d6065eef368e482147':
        ((5027, 5744), [1137, 12, 1137, 29]),
    'b4661923c1abd4bc95f8f123510393096509c03c6a7fd73467e71952fff5e6ff':
        ((5027, 5744), [1137, 12, 1137, 29]),
    'ae904043342ddc3d00c36e7554c9d7ae01ab2ab3253613be6e6a92ec65481431':
        ((5027, 5744), [1137, 12, 1137, 29]),
    'dbcfacb4ba7878a056ba0ef8448e9a0b34dfa30fc1000e30d0d838a3c87af47c':
        ((5027, 5744), [1137, 12, 1137, 29]),
    '75a035d156e171fba6900646c35ace988a6ecf57b67ecbd80359e2cd1bf538e0':
        ((5019, 5725), [1027, 12, 1027, 29]),
    'bca7327ef23cc559139300790ac5afdd554676ec794ed524a12ebe276db68968':
        ((5015, 5721), [1028, 12, 1028, 29]),
    '4e1300a7763cd3c56c54f9e07573f3652d7d2f3e6cd7fe11d3f1848a755cd18b':
        (PHYSICAL_RECORDS, [939, 12, 939, 29]),
    '708e4528f7d450af890b1feebe7b56a8dcda741d894a3aa6d33e2adbe4741636':
        ((5019, 5725), [944, 12, 944, 29]),
    '27b73280a6e31d1c26c7f178e86de25ba395ef8f67283427b707d037e0e281c5':
        ((5259, 5977), [1331, 12, 1331, 29]),
}
PEER = ('127.0.0.11', 53011)
SPEC = dict(name='ecs-cap-zero-explicit.lab.example.com', answer='192.0.2.83', ttl=60,
            udp_limit=1232, first_id=32420, max_source=24, observation_ms=80)
CASES = {
    'ipv4': dict(address='198.51.100.8', source=24, maximum=24,
                 peer_ecs='198.51.100.0/24', branch=[2, 0]),
    'ipv6': dict(address='2001:db8::8', source=64, maximum=56,
                 peer_ecs='2001:db8::/56', branch=[0, 2]),
}
ROLES = ('instrumented', 'ordinary')


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def layout(image):
    require(image in LAYOUTS, 'unregistered ECS maximum counter layout')
    return LAYOUTS[image]


def bound_layout(disposition, symbol):
    function = disposition['functions'][symbol]
    records = tuple(row['physical_record'] for row in function['physical_counter_records'])
    spans = [row['span'] for row in function['live_mapping']['regions'] if row['kind'] == 4]
    require(len(records) == 2 and len(set(records)) == 2 and
            all(type(record) is int and record >= 0 for record in records) and
            spans == [[1331, 12, 1331, 29]],
            'ECS maximum mapping or physical records differ')
    return records, spans[0]


def zero_scope(records):
    return (f'record {records[1]} had zero counters in the four isolated ECS-family profiles; '
            'this is not a global exclusion or a complete call-site attribution')


def source_bindings(commit):
    result = {}
    for path in SOURCES:
        blob = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)
        digest = sha256(blob).hexdigest()
        require(digest == sha(ROOT / path), f'ECS physical observer source differs: {path}')
        result[path] = digest
    return result


def bindings():
    inventory = json.loads(gzip.decompress((CURRENT / 'inventory.json.gz').read_bytes()))
    disposition = json.loads((CURRENT / 'mapping-dispositions.json').read_bytes())
    ordinary = json.loads((CURRENT / 'multi-interface-udp.json').read_bytes())
    build = inventory['build']
    require(disposition['inventory_sha256'] == sha(CURRENT / 'inventory.json.gz') and
            disposition['binary_sha256'] == build['binary_sha256'] and
            same_runtime_source(ROOT, ordinary['source_commit'], build['source_commit']),
            'ECS physical source cohort differs')
    symbol, = [name for name in disposition['functions'] if name.endswith(SYMBOL_SUFFIX)]
    function = disposition['functions'][symbol]
    records, span = bound_layout(disposition, symbol)
    require(len(function['live_mapping']['counter_ids']) == 2 and
            sum(region['kind'] == 4 for region in function['live_mapping']['regions']) == 1,
            'ECS maximum counter expression differs')
    return inventory, disposition, ordinary, symbol


def process_identity(process, binary):
    stat = Path(f'/proc/{process.pid}/stat').read_text()
    start_ticks = int(stat.rsplit(')', 1)[1].split()[19])
    executable = Path(f'/proc/{process.pid}/exe')
    return dict(pid=process.pid, start_ticks=start_ticks,
                namespace=os.readlink(f'/proc/{process.pid}/ns/net'),
                binary_sha256=sha(executable), expected_binary_sha256=sha(binary))


@contextmanager
def observed_daemon(peer, *, binary, profile, identities, **kwargs):
    """Record the live process identity and profile only for the instrumented role."""
    environment = None
    if profile is not None:
        environment = os.environ | {'LLVM_PROFILE_FILE': str(profile)}
    with stock_daemon(peer, binary=binary, environment=environment, **kwargs) as ready:
        processes = kwargs.get('processes')
        require(processes and processes[-1].poll() is None, 'ECS physical daemon process is unavailable')
        identities.append(process_identity(processes[-1], binary))
        yield ready


def profile_counts(raw, llvm, symbol, blocks, records, cfg):
    output = subprocess.run([llvm / 'llvm-profdata', 'show', '--counts', '--function=' + symbol, raw],
                            capture_output=True, check=True, text=True, timeout=30)
    expected = 'Counters:\n'
    for row in blocks:
        count, *rest = row['counters']
        expected += (f'  {symbol}:\n    Hash: {int(cfg, 16):#x}\n    Counters: 2\n'
                     f'    Function count: {count}\n    Block counts: {rest}\n')
    require(not output.stderr and output.stdout.startswith(
        expected + 'Instrumentation level: Front-end\nFunctions shown: 2\n' +
        f'Total functions: {records}\n'), 'ECS physical counters differ from LLVM profile output')


def expected_blocks(case, records):
    active, inactive = records
    branch = CASES[case]['branch']
    entries = sum(branch)
    return [
        dict(physical_record=active, counters=[entries, branch[0]], branches=[branch]),
        dict(physical_record=inactive, counters=[0, 0], branches=[[0, 0]]),
    ]


def result_fields(result):
    keys = ('client_sources', 'client_query_ecs', 'peer_query_ecs', 'peer_response_ecs',
            'peer_query_opt_data_hex', 'peer_response_opt_data_hex', 'client_response_ecs',
            'client_response_ecs_typed', 'client_response_opt_data_hex', 'peer_requests',
            'client_rcodes', 'client_flags', 'answer', 'answer_ttls', 'late_peer_request',
            'cache_record_observed', 'peer_observer_control')
    return {key: result[key] for key in keys}


def collect(work, instrumented, ordinary):
    require_isolated_namespace()
    subprocess.run(['ip', 'address', 'add', '127.0.0.31/8', 'dev', 'lo'],
                   check=True, capture_output=True)
    subprocess.run(['ip', 'address', 'add', '127.0.0.32/8', 'dev', 'lo'],
                   check=True, capture_output=True)
    inventory, disposition, ordinary_record, symbol = bindings()
    build = inventory['build']
    records, _ = bound_layout(disposition, symbol)
    require(sha(instrumented) == build['binary_sha256'] and
            sha(ordinary) == ordinary_record['binary_sha256'], 'ECS physical executable identity differs')
    capture_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    source_sha256 = source_bindings(capture_commit)
    runtime_source = capture_runtime_source(ROOT, capture_commit)
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=False)
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    require({tool: sha(llvm / tool) for tool in build['llvm_sha256']} == build['llvm_sha256'],
            'ECS physical LLVM tool identity differs')
    work.mkdir(mode=0o700)
    report = dict(schema=1, case='S03-ECS-MAXIMUM-PHYSICAL-001',
                  capture_commit=capture_commit, build_source_commit=build['source_commit'],
                  runtime_source=runtime_source, source_sha256=source_sha256,
                  inventory_sha256=sha(CURRENT / 'inventory.json.gz'),
                  mapping_sha256=sha(CURRENT / 'mapping-dispositions.json'),
                  ordinary_record_sha256=sha(CURRENT / 'multi-interface-udp.json'),
                  symbol=symbol, physical_records=list(records),
                  binary_sha256=dict(instrumented=sha(instrumented), ordinary=sha(ordinary)),
                  cases=CASES, repeat_count=2, observations=[], pair_credit=0,
                  measured_zero_scope=zero_scope(records),
                  review_status='candidate physical attribution only; independent source, mapping and observer review pending')
    identity_rows = []
    for repeat in range(2):
        for case, definition in CASES.items():
            spec = SPEC | {'first_id': SPEC['first_id'] + repeat * 10}
            scenario = dict(name=f'ecs-maximum-{case}', client_sources=['127.0.0.31', '127.0.0.32'],
                            client_ecs=dict(address=definition['address'], source=definition['source']))
            for role, binary in (('instrumented', instrumented), ('ordinary', ordinary)):
                stem = f'{repeat}-{case}-{role}'
                folder = work / stem
                folder.mkdir()
                raw = folder / 'profile.profraw'
                identities = []

                def daemon(peer, **kwargs):
                    return observed_daemon(peer, binary=binary,
                                           profile=raw if role == 'instrumented' else None,
                                           identities=identities, **kwargs)

                import replay_native_ecs_private as private
                previous = private.daemon
                private.daemon = daemon
                try:
                    result, wire = capture_scenario(spec, scenario, folder)
                finally:
                    private.daemon = previous
                require(len(identities) == 1 and wire['process'] == identities[0]['pid'] and
                        identities[0]['binary_sha256'] == sha(binary), 'ECS physical process identity differs')
                identity_rows.append((identities[0]['pid'], identities[0]['start_ticks']))
                require(result['peer_query_ecs'] == definition['peer_ecs'] and
                        result['peer_response_ecs'] == definition['peer_ecs'] and
                        result['peer_requests'] == [1, 0] and not result['late_peer_request'] and
                        result['answer'] == SPEC['answer'] and result['answer_ttls'] == [SPEC['ttl'], SPEC['ttl']] and
                        result['client_rcodes'] == [0, 0], f'{case} ECS application observation differs')
                row = dict(repeat=repeat, case=case, role=role, process=identities[0],
                           result=result_fields(result), native_exit=0)
                if role == 'instrumented':
                    require(raw.is_file(), 'instrumented ECS physical profile is missing')
                    data = raw.read_bytes()
                    blocks = read_physical(data, disposition, binary=instrumented)[symbol]
                    require(blocks == expected_blocks(case, records), 'ECS physical counter attribution differs')
                    profile_counts(raw, llvm, symbol, blocks, inventory['linked_totals']['profile_records'],
                                   disposition['functions'][symbol]['live_mapping']['cfg'])
                    archive = folder / 'profile.profraw.gz'
                    archive.write_bytes(gzip.compress(data, compresslevel=5, mtime=0))
                    require(gzip.decompress(archive.read_bytes()) == data, 'ECS physical profile archive differs')
                    row.update(raw_sha256=sha256(data).hexdigest(), archive_sha256=sha(archive), blocks=blocks)
                    raw.unlink()
                else:
                    require(not raw.exists(), 'ordinary ECS process emitted a profile')
                report['observations'].append(row)
                (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    by_key = {(row['repeat'], row['case'], row['role']): row for row in report['observations']}
    require(len(set(identity_rows)) == 8 and
            all(by_key[repeat, case, 'instrumented']['result'] ==
                by_key[repeat, case, 'ordinary']['result']
                for repeat in range(2) for case in CASES) and
            all(by_key[0, case, role]['result'] == by_key[1, case, role]['result']
                for case in CASES for role in ROLES),
            'ECS ordinary/instrumented or repeat controls differ')
    validate(report)
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def validate(report):
    require(set(report) == {'schema', 'case', 'capture_commit', 'build_source_commit', 'runtime_source',
            'source_sha256', 'inventory_sha256', 'mapping_sha256', 'ordinary_record_sha256', 'symbol',
            'physical_records', 'binary_sha256', 'cases', 'repeat_count', 'observations', 'pair_credit',
            'measured_zero_scope', 'review_status'}, 'ECS physical report fields differ')
    inventory, disposition, ordinary, symbol = bindings()
    build = inventory['build']
    records, _ = bound_layout(disposition, symbol)
    capture_commit = report['capture_commit']
    require(report['schema'] == 1 and report['case'] == 'S03-ECS-MAXIMUM-PHYSICAL-001' and
            report['build_source_commit'] == build['source_commit'] and report['symbol'] == symbol and
            report['physical_records'] == list(records) and report['cases'] == CASES and
            report['repeat_count'] == 2 and report['pair_credit'] == 0 and
            report['review_status'] == 'candidate physical attribution only; independent source, mapping and observer review pending' and
            report['measured_zero_scope'] == zero_scope(records),
            'ECS physical scope, identity or review status differs')
    validate_runtime_source(report['runtime_source'], ROOT, capture_commit)
    require(report['source_sha256'] == source_bindings(capture_commit) and
            report['inventory_sha256'] == sha(CURRENT / 'inventory.json.gz') == disposition['inventory_sha256'] and
            report['mapping_sha256'] == sha(CURRENT / 'mapping-dispositions.json') and
            report['ordinary_record_sha256'] == sha(CURRENT / 'multi-interface-udp.json') and
            report['binary_sha256'] == dict(instrumented=build['binary_sha256'], ordinary=ordinary['binary_sha256']),
            'ECS physical source or executable bindings differ')
    expected_order = [(repeat, case, role) for repeat in range(2) for case in CASES for role in ROLES]
    require([(r['repeat'], r['case'], r['role']) for r in report['observations']] == expected_order,
            'ECS physical observation schedule is incomplete')
    seen = set()
    for row in report['observations']:
        proc = row['process']
        identity = (proc['pid'], proc['start_ticks'])
        require(set(proc) == {'pid', 'start_ticks', 'namespace', 'binary_sha256', 'expected_binary_sha256'} and
                all(type(n) is int and n > 0 for n in identity) and identity not in seen and
                re.fullmatch(r'net:\[\d+\]', proc['namespace']) and
                proc['binary_sha256'] == report['binary_sha256'][row['role']] == proc['expected_binary_sha256'] and
                row['native_exit'] == 0, 'ECS physical process identity or exit differs')
        seen.add(identity)
        definition = CASES[row['case']]
        result = row['result']
        require(result['client_query_ecs'] == f"{definition['address']}/{definition['source']}" and
                result['peer_query_ecs'] == result['peer_response_ecs'] == definition['peer_ecs'] and
                result['peer_requests'] == [1, 0] and result['late_peer_request'] is False and
                result['answer'] == SPEC['answer'] and result['answer_ttls'] == [SPEC['ttl'], SPEC['ttl']] and
                result['client_rcodes'] == [0, 0] and result['peer_observer_control'] is True,
                'ECS physical application or peer observation differs')
        if row['role'] == 'ordinary':
            require(set(row) == {'repeat', 'case', 'role', 'process', 'result', 'native_exit'},
                    'ordinary ECS process claimed profile evidence')
            continue
        require(set(row) == {'repeat', 'case', 'role', 'process', 'result', 'native_exit',
                             'raw_sha256', 'archive_sha256', 'blocks'} and
                re.fullmatch('[a-f0-9]{64}', row['raw_sha256']) and
                re.fullmatch('[a-f0-9]{64}', row['archive_sha256']) and
                json.dumps(row['blocks'], sort_keys=True) ==
                json.dumps(expected_blocks(row['case'], records), sort_keys=True),
                'instrumented ECS physical blocks differ')
    by_key = {(row['repeat'], row['case'], row['role']): row for row in report['observations']}
    for repeat in range(2):
        for case in CASES:
            require(by_key[repeat, case, 'instrumented']['result'] ==
                    by_key[repeat, case, 'ordinary']['result'],
                    'ECS instrumented/ordinary observable result differs')
    return dict(processes=8, instrumented_profiles=4, active_record=records[0],
                zero_in_observed_profiles=records[1], pair_credit=0,
                global_exclusion=False, review='pending independent review')


def audit(report, work, binary):
    inventory, disposition, _ordinary, symbol = bindings()
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    for row in report['observations']:
        folder = work / f"{row['repeat']}-{row['case']}-{row['role']}"
        archive = folder / 'profile.profraw.gz'
        if row['role'] == 'ordinary':
            require(not archive.exists() and not (folder / 'profile.profraw').exists(),
                    'ordinary ECS case retained a profile')
            continue
        data = gzip.decompress(archive.read_bytes())
        require(sha(archive) == row['archive_sha256'] and sha256(data).hexdigest() == row['raw_sha256'] and
                read_physical(data, disposition, binary=binary)[symbol] == row['blocks'], 'ECS physical raw archive differs')
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            raw = Path(temporary) / 'profile.profraw'
            raw.write_bytes(data)
            profile_counts(raw, llvm, symbol, row['blocks'], inventory['linked_totals']['profile_records'],
                           disposition['functions'][symbol]['live_mapping']['cfg'])
    return 4


def verify(report_path=None):
    selected = CURRENT / 'ecs-maximum-copies.json' if report_path is None else Path(report_path)
    return validate(json.loads(selected.read_bytes()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path, nargs='?')
    parser.add_argument('--instrumented', type=Path)
    parser.add_argument('--ordinary', type=Path)
    parser.add_argument('--verify', type=Path, help='validate an archived normalized report')
    args = parser.parse_args()
    if args.verify:
        record = json.loads(args.verify.read_bytes())
        print(validate(record))
        if args.work:
            require(args.instrumented is not None, 'raw ECS audit requires the instrumented executable')
            print(audit(record, args.work.resolve(), args.instrumented.resolve()),
                  'physical profiles reconstructed and checked')
    else:
        require(args.work is not None and args.instrumented is not None and args.ordinary is not None,
                'capture requires work, instrumented and ordinary daemon paths')
        record = collect(args.work.resolve(), args.instrumented.resolve(), args.ordinary.resolve())
        print(validate(record))
