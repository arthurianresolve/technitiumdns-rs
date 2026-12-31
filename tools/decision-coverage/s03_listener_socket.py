#!/usr/bin/env python3
"""Capture one DNS request and one listener-helper invocation per fresh daemon."""

import argparse
import gzip
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'tools/reference'), str(ROOT/'tools/transport')]
import multi_interface_udp as wire
import s03_listener_socket_cases as cases
import s03_mapping_dispositions as mapping
from runtime_source import capture_runtime_source, same_runtime_source

from s03_cohort import ORDINARY
HELPERS = ('tools/reference/s03_listener_socket_cases.py', 'tools/transport/multi_interface_udp.py')
REPORT_FIELDS = dict(schema=1, case='S03-LISTENER-SOCKET-001',
    scope='four exported listener conditions only; no whole-function or release coverage claim',
    review_status='candidate observations only; independent application, source and mapping review pending',
    completion_proof_status='source-bound proposal; skipped evaluations remain skipped',
    accepted_pair_credit=0, release_critical_denominator=None, release_coverage_percent=None)


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    with Path(path).open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def binding():
    inventory = mapping.inventory()
    disposition = json.loads(mapping.REPORT.read_bytes())
    mapping.validate(disposition)
    matches = [(name, row) for name, row in disposition['functions'].items() if row['source_path'] == cases.SOURCE]
    require(len(matches) == 1, 'listener compiled function is ambiguous')
    name, row = matches[0]
    require(len(row['physical_counter_records']) == 1 and row['physical_attribution'] ==
            'one physical counter block; no observation credit', 'listener physical attribution is unresolved')
    source = (ROOT/cases.SOURCE).read_bytes()
    spans = cases.condition_spans(source)
    require([b['span'] for b in inventory['functions'][name]['branches']] == spans and
            row['branch_indices'] == [0, 1, 2, 3], 'listener branch inventory differs')
    lines = source.splitlines()
    for (line, col, end, stop), expression in zip(spans, cases.EXPRESSIONS, strict=True):
        require(line == end and lines[line-1][col-1:stop-1].decode() == expression,
                'listener primitive source occurrence differs')
    ordinary = json.loads(ORDINARY.read_bytes())
    require(same_runtime_source(ROOT, ordinary['source_commit'], inventory['build']['source_commit']),
            'ordinary source cohort differs')
    return inventory, disposition, ordinary, name, row


def llvm_tools(inventory):
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip())/'lib/rustlib/x86_64-unknown-linux-gnu/bin'
    require(all(sha(llvm/tool) == digest for tool, digest in inventory['build']['llvm_sha256'].items()),
            'listener LLVM identity differs')
    return llvm


def observe(binary, name, folder, role):
    folder.mkdir()
    config = folder/'policy.json'
    config.write_bytes(cases.policy_bytes(name))
    raw = folder/'case.profraw'
    require(not raw.exists(), 'listener case profile already exists')
    child = subprocess.Popen([binary, *cases.arguments(name)], cwd=folder,
        env=dict(os.environ, LLVM_PROFILE_FILE=str(raw), LC_ALL='C'),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        ready = [wire.line(child), wire.line(child)]
        require(re.fullmatch(r'admin listening on 127\.0\.0\.1:[1-9][0-9]*', ready[0]) and
                0 < int(ready[0].rsplit(':', 1)[1]) <= 65535 and
                ready[1] == 'DNS listening on '+cases.listener(name), 'listener readiness differs')
        process = wire.identity(child.pid)
        process['binary_sha256'] = sha(f'/proc/{child.pid}/exe')
        initial = wire.snapshot(child)
        require(initial == {event: 0 for event in wire.EVENTS}, 'listener initial counter state differs')
        family = cases.CASES[name]['family']
        destination = ['127.0.0.1', cases.PORT] if family == 4 else ['::1', cases.PORT, 0, 0]
        question = wire.question(cases.identifier(name), cases.NAME, 16)
        with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.2', 0) if family == 4 else ('::1', 0, 0, 0))
            client.settimeout(3)
            local = list(client.getsockname())
            require(client.sendto(question, tuple(destination)) == len(question), 'short listener query send')
            reply, source = client.recvfrom(65536)
            answer = wire.answer(reply, question, 16, cases.expected_reply(name)['value'])
            require(answer == cases.expected_reply(name) and list(source) == destination,
                    'listener reply fields or kernel source differ')
            require(not select.select([client], [], [], cases.QUIET_MS/1000)[0], 'duplicate listener reply')
        expected = {event: int(event in ('received', 'dispatched', 'replied')) for event in wire.EVENTS}
        deadline = time.monotonic()+3
        final = wire.snapshot(child)
        reads = 1
        while final != expected and time.monotonic() < deadline:
            require(all(0 <= final[event] <= expected[event] for event in wire.EVENTS), 'unexpected listener counter event')
            time.sleep(0.01)
            final = wire.snapshot(child)
            reads += 1
        require(final == expected, 'listener final counter state differs')
        child.send_signal(signal.SIGTERM)
        out, err = child.communicate(timeout=3)
        require(child.returncode == 0 and out == err == b'', 'listener did not terminate cleanly')
        require(config.read_bytes() == cases.policy_bytes(name), 'listener policy input changed')
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, kind) as rebound:
                rebound.bind(tuple(destination))
        require(raw.is_file() is (role == 'instrumented'), 'listener profile role differs')
        application = dict(reply=answer, query_sha256=sha256(question).hexdigest(),
            response_sha256=sha256(reply).hexdigest(), destination=destination, source=list(source),
            client=local, initial_counters=initial, final_counters=final, final_snapshot_reads=reads,
            quiet_ms=cases.QUIET_MS, native_exit=0, trailing_stdout='', trailing_stderr='',
            input_unchanged=True, udp_rebound=True, tcp_rebound=True)
        (folder/'wire.json').write_text(json.dumps(dict(query_hex=question.hex(), response_hex=reply.hex(),
            process=process, argv=cases.arguments(name), application=application), indent=2)+'\n')
        return dict(process=process, argv=cases.arguments(name), policy_sha256=sha(config),
                    application=application, case_verdict='pass')
    finally:
        wire.stop(child)


def function_counts(export, name, spans):
    data, = json.loads(export)['data']
    matches = [f for f in data['functions'] if f['name'] == name]
    require(len(matches) == 1, 'listener export function attribution differs')
    function, = matches
    require(type(function['count']) is int and function['count'] == 1 and len(function['branches']) == 4,
            'listener helper lacks one attributable invocation')
    for branch, span in zip(function['branches'], spans, strict=True):
        require(len(branch) == 9 and all(type(v) is int for v in branch) and branch[-1] == 4 and
                branch[:4] == span and function['filenames'][branch[6]].endswith('/'+cases.SOURCE),
                'listener compiled source condition differs')
    return [branch[4:6] for branch in function['branches']]


def collect(work, instrumented, ordinary, parent_namespace):
    require(socket.if_nameindex() == [(1, 'lo')] and os.readlink('/proc/self/ns/net') != parent_namespace,
            'listener capture requires a private loopback-only network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    base, _, baseline, name, compiled = binding()
    expected_binaries = dict(instrumented=base['build']['binary_sha256'], ordinary=baseline['binary_sha256'])
    require(dict(instrumented=sha(instrumented), ordinary=sha(ordinary)) == expected_binaries,
            'listener executable identities differ')
    llvm = llvm_tools(base)
    work.mkdir()
    report = dict(**REPORT_FIELDS, build_source_commit=base['build']['source_commit'],
        runtime_source=capture_runtime_source(ROOT, base['build']['source_commit']),
        inventory_sha256=sha(mapping.INVENTORY), mapping_sha256=sha(mapping.REPORT),
        ordinary_record_sha256=sha(ORDINARY), binary_sha256=expected_binaries,
        collector_sha256=sha(Path(__file__)), helper_sha256={p: sha(ROOT/p) for p in HELPERS},
        source_sha256=sha(ROOT/cases.SOURCE), compiled_occurrence=name,
        live_cfg=compiled['live_mapping']['cfg'], physical_counter=compiled['physical_counter_records'][0],
        namespace=os.readlink('/proc/self/ns/net'), parent_namespace=parent_namespace,
        definitions=cases.CASES, spans=cases.condition_spans((ROOT/cases.SOURCE).read_bytes()),
        expressions=cases.EXPRESSIONS,
        pairs=cases.pair_proposals(), observations=[])
    for repeat in range(2):
        for case in cases.CASES:
            for role, binary in (('instrumented', instrumented), ('ordinary', ordinary)):
                folder = work/f'{repeat}-{case}-{role}'
                row = dict(repeat=repeat, case=case, role=role, **observe(binary, case, folder, role))
                require(row['process']['binary_sha256'] == expected_binaries[role], 'executed listener binary differs')
                if role == 'instrumented':
                    raw = folder/'case.profraw'
                    profile = folder/'case.profdata'
                    subprocess.run([llvm/'llvm-profdata', 'merge', raw, '-o', profile], check=True, capture_output=True)
                    exported = subprocess.check_output([llvm/'llvm-cov', 'export', binary,
                                                       f'-instr-profile={profile}', f'-name={name}'])
                    counts = function_counts(exported, name, report['spans'])
                    require(counts == cases.expected_counts(case), 'listener observed condition evaluations differ')
                    packed = gzip.compress(raw.read_bytes(), compresslevel=5, mtime=0)
                    require(sha256(gzip.decompress(packed)).hexdigest() == sha(raw), 'listener raw compression differs')
                    archive = raw.with_name(raw.name+'.gz')
                    archive.write_bytes(packed)
                    export_archive = folder/'export.json.gz'
                    export_archive.write_bytes(gzip.compress(exported, compresslevel=5, mtime=0))
                    require(gzip.decompress(export_archive.read_bytes()) == exported, 'listener export compression differs')
                    row.update(function_entries=1, counts=counts, raw_sha256=sha(raw),
                               raw_archive_sha256=sha(archive), export_sha256=sha256(exported).hexdigest(),
                               export_archive_sha256=sha(export_archive))
                    raw.unlink()
                    profile.unlink()
                report['observations'].append(row)
                (work/'report.json').write_text(json.dumps(report, indent=2)+'\n')
                print(repeat, case, role, 'passed', flush=True)
    require(len({(r['process']['pid'], r['process']['start_ticks']) for r in report['observations']}) == 24,
            'listener case process identity reused')
    print('Four isolated candidate pairs captured; independent review remains open', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--instrumented', type=Path, required=True)
    parser.add_argument('--ordinary', type=Path, required=True)
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--parent-namespace')
    args = parser.parse_args()
    if args.worker:
        collect(args.work.resolve(), args.instrumented.resolve(), args.ordinary.resolve(), args.parent_namespace)
    else:
        require(not args.work.exists(), 'listener capture directory already exists')
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
            str(Path(__file__).resolve()), str(args.work.resolve()), '--instrumented', str(args.instrumented.resolve()),
            '--ordinary', str(args.ordinary.resolve()), '--worker',
            '--parent-namespace', os.readlink('/proc/self/ns/net')], check=True)
