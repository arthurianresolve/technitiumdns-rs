#!/usr/bin/env python3
"""Capture/replay the archived daemon's EDE retain-loop observations."""

import argparse
import gzip
from hashlib import md5, sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
import s03_ede_options as cases
import s03_ede_observer as proof
from s03_daemon_loopback_policy import llvm_tools, sha
from s03_matrix import branches

spec = spec_from_file_location('ecs_hardware_capture', ROOT / 'tools/decision-coverage/s03_ecs_pattern_observer.py')
hardware = module_from_spec(spec)
spec.loader.exec_module(hardware)
GDB_SCRIPT = 'tools/decision-coverage/s03_ede_gdb.py'
POINTS = {'entry': 0, 'prefix': 0x54, 'compact': 0x128, 'return': 0x1fc}


def run(command):
    result = subprocess.run(command, capture_output=True, check=True)
    if result.stderr:
        raise ValueError('EDE mapping command produced diagnostics')
    return result.stdout


def mapping(binary, shared, llvm, folder, replay):
    layout, disassembly = folder / 'layout.json.gz', folder / 'retain.disassembly'
    if not replay:
        layout.write_bytes(gzip.compress(run([llvm / 'llvm-readobj', '--elf-output-style=JSON', '--sections',
                                             '--symbols', '--relocations', binary]), compresslevel=1, mtime=0))
    elf, = json.loads(gzip.decompress(layout.read_bytes()))
    symbols = [row['Symbol'] for row in elf['Symbols']]
    function, = [row for row in symbols if 'discard_malformed_response_ede' in row['Name']['Name']
                 and '6retain' in row['Name']['Name'] and row['Type']['Name'] == 'Function']
    text, = [row['Section'] for row in elf['Sections'] if row['Section']['Name']['Name'] == '.text']
    if not text['Address'] <= function['Value'] < function['Value'] + function['Size'] <= text['Address'] + text['Size']:
        raise ValueError('EDE retain code lies outside executable text')
    with binary.open('rb') as stream:
        stream.seek(text['Offset'] + function['Value'] - text['Address'])
        code = stream.read(function['Size'])
    if len(code) != function['Size']:
        raise ValueError('EDE retain code is truncated')
    if not replay:
        disassembly.write_bytes(run([shutil.which('objdump'), '-d', '--no-show-raw-insn',
                                     '--disassemble=' + function['Name']['Name'], binary]))
    closure = shared['sites'][373]['occurrences'][0]['compiled_occurrence']
    ref = md5(closure.encode(), usedforsecurity=False).digest()[:8].hex()
    linked = shared['linked']['symbols'][ref]
    first, count = linked['blocks'][0]
    section, = [row['Section'] for row in elf['Sections'] if row['Section']['Name']['Name'] == '__llvm_prf_cnts']
    counter_start = section['Address'] + first * 8
    copies = {'prefix': [], 'compact': []}
    for line in disassembly.read_text().splitlines():
        matched = re.fullmatch(r'\s*([0-9a-f]+):\s+(.+)', line)
        if not matched:
            continue
        address, assembly = int(matched[1], 16), matched[2]
        offset = address - function['Value']
        if not 0 <= offset < function['Size']:
            raise ValueError('EDE disassembly includes another function')
        operation, _, comment = assembly.partition('#')
        operation = re.sub(r'\s+', ' ', operation.split('<', 1)[0].strip())
        if operation.startswith('j'):
            opcode, target = operation.split()
            operation = f'{opcode} +0x{int(target, 16) - function["Value"]:x}'
        if comment:
            target = int(comment.split()[0], 16)
            index, remainder = divmod(target - counter_start, 8)
            if not remainder and 0 <= index < count:
                operation = re.sub(r'0x[0-9a-f]+\(%rip\)', f'counter[{index}]', operation)
        for label, (start, end) in {'prefix': (0x54, 0xac), 'compact': (0x128, 0x182)}.items():
            if start <= offset < end:
                copies[label].append([offset, operation])
    return dict(symbol=function['Name']['Name'], address=function['Value'], size=function['Size'],
                code_sha256=sha256(code).hexdigest(), points=POINTS, layout_sha256=sha(layout),
                disassembly_sha256=sha(disassembly), closure_symbol=closure, linked=linked, copies=copies)


def observe(binary, case, raw, debugger=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        peer.bind(('127.0.0.1', 0))
        client.bind(('127.0.0.1', 0))
        command = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                   '--upstream-udp', f'127.0.0.1:{peer.getsockname()[1]}']
        environment = dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw))
        if debugger:
            gdb, config = debugger
            trace, pid_file = raw.with_suffix('.trace.json'), raw.with_suffix('.pid')
            environment.update(TDNS_EDE_CONFIG=str(config), TDNS_EDE_TRACE=str(trace), TDNS_EDE_PID=str(pid_file))
            command = [gdb, '--batch', '--quiet', '--nx', '--return-child-result',
                       '-ex', 'source ' + str(ROOT / GDB_SCRIPT), '--args', *command]
        process = subprocess.Popen(command, cwd=raw.parent, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, bufsize=0, start_new_session=True)
        logs = []
        try:
            readiness = []
            deadline = time.monotonic() + 20
            while len(readiness) < 2:
                if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                    raise ValueError('EDE daemon readiness timed out')
                line = process.stdout.readline()
                logs.append(line)
                if not line:
                    raise ValueError('EDE process exited before readiness')
                match = re.fullmatch(rb'(admin|DNS) listening on 127\.0\.0\.1:([1-9][0-9]*)\n', line)
                if match:
                    label, port = match[1].decode(), int(match[2])
                    if label != ('admin', 'DNS')[len(readiness)] or not 0 < port <= 65535:
                        raise ValueError('EDE daemon readiness differs')
                    readiness.append(label)
                    destination = ('127.0.0.1', port)
                elif not debugger:
                    raise ValueError('EDE daemon produced unexpected startup output')
            query = cases.query(case)
            client.sendto(query, destination)
            requests, replies, response = [], [], None
            deadline, quiet = time.monotonic() + 10, None
            while True:
                remaining = (quiet if quiet is not None else deadline) - time.monotonic()
                if remaining <= 0:
                    if response is None:
                        raise ValueError('EDE client response timed out')
                    break
                ready, _, _ = select.select([peer, client], [], [], remaining)
                for sock in ready:
                    packet, source = sock.recvfrom(65535)
                    if sock is peer:
                        if requests or packet != query:
                            raise ValueError('EDE peer received unexpected DNS work')
                        answer = cases.peer_reply(case)
                        requests.append(packet.hex())
                        replies.append(answer.hex())
                        peer.sendto(answer, source)
                    else:
                        if response is not None or source != destination:
                            raise ValueError('EDE client received an extra reply or wrong source')
                        response = packet.hex()
                        quiet = time.monotonic() + cases.WINDOW_MS / 1000
            if debugger:
                pid = int(pid_file.read_text())
                if f'PPid:\t{process.pid}\n' not in Path(f'/proc/{pid}/status').read_text() or process.poll() is not None:
                    raise ValueError('EDE inferior is not this debugger child')
                os.kill(pid, signal.SIGTERM)
            else:
                process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=10)
            logs.append(stdout)
            observed = json.loads(trace.read_bytes()) if debugger else None
            outcome = dict(query_hex=query.hex(), response_hex=response, peer_queries=requests, peer_replies=replies,
                           observation_window_ms=cases.WINDOW_MS, reply_source_matches=True,
                           exit=observed['exit'] if debugger else process.returncode, stderr=stderr.decode())
            if outcome != cases.expected(case) or process.returncode != 0:
                raise ValueError(('EDE application or debugger mismatch', outcome, cases.expected(case), process.returncode))
            return dict(outcome=outcome, trace=observed, process_exit=process.returncode,
                        profile_sha256=sha(raw) if raw.exists() else None)
        finally:
            raw.with_suffix('.log').write_bytes(b''.join(logs))
            hardware.stop_debugger(process)


def checksum_control(binary, gdb, config, folder, replay):
    raw, trace, pid_file = (folder / name for name in ('rejected.profraw', 'rejected.trace.json', 'rejected.pid'))
    bad = json.loads(config.read_bytes())
    bad['code_sha256'] = '0' * 64
    changed = folder / 'wrong-code.json'
    if not replay:
        folder.mkdir()
        changed.write_text(json.dumps(bad))
        environment = dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw),
                           TDNS_EDE_CONFIG=str(changed), TDNS_EDE_TRACE=str(trace), TDNS_EDE_PID=str(pid_file))
        process = subprocess.Popen([gdb, '--batch', '--quiet', '--nx', '--return-child-result',
                                    '-ex', 'source ' + str(ROOT / GDB_SCRIPT), '--args', binary,
                                    '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0'],
                                   cwd=folder, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=20)
            (folder / 'stdout').write_bytes(stdout)
            (folder / 'stderr').write_bytes(stderr)
            (folder / 'exit.json').write_text(json.dumps(process.returncode))
        finally:
            hardware.stop_debugger(process)
    if json.loads(changed.read_bytes()) != bad:
        raise ValueError('EDE checksum setup differs from a single changed digest')
    stdout, stderr = ((folder / name).read_bytes() for name in ('stdout', 'stderr'))
    if re.search(rb"^(?:Python Exception <class 'ValueError'>|ValueError): EDE observer target code bytes changed$",
                 stderr, re.M) is None:
        raise ValueError('EDE checksum control failed for another reason')
    return dict(exit=json.loads((folder / 'exit.json').read_bytes()), category='target code bytes changed',
                stdout_sha256=sha(folder / 'stdout'), stderr_sha256=sha(folder / 'stderr'),
                trace_present=trace.exists(), profile_present=raw.exists(), readiness_seen=b' listening on ' in stdout)


def collect(binary, ordinary, folder, replay):
    if sha(Path(__file__)) != sha(ROOT / 'tools/decision-coverage/s03_ede_observer.py'):
        raise ValueError('EDE executing collector differs from its pinned source')
    base = json.loads((ROOT / 'evidence/s03/current/map.json').read_bytes())
    shared = json.loads((ROOT / 'evidence/s03/current/shared-inventory.json').read_bytes())
    extensions = json.loads((ROOT / 'evidence/s03/current/transport-extensions.json').read_bytes())
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('EDE executable identity differs')
    if not replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('EDE capture requires a fresh network namespace')
        run(['ip', 'link', 'set', 'lo', 'up'])
        folder.mkdir(parents=True, mode=0o700)
    llvm, gdb = llvm_tools(), Path(shutil.which('gdb'))
    tools = {name: dict(sha256=sha(path), version=run([path, '--version']).decode().strip())
             for name, path in (('gdb', gdb), ('objdump', Path(shutil.which('objdump'))),
                                *((name, llvm / name) for name in ('llvm-cov', 'llvm-profdata', 'llvm-readobj')))}
    mapped = mapping(binary, shared, llvm, folder, replay)
    proof.mapping_check(shared, mapped)
    config = folder / 'observer.json'
    expected_config = {key: mapped[key] for key in ('symbol', 'size', 'code_sha256', 'points')}
    expected_config['observer_sha256'] = sha(ROOT / GDB_SCRIPT)
    if not replay:
        config.write_text(json.dumps(expected_config))
    if json.loads(config.read_bytes()) != expected_config:
        raise ValueError('EDE observer configuration changed')
    source = json.loads((ROOT / 'evidence/s03/current/source-syntax.json').read_bytes())
    crosswalk = json.loads((ROOT / 'evidence/s03/current/source-crosswalk.json').read_bytes())
    identity = proof.inputs(ROOT)
    if not replay:
        (folder / 'identity.json').write_text(json.dumps(identity))
    if identity != json.loads((folder / 'identity.json').read_bytes()):
        raise ValueError('EDE capture inputs changed')
    report = dict(schema='technitiumdns-rs.s03-ede-observer.v1', mapping=mapped, inputs=identity, tools=tools,
                  binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), review_status=proof.REVIEW,
                  scope_status=proof.SCOPE, aggregate_pattern_credit=None, release_denominator=None,
                  release_coverage_percent=None, previous_profiles_used_as_copy_observations=[],
                  source_bound=proof.source_bound(ROOT, shared, source, crosswalk), trials=[{}, {}], controls=[])
    observations = {}
    for trial, rows in enumerate(report['trials']):
        report['controls'].append(checksum_control(binary, gdb, config, folder / f'checksum-{trial}', replay))
        for case in cases.CASES:
            work = folder / f'{case}-{trial}'
            log = work / 'observations.json'
            if not replay:
                work.mkdir()
                observed = observe(binary, case, work / 'observed.profraw', (gdb, config))
                control = observe(binary, case, work / 'control.profraw')
                normal = observe(ordinary, case, work / 'ordinary.profraw')
                if normal['profile_sha256'] is not None:
                    raise ValueError('EDE ordinary build produced a profile')
                log.write_text(json.dumps(dict(observed=observed, control=control, ordinary=normal)))
            row = json.loads(log.read_bytes())
            if row['observed']['trace'] != json.loads((work / 'observed.trace.json').read_bytes()):
                raise ValueError('EDE retained trace differs')
            for label in ('observed', 'control'):
                raw = work / (label + '.profraw')
                with hardware.raw_profile(raw) as actual:
                    if row[label]['profile_sha256'] != sha(actual):
                        raise ValueError('EDE retained profile changed')
                    row[label]['counts'], row[label]['record'] = hardware.helper_observations(
                        actual, binary, llvm, shared, mapped['closure_symbol'])
                    if label == 'observed':
                        combined = base['sites'] + extensions['sites'] + shared['sites']
                        boundaries = len(base['sites']), len(base['sites']) + len(extensions['sites'])
                        fields = dict(counts={}, extensions={}, shared={})
                        for key, counts in branches(actual, binary, llvm, combined).items():
                            index, occurrence = map(int, key.split('.'))
                            if index < boundaries[0]:
                                field, start = 'counts', 0
                            elif index < boundaries[1]:
                                field, start = 'extensions', boundaries[0]
                            else:
                                field, start = 'shared', boundaries[1]
                            fields[field][f'{index-start}.{occurrence}'] = counts
                        row.update(profile_sha256=row[label]['profile_sha256'], outcome=row[label]['outcome'],
                                   **fields)
                if not replay:
                    hardware.archive_profile(raw, row[label]['profile_sha256'])
            rows[case] = row
            observations[trial, case] = proof.trace_rows(mapped, row['observed']['trace'], sha(ROOT / GDB_SCRIPT), case)
            print(trial, case, flush=True)
    from collections import Counter
    totals = Counter()
    for callbacks in observations.values():
        totals.update(retain_entries=2, normal_returns=2, callbacks=len(callbacks),
                      prefix=sum(item['copy'] == 'prefix' for item in callbacks),
                      compact=sum(item['copy'] == 'compact' for item in callbacks),
                      length_true=sum(item['length'] is True for item in callbacks),
                      length_false=sum(item['length'] is False for item in callbacks),
                      length_skipped=sum(item['length'] is None for item in callbacks))
    report.update(totals=dict(totals), length_pairs=proof.pairs(report, observations))
    if identity != proof.inputs(ROOT) or sha(binary) != report['binary_sha256']:
        raise ValueError('EDE inputs changed during capture')
    proof.validate(ROOT, base, shared, source, crosswalk, report)
    output = folder / 'ede-observer.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if replay:
        if output.read_text() != encoded:
            raise ValueError('EDE raw replay differs')
    else:
        output.write_text(encoded)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    collect(args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve(), args.replay)
