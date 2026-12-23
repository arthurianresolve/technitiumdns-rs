#!/usr/bin/env python3
"""Observe the archived daemon's ECS length/tag instructions with hardware probes."""

import argparse
from collections import Counter
from contextlib import contextmanager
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
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

import s03_ecs_options as cases
from s03_ecs_pattern_observer import (
    CALL_SUFFIXES, FORMULA, KEY, POINTS, REVIEW, SCOPE, inputs, mapping_check, pair, source_bound, trace_rows, validate,
)
from s03_daemon_loopback_policy import ROOT, llvm_tools, sha
from s03_counter_inventory import ENTRY
from s03_ecs_options import CASES
from verify_s03_matrix import slots


GDB_SCRIPT = 'tools/decision-coverage/s03_ecs_pattern_gdb.py'


def run(command):
    result = subprocess.run(command, check=True, capture_output=True)
    if result.stderr:
        raise ValueError(f'{Path(command[0]).name} produced unexpected diagnostics')
    return result.stdout


def static_mapping(binary, shared, llvm, objdump, work, replay):
    symbol = slots(shared)[KEY][1]['compiled_occurrence']
    elf, disassembly = work / 'layout.json.gz', work / 'helper.disassembly'
    if not replay:
        elf.write_bytes(gzip.compress(run([llvm / 'llvm-readobj', '--elf-output-style=JSON', '--sections', '--symbols',
                                          '--relocations', binary]), compresslevel=1, mtime=0))
        disassembly.write_bytes(run([objdump, '-d', '--no-show-raw-insn', '--disassemble=' + symbol, binary]))
    obj, = json.loads(gzip.decompress(elf.read_bytes()))
    if obj['FileSummary']['Format'] != 'elf64-x86-64':
        raise ValueError('ECS hardware observer requires the pinned ELF architecture')
    sections = {row['Section']['Name']['Name']: row['Section'] for row in obj['Sections']}
    symbols = [row['Symbol'] for row in obj['Symbols']]
    function, = [row for row in symbols if row['Name']['Name'] == symbol]
    text = sections['.text']

    def code(row):
        start, size = row['Value'], row['Size']
        if row['Type']['Name'] != 'Function' or not text['Address'] <= start < start + size <= text['Address'] + text['Size']:
            raise ValueError('ECS hardware observer function is outside executable text')
        with binary.open('rb') as image:
            image.seek(text['Offset'] + start - text['Address'])
            data = image.read(size)
        if len(data) != size:
            raise ValueError('ECS hardware observer function bytes are truncated')
        return sha256(data).hexdigest()

    ref = md5(symbol.encode(), usedforsecurity=False).digest()[:8].hex()
    linked = shared['linked']['symbols'][ref]
    first, count = linked['blocks'][0]
    counter_start = sections['__llvm_prf_cnts']['Address'] + first * 8
    relocations = {row['Relocation']['Offset']: row['Relocation']
                   for section in obj['Relocations'] for row in section['Relocs']}
    instructions = []
    for line in disassembly.read_text().splitlines():
        matched = re.fullmatch(r'\s*([0-9a-f]+):\s+(.+)', line)
        if matched:
            address, assembly = int(matched[1], 16), matched[2]
            if not function['Value'] <= address < function['Value'] + function['Size']:
                raise ValueError('ECS hardware disassembly includes another function')
            instructions.append((address - function['Value'], assembly))
    prefix, calls = [], {}
    for offset, assembly in instructions:
        if offset >= 0x72:
            break
        operation, _, comment = assembly.partition('#')
        operation = re.sub(r'\s+', ' ', operation.split('<', 1)[0].strip())
        if operation.startswith(('je ', 'jne ')):
            opcode, target = operation.split()
            operation = f'{opcode} +0x{int(target, 16) - function["Value"]:x}'
        elif operation.startswith('call '):
            target = int(comment.split()[0], 16)
            relocation = relocations[target]
            targets = [row for row in symbols if row['Value'] == relocation['Addend']
                       and row['Type']['Name'] == 'Function']
            selected = [(label, row) for label, suffix in CALL_SUFFIXES.items() for row in targets
                        if row['Name']['Name'].endswith(suffix)]
            if len(selected) != 1 or relocation['Type']['Name'] != 'R_X86_64_RELATIVE':
                raise ValueError('ECS hardware observer cannot resolve its helper method')
            label, row = selected[0]
            if label in calls:
                raise ValueError('ECS hardware observer method call is repeated')
            calls[label] = dict(symbol=row['Name']['Name'], size=row['Size'], code_sha256=code(row),
                                relocation=relocation['Type']['Name'])
            operation = 'call GOT:' + label
        elif operation.startswith('lock incq '):
            target = int(comment.split()[0], 16)
            index, remainder = divmod(target - counter_start, 8)
            if remainder or not 0 <= index < count:
                raise ValueError('ECS hardware prefix increments another function counter')
            operation = f'lock incq counter[{index}]'
        prefix.append([offset, operation])
    mapping = dict(symbol=symbol, architecture='elf64-x86-64', byte_order='little', size=function['Size'],
                   code_sha256=code(function), prefix=prefix, points=POINTS, formula=FORMULA,
                   normal_returns=[offset for offset, assembly in instructions if assembly.strip() == 'ret'],
                   calls=calls, linked=linked, layout_sha256=sha(elf), disassembly_sha256=sha(disassembly))
    mapping_check(shared, mapping)
    return mapping


def helper_observations(raw, binary, llvm, shared, symbol):
    selected = {key: pair for key, pair in slots(shared).items() if pair[1]['compiled_occurrence'] == symbol}
    paths = {site['path'] for site, _ in selected.values()}
    with tempfile.TemporaryDirectory(dir=raw.parent) as temp:
        profile = Path(temp) / 'helper.profdata'
        run([llvm / 'llvm-profdata', 'merge', raw, '-o', profile])
        export = json.loads(run([llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}',
                                 *(ROOT / path for path in sorted(paths))]))
    functions = [function for block in export['data'] for function in block['functions'] if function['name'] == symbol]
    if len(functions) != 1:
        raise ValueError('ECS hardware helper export is absent or ambiguous')
    function, = functions
    counts = {}
    for key, (site, occurrence) in selected.items():
        branch = function['branches'][occurrence['branch_index']]
        if (function['filenames'][branch[6]] != str(ROOT / site['path'])
                or branch[:4] != [site['line'], site['column'], occurrence['end_line'], occurrence['end_column']]):
            raise ValueError('ECS hardware source mapping differs')
        counts[key] = [*branch[4:6], function['count']]
    records = [row for row in ENTRY.findall(run([llvm / 'llvm-profdata', 'show', '--all-functions', raw]))
               if row[0].decode() == symbol]
    if len(records) != 1:
        raise ValueError('ECS hardware helper raw record is absent or ambiguous')
    _, cfg, size, entries = records[0]
    if any(value[2] != int(entries) for value in counts.values()):
        raise ValueError('ECS hardware raw and exported function entries differ')
    return counts, [cfg.decode(), int(size), len(records)]


@contextmanager
def raw_profile(path):
    if path.exists():
        yield path
    else:
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            raw = Path(folder) / path.name
            raw.write_bytes(gzip.decompress(path.with_name(path.name + '.gz').read_bytes()))
            yield raw


def archive_profile(path, expected_digest):
    data = path.read_bytes()
    if sha256(data).hexdigest() != expected_digest:
        raise ValueError('ECS hardware profile changed before archival')
    target = path.with_name(path.name + '.gz')
    if target.exists():
        raise ValueError('ECS hardware profile archive already exists')
    target.write_bytes(gzip.compress(data, compresslevel=1, mtime=0))
    if sha256(gzip.decompress(target.read_bytes())).digest() != sha256(data).digest():
        raise ValueError('ECS hardware profile archive differs')
    path.unlink()


def stop_debugger(process):
    # Only this debugger's direct children belong to this isolated capture.
    children = Path(f'/proc/{process.pid}/task/{process.pid}/children')
    if process.poll() is None:
        for value in children.read_text().split() if children.exists() else ():
            try:
                os.kill(int(value), signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.kill()
        process.communicate()


def checksum_control(binary, gdb, folder, config, replay):
    raw, trace, pid_file = (folder / name for name in ('rejected.profraw', 'rejected.trace.json', 'rejected.pid'))
    bad = json.loads(config.read_bytes())
    bad['code_sha256'] = '0' * 64
    changed = folder / 'wrong-code.json'
    if not replay:
        folder.mkdir()
        changed.write_text(json.dumps(bad))
        environment = dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw),
                           TDNS_ECS_PATTERN_CONFIG=str(changed), TDNS_ECS_PATTERN_TRACE=str(trace),
                           TDNS_ECS_PATTERN_PID=str(pid_file))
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
            stop_debugger(process)
    if json.loads(changed.read_bytes()) != bad:
        raise ValueError('ECS hardware checksum setup differs from its single changed digest')
    stdout, stderr = ((folder / name).read_bytes() for name in ('stdout', 'stderr'))
    if re.search(rb"^(?:Python Exception <class 'ValueError'>|ValueError): hardware observer target helper code bytes changed$",
                 stderr, re.M) is None:
        raise ValueError('ECS hardware checksum control failed for another reason')
    return dict(exit=json.loads((folder / 'exit.json').read_bytes()), category='target helper code bytes changed',
                stdout_sha256=sha(folder / 'stdout'), stderr_sha256=sha(folder / 'stderr'),
                trace_present=trace.exists(), profile_present=raw.exists(), readiness_seen=b' listening on ' in stdout)


def observed(binary, gdb, case, stem, config):
    raw, trace, pid_file = (stem.with_suffix(suffix) for suffix in ('.profraw', '.trace.json', '.pid'))
    environment = dict(os.environ, LC_ALL='C', LLVM_PROFILE_FILE=str(raw),
                       TDNS_ECS_PATTERN_CONFIG=str(config), TDNS_ECS_PATTERN_TRACE=str(trace),
                       TDNS_ECS_PATTERN_PID=str(pid_file))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        peer.bind(('127.0.0.1', 0))
        client.bind(('127.0.0.1', 0))
        process = subprocess.Popen([gdb, '--batch', '--quiet', '--nx', '--return-child-result',
                                    '-ex', 'source ' + str(ROOT / GDB_SCRIPT), '--args', binary,
                                    '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                                    '--upstream-udp', f'127.0.0.1:{peer.getsockname()[1]}'],
                                   cwd=stem.parent, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, bufsize=0, start_new_session=True)
        logs, readiness = [], []
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                    raise ValueError('ECS hardware daemon readiness timed out')
                line = process.stdout.readline()
                logs.append(line)
                if not line:
                    raise ValueError('ECS hardware debugger exited before readiness')
                matched = re.fullmatch(rb'(admin|DNS) listening on 127\.0\.0\.1:([1-9][0-9]*)\n', line)
                if matched:
                    label, port = matched[1].decode(), int(matched[2])
                    if label != ('admin', 'DNS')[len(readiness)] or not 0 < port <= 65535:
                        raise ValueError('ECS hardware daemon readiness differs')
                    readiness.append(label)
                    if label == 'DNS':
                        destination = ('127.0.0.1', port)
                        break
            else:
                raise ValueError('ECS hardware daemon readiness timed out')
            query = cases.query(case)
            client.sendto(query, destination)
            response, requests, replies = None, [], []
            deadline, quiet = time.monotonic() + 10, None
            while True:
                remaining = (quiet if quiet is not None else deadline) - time.monotonic()
                if remaining <= 0:
                    if response is None:
                        raise ValueError('ECS hardware response timed out')
                    break
                ready, _, _ = select.select([peer, client], [], [], remaining)
                for sock in ready:
                    packet, source = sock.recvfrom(65535)
                    if sock is peer:
                        if case not in ('empty', 'single') or requests or packet != query:
                            raise ValueError('ECS hardware peer observed unexpected DNS work')
                        answer = cases.peer_reply(case)
                        requests.append(packet.hex())
                        replies.append(answer.hex())
                        peer.sendto(answer, source)
                    else:
                        if response is not None or source != destination:
                            raise ValueError('ECS hardware client got an extra reply or wrong source')
                        response = packet.hex()
                        quiet = time.monotonic() + cases.WINDOW_MS / 1000
            pid = int(pid_file.read_text())
            status = Path(f'/proc/{pid}/status').read_text()
            if process.poll() is not None or f'PPid:\t{process.pid}\n' not in status:
                raise ValueError('ECS hardware inferior is not this debugger child')
            os.kill(pid, signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=10)
            logs.append(stdout)
            data = json.loads(trace.read_bytes())
            return dict(outcome=dict(response_hex=response, query_hex=query.hex(), peer_queries=requests,
                                     peer_replies=replies, observation_window_ms=cases.WINDOW_MS,
                                     reply_source_matches=True, exit=data['exit'], stderr=stderr.decode()),
                        debugger=dict(exit=process.returncode, stderr=stderr.decode()), trace=data,
                        profile_sha256=sha(raw))
        finally:
            stem.with_suffix('.gdb.log').write_bytes(b''.join(logs))
            stop_debugger(process)


def collect(binary, ordinary, work, replay):
    if sha(Path(__file__)) != sha(ROOT / 'tools/decision-coverage/s03_ecs_pattern_observer.py'):
        raise ValueError('ECS hardware executing collector differs from its pinned source')
    read = lambda name: json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())
    base, shared, source, crosswalk = (read(name) for name in ('map', 'shared-inventory', 'source-syntax', 'source-crosswalk'))
    package = json.loads((ROOT / 'evidence/s01/current/linux-package.json').read_bytes())
    if sha(binary) != base['binary_sha256'] or sha(ordinary) != package['builds'][0]['daemon']:
        raise ValueError('ECS hardware executable identities differ')
    if not replay:
        if socket.if_nameindex() != [(1, 'lo')]:
            raise ValueError('ECS hardware capture requires a fresh network namespace')
        run(['ip', 'link', 'set', 'lo', 'up'])
        work.mkdir(parents=True, mode=0o700)
    llvm = llvm_tools()
    gdb, objdump = (Path(shutil.which(name)) for name in ('gdb', 'objdump'))
    tools = {name: dict(sha256=sha(path), version=run([path, '--version']).decode().strip())
             for name, path in (('gdb', gdb), ('objdump', objdump),
                                *((name, llvm / name) for name in ('llvm-cov', 'llvm-profdata', 'llvm-readobj')))}
    mapping = static_mapping(binary, shared, llvm, objdump, work, replay)
    identity = dict(binary_sha256=sha(binary), ordinary_sha256=sha(ordinary), inputs=inputs(ROOT),
                    tools=tools, mapping=mapping, source_bound=source_bound(ROOT, shared, source, crosswalk))
    config = work / 'observer.json'
    expected_config = ({key: mapping[key] for key in ('symbol', 'size', 'code_sha256', 'points')}
                       | dict(observer_sha256=sha(ROOT / GDB_SCRIPT)))
    if not replay:
        (work / 'identity.json').write_text(json.dumps(identity))
        config.write_text(json.dumps(expected_config))
    if identity != json.loads((work / 'identity.json').read_bytes()):
        raise ValueError('ECS hardware capture inputs changed')
    if json.loads(config.read_bytes()) != expected_config:
        raise ValueError('ECS hardware retained observer parameters differ')
    report = dict(schema='technitiumdns-rs.s03-ecs-pattern-hardware.v1', **identity,
                  review_status=REVIEW, scope_status=SCOPE, aggregate_slot=KEY, aggregate_pair_credit=None,
                  release_denominator=None, release_coverage_percent=None,
                  existing_profiles_used_as_child_observations=[], trials=[{}, {}], controls=[])
    # Use the existing untraced controller as a separate application control.
    # The frozen controller and its independent fixture module share a basename.
    spec = spec_from_file_location('s03_ecs_options_capture', ROOT / 'tools/decision-coverage/s03_ecs_options.py')
    control_module = module_from_spec(spec)
    spec.loader.exec_module(control_module)
    untraced = control_module.observe

    invocations = {}
    for trial, rows in enumerate(report['trials']):
        report['controls'].append(checksum_control(binary, gdb, work / f'checksum-{trial}', config, replay))
        for case in CASES:
            folder = work / f'{case}-{trial}'
            if not replay:
                folder.mkdir()
            stem = folder / 'observed'
            raw, control_raw = stem.with_suffix('.profraw'), folder / 'control.profraw'
            log = folder / 'observations.json'
            if not replay:
                ordinary_raw = folder / 'ordinary.profraw'
                control = untraced(binary, case, control_raw)
                normal = untraced(ordinary, case, ordinary_raw)
                if ordinary_raw.exists():
                    raise ValueError('ECS hardware ordinary control produced a profile')
                row = observed(binary, gdb, case, stem, config)
                row.update(control=control, ordinary=normal, control_profile_sha256=sha(control_raw))
                log.write_text(json.dumps(row))
            row = json.loads(log.read_bytes())
            if row['trace'] != json.loads(stem.with_suffix('.trace.json').read_bytes()):
                raise ValueError('ECS hardware retained instruction trace differs')
            with raw_profile(raw) as actual, raw_profile(control_raw) as actual_control:
                if row['profile_sha256'] != sha(actual) or row['control_profile_sha256'] != sha(actual_control):
                    raise ValueError('ECS hardware retained raw profile differs')
                row['counts'], row['record'] = helper_observations(actual, binary, llvm, shared, mapping['symbol'])
                row['control_counts'], row['control_record'] = helper_observations(actual_control, binary, llvm, shared, mapping['symbol'])
            rows[case] = row
            invocations[trial, case] = trace_rows(mapping, row['trace'])
            if not replay:
                archive_profile(raw, row['profile_sha256'])
                archive_profile(control_raw, row['control_profile_sha256'])
            print(trial, case, len(invocations[trial, case]), flush=True)
    totals = Counter()
    for rows in invocations.values():
        totals.update(entries=len(rows), normal_returns=len(rows), length_true=sum(row['length'] == 1 for row in rows),
                      length_false=sum(row['length'] != 1 for row in rows),
                      variant_true=sum(row['variant'] is True for row in rows),
                      variant_false=sum(row['variant'] is False for row in rows),
                      variant_skipped=sum(row['variant'] is None for row in rows))
    report.update(totals=dict(totals), length_pair=pair(report, invocations),
                  variant_status='missing false; typed construction and observer false-edge review remain open')
    if sha(binary) != identity['binary_sha256'] or inputs(ROOT) != identity['inputs']:
        raise ValueError('ECS hardware executable or observer changed during capture')
    validate(ROOT, base, shared, source, crosswalk, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('ordinary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    report = collect(args.binary.resolve(), args.ordinary.resolve(), args.directory.resolve(), args.replay)
    target = args.directory / 'ecs-pattern-hardware.json'
    encoded = json.dumps(report, separators=(',', ':')) + '\n'
    if args.replay:
        if target.read_text() != encoded:
            raise ValueError('ECS hardware raw replay differs')
    else:
        target.write_text(encoded)
