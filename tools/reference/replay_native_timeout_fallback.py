#!/usr/bin/env python3
"""Measure the native no-OPT retry against frozen S05-FAILURE-001 inputs."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from compare_resolver_positive_ede import query as typed_query, sections, typed_response
from compare_resolver_timeout_fallback import validate_report as validate_original
from runtime_source import capture_runtime_source, validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-timeout-fallback-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-timeout-fallback-reference.json'
SOURCES = (
    'tools/reference/capture_native_timeout_fallback.sh',
    'tools/reference/replay_native_timeout_fallback.py',
    'tools/reference/compare_resolver_timeout_fallback.py',
    'tools/reference/compare_resolver_positive_ede.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-timeout-fallback-inputs.json',
    'evidence/s05/resolver-timeout-fallback-reference.json',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'cold client result changed',
    'warm client result changed',
    'warm peer packet added',
    'peer DO bit changed',
    'source digest changed',
    'daemon executable digest changed',
    'daemon process reused',
    'network namespace isolation removed',
    'frozen reference digest changed',
)
PEER = ('127.0.0.12', 8857)
LISTEN = ('127.0.0.1', 54061)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture():
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, spec)
    require(spec['case'] == 'S05-FAILURE-001'
            and spec['name'] == 'fallback.lab.example.com'
            and spec['udp_limit'] == 1232
            and spec['first_id'] == 54300
            and spec['client_timeout_ms'] == 2900
            and spec['forwarder_timeout_ms'] == 1000
            and spec['forwarder_retries'] == 1
            and spec['new_address'] == '192.0.2.29'
            and spec['refresh_ttl'] == 60
            and original['input_sha256'] == sha(INPUT),
            'frozen EDNS fallback input or original report changed')
    return spec, original


def source_commit():
    commit = os.environ.get('TDNS_TIMEOUT_FALLBACK_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    capture_runtime_source(ROOT, commit)
    runtime_dirty = subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--',
         'crates', 'Cargo.toml', 'Cargo.lock'], cwd=ROOT, text=True).strip()
    require(not runtime_dirty, 'timeout-fallback Rust workspace source is uncommitted')
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'timeout-fallback daemon source is uncommitted')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for path, value in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and digest(blob.stdout) == value,
                f'timeout-fallback daemon source changed: {path}')
    crates_tree = subprocess.check_output(
        ['git', 'rev-parse', f'{commit}:crates'], cwd=ROOT, text=True).strip()
    require(crates_tree == subprocess.check_output(
        ['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip(),
        'timeout-fallback Rust crates tree changed')
    return commit, digests, crates_tree


def require_namespace():
    parent = os.environ.get('TDNS_TIMEOUT_FALLBACK_PARENT_NETNS')
    namespace = os.readlink('/proc/self/ns/net')
    require(parent is not None and parent.startswith('net:[') and namespace != parent,
            'timeout-fallback capture requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({item['ifname'] for item in links} == {'lo'} and not routes and not routes6,
            'timeout-fallback namespace has another interface or route')
    if 'UP' in links[0]['flags']:
        return namespace  # CI dropped privileges after bringing up loopback.
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)
    return namespace


def wire_name(name):
    labels = name.rstrip('.').encode('ascii').split(b'.')
    require(all(0 < len(label) <= 63 for label in labels), 'fallback name changed')
    return b''.join(bytes([len(label)]) + label for label in labels) + b'\0'


def client_query(spec, index):
    ident = spec['first_id'] + index
    question = wire_name(spec['name']) + struct.pack('!HH', 1, 1)
    opt = struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
    wire = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + question + opt
    require(typed_query(wire, spec['name'], ident, spec['udp_limit']),
            'fallback client EDNS query changed')
    return wire


def peer_query(wire, spec, edns):
    ident = struct.unpack_from('!H', wire)[0]
    flags, (answers, authorities, additional) = sections(wire, spec['name'], ident, False)
    require(flags == 0x0100 and not answers and not authorities
            and len(additional) == int(edns),
            'fallback peer query or EDNS retry changed')
    if edns:
        opt = additional[0]
        require(opt.owner == '' and opt.kind == 41
                and opt.dns_class == spec['udp_limit']
                and opt.ttl == 0x8000 and not opt.data,
                'fallback peer query DNSSEC OK differs')
    return {'edns': edns, 'do': edns}


def plain_reply(spec, ident):
    question = wire_name(spec['name']) + struct.pack('!HH', 1, 1)
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, spec['refresh_ttl'], 4)
    answer += socket.inet_aton(spec['new_address'])
    return struct.pack('!6H', ident, 0x8180, 1, 1, 0, 0) + question + answer


def record_raw(folder, event, wire):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps({'event': event, 'wire_hex': wire.hex()}) + '\n')


def typed_client(wire, spec, ident):
    parse_spec = {'answer_address': spec['new_address'], 'answer_ttl': spec['refresh_ttl']}
    result = typed_response(wire, spec['name'], ident, parse_spec)
    require(result == {
        'id': ident, 'flags': 0x8180, 'rcode': 0,
        'answer': spec['new_address'], 'answer_ttl': spec['refresh_ttl'],
        'edns_present': True, 'ede': [],
    }, 'fallback native client result differs')
    return result


def comparison(rows, original):
    return {
        'original_replies': original['trial']['replies'],
        'rust_replies': {row['phase']: row['client'] for row in rows},
        'original_peer_counts': [len(original['trial']['first_peer']),
                                 original['trial']['warm_peer_queries']],
        'rust_peer_counts': [len(row['peer']) for row in rows],
        'original_direct_cache': original['trial']['published'],
        'rust_direct_cache_state_observed': False,
    }


def capture(binary, folder, spec, original):
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(PEER)
    peer.settimeout(1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
        observer.bind(('127.0.0.1', 0))
        observer.sendto(b's05-fallback', PEER)
        marker, sender = peer.recvfrom(128)
        require(marker == b's05-fallback' and sender == observer.getsockname(),
                'timeout-fallback peer observer control failed')
    peer.setblocking(False)
    config = {'views': [{'clients': '127.0.0.1/32', 'default': {
        'mode': 'udp', 'address': f'{PEER[0]}:{PEER[1]}', 'validate': False,
        'source': '127.0.0.1'}}],
        'limits': {'client_ms': spec['client_timeout_ms'], 'worker_ms': 2500,
                   'failure_secs': 10}}
    config_path = folder / 'resolver.json'
    config_path.write_text(json.dumps(config))
    command = [str(binary), '--admin-listen', '127.0.0.1:0',
               '--dns-listen', f'{LISTEN[0]}:{LISTEN[1]}',
               '--resolver-config', str(config_path)]
    rows = []
    with (folder / 'daemon.stderr').open('w') as error_log:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=error_log,
                                text=True)
        try:
            require(proc.stdout.readline().startswith('admin listening on '),
                    'timeout-fallback admin readiness differs')
            require(proc.stdout.readline().strip() == f'DNS listening on {LISTEN[0]}:{LISTEN[1]}',
                    'timeout-fallback DNS readiness differs')
            for index, phase in enumerate(('first', 'next')):
                request = client_query(spec, index)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind(('127.0.0.1', 0))
                    client.connect(LISTEN)
                    started = time.monotonic()
                    client.send(request)
                    record_raw(folder, f'{phase}/client_query', request)
                    peer_rows = []
                    response = None
                    deadline = started + spec['client_timeout_ms'] / 1000
                    while time.monotonic() < deadline and response is None:
                        ready, _, _ = select.select([peer, client], [], [],
                                                    max(0, deadline - time.monotonic()))
                        if peer in ready:
                            upstream, source = peer.recvfrom(4096)
                            require(source[0] == '127.0.0.1' and 0 < source[1] <= 65535
                                    and len(peer_rows) < 2,
                                    'timeout-fallback unexpected peer source or count')
                            record_raw(folder, f'{phase}/peer_query', upstream)
                            observed = peer_query(upstream, spec, len(peer_rows) == 0)
                            peer_rows.append(observed)
                            if len(peer_rows) == 2:
                                injected = plain_reply(spec, struct.unpack_from('!H', upstream)[0])
                                record_raw(folder, f'{phase}/peer_reply', injected)
                                peer.sendto(injected, source)
                        if client in ready:
                            response = client.recv(4096)
                    require(response is not None, f'timeout-fallback {phase} client timed out')
                    elapsed = round((time.monotonic() - started) * 1000)
                    with (folder / 'timing.jsonl').open('a') as timing:
                        timing.write(json.dumps({'phase': phase, 'elapsed_ms': elapsed}) + '\n')
                    record_raw(folder, f'{phase}/client_reply', response)
                    typed = typed_client(response, spec, spec['first_id'] + index)
                    late = bool(select.select([peer], [], [], spec['quiet_window_ms'] / 1000)[0])
                    require(not late, f'timeout-fallback {phase} late peer packet')
                    rows.append({'phase': phase, 'client': typed, 'peer': peer_rows,
                                 'within_client_budget': elapsed < spec['client_timeout_ms'],
                                 'late_peer_request': False,
                                 'direct_cache_state_observed': False})
        finally:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(4)
    require(proc.returncode == 0, 'timeout-fallback daemon shutdown failed')
    peer.close()
    return rows, proc.pid


def validate_report(report, *, require_current=True):
    spec, original = fixture()
    source = report['provenance']
    commit = source['source_commit']
    require(report['case'] == spec['case'] and report['path'] == '--resolver-config/udp'
            and type(report['process_id']) is int and report['process_id'] > 0
            and type(report['network_namespace']) is str
            and report['network_namespace'].startswith('net:[')
            and report['network_namespace'] != source['parent_network_namespace']
            and len(report['rows']) == 2
            and source['input_sha256'] == sha(INPUT)
            and source['original_reference_sha256'] == sha(ORIGINAL)
            and source['rustc_version'].startswith('rustc 1.99.1 ')
            and set(source['source_sha256']) == set(SOURCES)
            and len(source['workspace_crates_tree']) == 40
            and len(source['daemon_executable_sha256']) == 64
            and report['reference_comparison'] == comparison(report['rows'], original),
            'timeout-fallback report identity or comparison differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0,
            'timeout-fallback source is not an ancestor')
    captured_tree = subprocess.check_output(
        ['git', 'rev-parse', f'{commit}:crates'], cwd=ROOT, text=True).strip()
    require(source['workspace_crates_tree'] == captured_tree,
            'timeout-fallback Rust crates tree digest differs')
    if require_current:
        current_tree = subprocess.check_output(
            ['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip()
        dirty = subprocess.check_output(
            ['git', 'status', '--porcelain', '--untracked-files=all', '--', 'crates'],
            cwd=ROOT, text=True).strip()
        require(captured_tree == current_tree and not dirty,
                'timeout-fallback Rust crates tree differs from current source')
    for path, value in source['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and digest(blob.stdout) == value
                and (not require_current or sha(ROOT / path) == value),
                f'timeout-fallback source digest differs: {path}')
    validate_runtime_source(source.get('runtime_source'), ROOT, commit,
                            require_current=require_current)
    for index, row in enumerate(report['rows']):
        expected = typed_client_from_original(original, spec, index)
        peer = ([{'edns': True, 'do': True}, {'edns': False, 'do': False}]
                if index == 0 else [])
        require(row == {'phase': ('first', 'next')[index], 'client': expected,
                        'peer': peer,
                        'within_client_budget': True,
                        'late_peer_request': False,
                        'direct_cache_state_observed': False},
                f'timeout-fallback native row {index} differs')


def typed_client_from_original(original, spec, index):
    expected = original['trial']['replies'][('first', 'next')[index]]
    require(expected['id'] == spec['first_id'] + index
            and expected['rcode'] == 0
            and expected['records'] == [{'type': 1, 'ttl': spec['refresh_ttl'],
                                        'address': spec['new_address'], 'serial': None}]
            and expected['ede'] == [], 'timeout-fallback frozen positive reply differs')
    return {'id': expected['id'], 'flags': 0x8180, 'rcode': expected['rcode'],
            'answer': spec['new_address'], 'answer_ttl': spec['refresh_ttl'],
            'edns_present': True, 'ede': []}


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)

    def same(a, b):
        require(a['process_id'] != b['process_id'], 'timeout-fallback daemon process reused')
        # A new namespace may receive a recycled inode after the first exits.
        stripped = lambda row: {key: value for key, value in row.items()
                                if key not in ('process_id', 'network_namespace')}
        require(stripped(a) == stripped(b),
                'timeout-fallback independent normalized observations differ')

    same(first, second)
    for label, change in (
        (CONTROLS[0], lambda row: row['rows'][0]['client'].__setitem__('rcode', 2)),
        (CONTROLS[1], lambda row: row['rows'][1]['client'].__setitem__('answer', '192.0.2.30')),
        (CONTROLS[2], lambda row: row['rows'][1]['peer'].append(
            {'edns': True, 'do': True})),
        (CONTROLS[3], lambda row: row['rows'][0]['peer'][0].__setitem__('do', False)),
    ):
        changed = copy.deepcopy(second)
        change(changed)
        # Recompute the display comparison so the typed row, not a stale
        # derived field, must reject the mutation.
        changed['reference_comparison'] = comparison(changed['rows'], fixture()[1])
        try:
            validate_report(changed, require_current=require_current)
        except ValueError as error:
            require('native row' in str(error),
                    f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'timeout-fallback control accepted: {label}')
    for label, change, reason in (
        (CONTROLS[5], lambda row: row['provenance'].__setitem__(
            'daemon_executable_sha256', '0' * 64), 'observations differ'),
        (CONTROLS[6], lambda row: row.__setitem__('process_id', first['process_id']),
         'process reused'),
    ):
        changed = copy.deepcopy(second)
        change(changed)
        try:
            same(first, changed)
        except ValueError as error:
            require(reason in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'timeout-fallback control accepted: {label}')
    changed = copy.deepcopy(second)
    changed['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_report(changed, require_current=require_current)
    except ValueError as error:
        require('source digest differs' in str(error),
                f'{CONTROLS[4]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'timeout-fallback control accepted: {CONTROLS[4]}')
    changed = copy.deepcopy(second)
    changed['network_namespace'] = changed['provenance']['parent_network_namespace']
    try:
        validate_report(changed, require_current=require_current)
    except ValueError as error:
        require('identity or comparison differs' in str(error),
                f'{CONTROLS[7]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'timeout-fallback control accepted: {CONTROLS[7]}')
    changed = copy.deepcopy(second)
    changed['provenance']['original_reference_sha256'] = '0' * 64
    try:
        validate_report(changed, require_current=require_current)
    except ValueError as error:
        require('identity or comparison differs' in str(error),
                f'{CONTROLS[8]} rejected for wrong reason: {error}')
    else:
        raise ValueError(f'timeout-fallback control accepted: {CONTROLS[8]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'network_namespaces': [first['network_namespace'], second['network_namespace']],
            'controls_rejected': list(CONTROLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        print(source_commit()[0])
        return
    if args.report:
        validate_report(json.loads(args.report.read_bytes()))
        print('Timeout-fallback native daemon report verified offline.')
        return
    if args.compare:
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'timeout-fallback capture requires tdnsd and the repository root')
    namespace = require_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'timeout-fallback daemon executable missing')
    spec, original = fixture()
    run_root = ROOT / '.reference/native-timeout-fallback-runs'
    run_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=run_root))
    try:
        rows, pid = capture(binary, folder, spec, original)
        commit, digests, crates_tree = source_commit()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'process_id': pid, 'network_namespace': namespace,
                  'provenance': {'source_commit': commit, 'source_sha256': digests,
                                 'runtime_source': capture_runtime_source(ROOT, commit),
                                 'workspace_crates_tree': crates_tree,
                                 'input_sha256': sha(INPUT),
                                 'original_reference_sha256': sha(ORIGINAL),
                                 'parent_network_namespace': os.environ[
                                     'TDNS_TIMEOUT_FALLBACK_PARENT_NETNS'],
                                 'daemon_executable_sha256': sha(binary),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip()},
                  'rows': rows, 'reference_comparison': comparison(rows, original)}
        output = folder / 'comparison.json'
        output.write_text(json.dumps(report, indent=2) + '\n')
        validate_report(report)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(output)


if __name__ == '__main__':
    main()
