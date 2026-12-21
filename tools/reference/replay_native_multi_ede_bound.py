#!/usr/bin/env python3
"""Replay the original two oversized EDE TCP packets through the Rust daemon."""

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
from compare_resolver_multi_ede_bound import (
    ede_options, validate_report as validate_original,
)
from policy_report_wire import read_name, record_sections


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-multi-ede-bound-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-multi-ede-bound-reference.json'
SOURCES = (
    'tools/reference/replay_native_multi_ede_bound.py',
    'tools/reference/capture_native_multi_ede_bound.sh',
    'tools/reference/compare_resolver_multi_ede_bound.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-multi-ede-bound-inputs.json',
    'evidence/s05/resolver-multi-ede-bound-reference.json',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdns-config/src/forwarding.rs',
    'crates/tdns-policy/src/forwarding.rs',
    'crates/tdns-policy/src/forwarding/config.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/forwarding.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'Cargo.toml',
    'Cargo.lock',
)
PEER_WIRE_SHA_WITH_ZERO_ID = (
    'f3d00c9b9b5a8474125e8f76f049efd4a3d5c678bfa1a71797e776800c89840e',
    '26d9b7761d55681dd974ecfb832df0c65d06f1b639223e7cf4b98b52569a0235',
)
CLIENT_QUERY_SHA = '9f7e66db3f270be660e7b82be312c0a9e87e37b6714e85c42e9ad635e9fbb127'
CONTROLS = (
    'client outcome changed', 'second peer observation removed',
    'client diagnostic changed', 'daemon executable digest changed',
    'source digest changed', 'daemon process reused',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture():
    inputs = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    validate_original(original, inputs)
    require(inputs['case'] == 'S05-MULTI-EDE-BOUND'
            and original['comparison']['client']['kind'] == 'timeout',
            'native multi-EDE original fixture or outcome differs')
    return inputs, original


def source_commit():
    commit = os.environ.get('TDNS_MULTI_EDE_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    require(not dirty, 'native multi-EDE replay source is uncommitted')
    digests = {name: sha(ROOT / name) for name in SOURCES}
    for path, digest in digests.items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest,
                f'native multi-EDE source changed: {path}')
    return commit, digests


def isolated_namespace():
    parent = os.environ.get('TDNS_MULTI_EDE_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native multi-EDE replay requires a distinct network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native multi-EDE namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def qname(name):
    labels = name.split('.')
    require(all(label and len(label) <= 63 for label in labels),
            'native multi-EDE frozen name is invalid')
    return b''.join(bytes((len(label),)) + label.encode('ascii') for label in labels) + b'\0'


def question(inputs):
    return qname(inputs['name']) + b'\0\1\0\1'


def client_query(inputs):
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, 0)
    wire = struct.pack('!6H', inputs['query_id'], 0x0100, 1, 0, 0, 1)
    wire += question(inputs) + opt
    require(sha_bytes(wire) == CLIENT_QUERY_SHA,
            'native multi-EDE client query differs from pinned original wire')
    return wire


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def peer_reply(inputs, index, upstream_id):
    prefix = f'peer-{index}:'.encode()
    text = prefix + bytes((ord('A') + index,)) * (inputs['ede_text_bytes'] - len(prefix))
    option = struct.pack('!HHH', 15, len(text) + 2, inputs['ede_codes'][index]) + text
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0, len(option)) + option
    wire = struct.pack('!6H', upstream_id, 0x8182, 1, 0, 0, 1) + question(inputs) + opt
    require(len(wire) == 41020
            and sha_bytes(b'\0\0' + wire[2:]) == PEER_WIRE_SHA_WITH_ZERO_ID[index],
            f'native multi-EDE peer {index} response differs from original raw packet')
    return wire


def read_exact(sock, length):
    result = bytearray()
    while len(result) < length:
        part = sock.recv(length - len(result))
        if not part:
            require(not result, 'native multi-EDE TCP frame ended early')
            return None
        result.extend(part)
    return bytes(result)


def read_frame(sock):
    prefix = read_exact(sock, 2)
    if prefix is None:
        return None
    length = int.from_bytes(prefix, 'big')
    require(12 <= length <= 65535, 'native multi-EDE TCP frame length invalid')
    return read_exact(sock, length)


def write_frame(sock, wire):
    require(len(wire) <= 65535, 'native multi-EDE synthetic peer frame is oversized')
    sock.sendall(len(wire).to_bytes(2, 'big') + wire)


def check_peer_query(wire, inputs):
    require(len(wire) >= 12, 'native multi-EDE upstream query truncated')
    ident, flags, questions, answers, authorities, additions = struct.unpack_from('!6H', wire)
    name, end = read_name(wire, 12)
    require(name == inputs['name'] and wire[end:end + 4] == b'\0\1\0\1'
            and questions == 1 and answers == authorities == 0
            and additions in (0, 1) and flags & 0x8000 == 0,
            'native multi-EDE upstream query shape differs')
    record_sections(wire)
    return ident


def client_outcome(client, inputs):
    frame = bytearray()
    try:
        while len(frame) < 2:
            part = client.recv(2 - len(frame))
            if not part:
                category = None if not frame else 'IncompleteFrame'
                return empty_client('eof' if not frame else 'error', category, frame), bytes(frame)
            frame.extend(part)
        length = int.from_bytes(frame, 'big')
        if length < 12:
            return empty_client('error', 'InvalidFrameLength', frame), bytes(frame)
        while len(frame) - 2 < length:
            part = client.recv(length - (len(frame) - 2))
            if not part:
                return empty_client('error', 'IncompleteFrame', frame), bytes(frame)
            frame.extend(part)
    except socket.timeout:
        return empty_client('timeout', 'TimeoutError', frame), bytes(frame)
    except OSError as error:
        return empty_client('error', type(error).__name__, frame), bytes(frame)
    wire = bytes(frame[2:])
    try:
        ident, flags, questions, answers, authorities, additions = struct.unpack_from('!6H', wire)
        name, end = read_name(wire, 12)
        require(ident == inputs['query_id'] and flags & 0x8000
                and flags & 0x7800 == 0
                and questions == 1 and name == inputs['name']
                and wire[end:end + 4] == b'\0\1\0\1',
                'native multi-EDE client response identity differs')
        answer_records, authority_records, additional_records = record_sections(wire)
        require(len(answer_records) == answers and len(authority_records) == authorities
                and len(additional_records) == additions,
                'native multi-EDE client response section counts differ')
        options = [record for record in additional_records if record.kind == 41]
        ede = [item for record in options for item in ede_options(record.data)]
    except (ValueError, struct.error) as error:
        result = empty_client('error', type(error).__name__, b'')
        result.update(wire_bytes=len(wire), wire_sha256=sha_bytes(wire))
        return result, bytes(frame)
    return {'kind': 'response', 'rcode': flags & 15, 'answer_count': answers,
            'authority_count': authorities, 'truncation': bool(flags & 0x0200),
            'ede': ede,
            'wire_bytes': len(wire), 'wire_sha256': sha_bytes(wire),
            'partial_frame_bytes': 0, 'partial_frame_sha256': None,
            'error_category': None}, bytes(frame)


def empty_client(kind, category, frame):
    return {'kind': kind, 'rcode': None, 'answer_count': None,
            'authority_count': None, 'truncation': None, 'ede': [], 'wire_bytes': None,
            'wire_sha256': None, 'partial_frame_bytes': len(frame),
            'partial_frame_sha256': sha_bytes(frame) if frame else None,
            'error_category': category}


def log_wire(folder, event, wire):
    with (folder / 'raw.jsonl').open('a') as output:
        output.write(json.dumps({'event': event, 'wire_hex': wire.hex()}) + '\n')


def capture(binary, folder, inputs):
    peers = [tuple(peer.rsplit(':', 1)) for peer in inputs['peers']]
    listeners = []
    connections = []
    proc = None
    try:
        for ip, port in peers:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((ip, int(port)))
            listener.listen(2)
            listener.settimeout(4)
            listeners.append(listener)
        config = {'networkGroupMap': {f'{inputs["client_source"]}/32': 'one'},
                  'forwarders': [{'name': 'both', 'forwarderProtocol': 'Tcp',
                                  'forwarderAddresses': inputs['peers'],
                                  'dnssecValidation': False}],
                  'groups': [{'name': 'one', 'forwardings': [
                      {'domains': [inputs['name']], 'forwarders': ['both']}]}]}
        config_path = folder / 'forwarding.json'
        config_path.write_text(json.dumps(config))
        cmd = [str(binary), '--admin-listen', '127.0.0.1:0',
               '--dns-listen', '127.0.0.1:0', '--forwarding-config', str(config_path)]
        with (folder / 'daemon.stderr').open('w') as error_log:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=error_log, text=True)
            require(proc.stdout.readline().startswith('admin listening on '),
                    'native multi-EDE admin readiness differs')
            line = proc.stdout.readline()
            require(line.startswith('DNS listening on 127.0.0.1:'),
                    'native multi-EDE DNS readiness differs')
            listener_addr = ('127.0.0.1', int(line.rsplit(':', 1)[1]))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.bind((inputs['client_source'], 0))
                client.settimeout(8)
                client.connect(listener_addr)
                query = client_query(inputs)
                log_wire(folder, 'client_query', query)
                write_frame(client, query)
                peer_rows = []
                replies = []
                for index, listener in enumerate(listeners):
                    connection, source = listener.accept()
                    connection.settimeout(4)
                    connections.append(connection)
                    require(source[0].startswith('127.') and 0 < source[1] <= 65535,
                            'native multi-EDE peer source differs')
                    upstream = read_frame(connection)
                    require(upstream is not None, 'native multi-EDE peer query absent')
                    log_wire(folder, f'peer-{index}-query', upstream)
                    upstream_id = check_peer_query(upstream, inputs)
                    reply = peer_reply(inputs, index, upstream_id)
                    replies.append(reply)
                    _, _, additionals = record_sections(reply)
                    require(len(additionals) == 1 and additionals[0].kind == 41,
                            'native multi-EDE synthetic peer OPT differs')
                    peer_rows.append({'peer': inputs['peers'][index],
                                      'query_bytes': len(upstream),
                                      'reply_bytes': len(reply),
                                      'reply_normalized_sha256': sha_bytes(b'\0\0' + reply[2:]),
                                      'ede': ede_options(additionals[0].data)})
                    log_wire(folder, f'peer-{index}-reply', reply)
                for index, connection in enumerate(connections):
                    write_frame(connection, replies[index])
                    if index == 0:
                        time.sleep(inputs['first_reply_hold_ms'] / 1000)
                        early = bool(select.select([client], [], [], 0)[0])
                result, frame = client_outcome(client, inputs)
                if frame:
                    log_wire(folder, 'client_tcp_frame_or_partial', frame)
                time.sleep(inputs['observation_ms'] / 1000)
                late_connection = any(listener for listener in listeners if listener in
                                      select.select(listeners, [], [], 0)[0])
                late_data = [bool(select.select([conn], [], [], 0)[0]
                                  and conn.recv(1, socket.MSG_PEEK)) for conn in connections]
        return {'peer': peer_rows, 'client': result,
                'client_ready_before_second_peer_reply': early,
                'late_peer_connection': late_connection,
                'late_peer_data': late_data,
                'direct_rust_cache_state_observed': False}, proc.pid
    finally:
        for connection in connections:
            connection.close()
        for listener in listeners:
            listener.close()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(4)
            require(proc.returncode == 0, 'native multi-EDE daemon shutdown failed')


def intended_bound(result, original):
    client = result['client']
    newest = original['comparison']['peer'][1]['ede'][0]
    return (client['kind'] == 'response' and client['rcode'] == 2
            and client['truncation'] is False
            and client['answer_count'] == client['authority_count'] == 0
            and client['wire_bytes'] is not None and client['wire_bytes'] <= 65535
            and newest in client['ede'])


def validate_report(report, *, require_current=True):
    inputs, original = fixture()
    source = report['provenance']
    commit = source['source_commit']
    require(report['case'] == inputs['case'] and report['path'] == '--forwarding-config/tcp'
            and type(report['process_id']) is int and report['process_id'] > 0
            and source['input_sha256'] == sha(INPUT)
            and source['original_reference_sha256'] == sha(ORIGINAL)
            and source['rustc_version'].startswith('rustc 1.99.1 ')
            and set(source['source_sha256']) == set(SOURCES)
            and len(source['daemon_executable_sha256']) == 64
            and report['original_client_kind'] == original['comparison']['client']['kind']
            and report['intended_bound_observed'] == intended_bound(report['result'], original),
            'native multi-EDE report identity, source or comparison differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'native multi-EDE source is not an ancestor')
    for path, digest in source['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or sha(ROOT / path) == digest),
                f'native multi-EDE source digest differs: {path}')
    result = report['result']
    require(len(result['peer']) == 2 and result['late_peer_connection'] is False
            and result['late_peer_data'] == [False, False]
            and result['direct_rust_cache_state_observed'] is False
            and all(row['peer'] == inputs['peers'][index]
                    and row['reply_bytes'] == original['comparison']['peer'][index]['reply_bytes']
                    and row['reply_normalized_sha256'] == PEER_WIRE_SHA_WITH_ZERO_ID[index]
                    and row['ede'] == original['comparison']['peer'][index]['ede']
                    for index, row in enumerate(result['peer'])),
            'native multi-EDE peer observation differs')


def compare_independent(first_path, second_path, *, require_current=True):
    first = json.loads(first_path.read_bytes())
    second = json.loads(second_path.read_bytes())
    validate_report(first, require_current=require_current)
    validate_report(second, require_current=require_current)
    def same(a, b):
        require(a['process_id'] != b['process_id'],
                'native multi-EDE daemon process reused')
        require(a['provenance']['daemon_executable_sha256'] ==
                b['provenance']['daemon_executable_sha256'],
                'native multi-EDE daemon executable digest differs')
        require(a['provenance']['source_sha256'] == b['provenance']['source_sha256'],
                'native multi-EDE source digest differs')
        require(a['result']['peer'] == b['result']['peer'],
                'native multi-EDE peer observation differs')
        require(a['result']['client'] == b['result']['client'],
                'native multi-EDE client observation differs')
        require({key: value for key, value in a.items() if key != 'process_id'}
                == {key: value for key, value in b.items() if key != 'process_id'},
                'native multi-EDE normalized observations differ')

    same(first, second)
    for index, change in enumerate((
        lambda row: row['result']['client'].__setitem__('kind',
            'eof' if row['result']['client']['kind'] == 'timeout' else 'timeout'),
        lambda row: row['result']['peer'].pop(),
        lambda row: row['result']['client'].__setitem__('ede',
            [{'code': 65535}] if not row['result']['client']['ede'] else []),
        lambda row: row['provenance'].__setitem__('daemon_executable_sha256', '0' * 64),
        lambda row: row['provenance']['source_sha256'].__setitem__(SOURCES[0], '0' * 64),
        lambda row: row.__setitem__('process_id', first['process_id']),
    )):
        altered = copy.deepcopy(second)
        change(altered)
        try:
            same(first, altered)
        except ValueError:
            continue
        raise ValueError(f'native multi-EDE control accepted: {CONTROLS[index]}')
    return {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
            'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
            'first_sha256': sha(first_path), 'second_sha256': sha(second_path),
            'process_ids': [first['process_id'], second['process_id']],
            'intended_bound_observed': first['intended_bound_observed'],
            'controls_rejected': list(CONTROLS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', nargs='?')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--historical-report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        print(source_commit()[0])
        return
    if args.report:
        validate_report(json.loads(args.report.read_bytes()))
        print('Native multi-EDE report verified offline.')
        return
    if args.historical_report:
        validate_report(json.loads(args.historical_report.read_bytes()), require_current=False)
        print('Historical native multi-EDE report verified against its committed source.')
        return
    if args.compare:
        print(json.dumps(compare_independent(*args.compare), indent=2))
        return
    require(args.daemon is not None and Path.cwd().resolve() == ROOT,
            'native multi-EDE capture requires repository root')
    isolated_namespace()
    binary = (ROOT / args.daemon).resolve()
    require(binary.is_file(), 'native multi-EDE daemon missing')
    inputs, original = fixture()
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=ROOT / '.reference/native-multi-ede-bound-runs'))
    try:
        result, pid = capture(binary, folder, inputs)
        commit, digests = source_commit()
        report = {'case': inputs['case'], 'path': '--forwarding-config/tcp',
                  'process_id': pid, 'provenance': {
                      'source_commit': commit, 'source_sha256': digests,
                      'input_sha256': sha(INPUT), 'original_reference_sha256': sha(ORIGINAL),
                      'daemon_executable_sha256': sha(binary),
                      'rustc_version': subprocess.check_output(['rustc', '+1.99.1', '--version'],
                                                               text=True).strip()},
                  'result': result,
                  'original_client_kind': original['comparison']['client']['kind'],
                  'intended_bound_observed': intended_bound(result, original)}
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
