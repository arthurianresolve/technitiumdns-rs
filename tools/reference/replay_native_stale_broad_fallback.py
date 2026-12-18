#!/usr/bin/env python3
"""Replay the original A-only broad ECS refresh through an isolated Rust daemon."""

import argparse
import copy
import hashlib
import ipaddress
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
from compare_resolver_ecs_wire import ecs_option, question_wire
from compare_resolver_stale_broad_fallback import validate_report as validate_original
from policy_report_wire import record_sections
from replay_resolver_service import daemon, target


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-stale-broad-fallback-inputs.json'
ORIGINAL = ROOT / 'evidence/s05/resolver-stale-broad-fallback-reference.json'
PEER = ('127.0.0.11', 53011)
QUERY_SHA256 = (
    '6a031f276d5ccdfe88abba38d3edd79b974d884c078924c2d66a8e5b3e5c926a',
    '3dad4cd32ffead76b45db9d2653a59967ab07e3ef46e577d4f2d5eed7f429bb0',
    '2b6b0580c9a392ec92cc43b91eae263f1f083707872ee71d37bcac18187a36cd',
    'dac9b04c42930e97a7e05b72ef564a55104e29bb6e3fb1ae9c9521dcc620df9a',
    '4bafc09a806f15123258b67679ac25914b8093fb2e91868fc487a70cf5ddcc23',
)
SOURCES = (
    'tools/reference/capture_native_stale_broad_fallback.sh',
    'tools/reference/replay_native_stale_broad_fallback.py',
    'tools/reference/replay_resolver_service.py',
    'tools/reference/compare_resolver_stale_broad_fallback.py',
    'tools/reference/compare_resolver_ecs_wire.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-stale-broad-fallback-inputs.json',
    'evidence/s05/resolver-stale-broad-fallback-reference.json',
    'crates/tdns-resolver/src/native.rs',
    'crates/tdns-resolver/src/pool.rs',
    'crates/tdns-resolver/src/backend.rs',
    'crates/tdns-resolver/src/backend/child.rs',
    'crates/tdns-resolver/src/backend/diagnostics.rs',
    'crates/tdns-resolver/src/backend/udp.rs',
    'crates/tdns-resolver/src/config.rs',
    'crates/tdns-resolver/src/lib.rs',
    'crates/tdns-resolver/src/reply.rs',
    'crates/tdns-cache/src/ecs_cache.rs',
    'crates/tdns-cache/src/lib.rs',
    'crates/tdnsd/src/dns.rs',
    'crates/tdnsd/src/main.rs',
    'crates/tdns-wire/src/datagram.rs',
    'crates/tdns-wire/src/datagram/ecs_wire.rs',
    'Cargo.toml',
    'crates/tdns-resolver/Cargo.toml',
    'crates/tdnsd/Cargo.toml',
    'Cargo.lock',
)
CONTROLS = (
    'client answer changed', 'client ECS scope changed',
    'peer work changed', 'observer disabled', 'source digest changed',
    'executable digest changed', 'daemon process reused',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fixture():
    validate_original(ORIGINAL)
    spec = json.loads(INPUT.read_bytes())
    original = json.loads(ORIGINAL.read_bytes())
    require(len(spec['steps']) == len(QUERY_SHA256) == 5
            and len(original['result']['rows']) == 5,
            'broad-fallback frozen input membership differs')
    return spec, original


def sources():
    commit = os.environ.get('TDNS_BROAD_SOURCE_COMMIT') or subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    digests = {name: sha(ROOT / name) for name in SOURCES}
    dirty = subprocess.check_output(['git', 'status', '--porcelain', '--', *SOURCES],
                                    cwd=ROOT, text=True).strip()
    if not dirty:
        validate_sources(commit, digests)
    return commit, not dirty, digests


def validate_sources(commit, digests, *, require_current=True):
    require(type(commit) is str and len(commit) == 40
            and set(digests) == set(SOURCES)
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, capture_output=True, check=False).returncode == 0,
            'native broad-fallback source identity differs')
    for path in SOURCES:
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digests[path]
                and (not require_current or sha(ROOT / path) == digests[path]),
                f'native broad-fallback source digest differs: {path}')


def isolated():
    parent = os.environ.get('TDNS_BROAD_PARENT_NETNS')
    require(parent is not None and parent.startswith('net:[')
            and os.readlink('/proc/self/ns/net') != parent,
            'native broad-fallback needs a fresh network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    routes6 = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({row['ifname'] for row in links} == {'lo'} and not routes and not routes6,
            'native broad-fallback namespace has another interface or route')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)


def query(step, spec, index):
    ident = spec['first_id'] + index
    name = question_wire(spec['name'])
    option = ecs_option(ipaddress.ip_address(step['address']), step['source'], 0)
    wire = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name
            + struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, len(option)) + option)
    require(hashlib.sha256(wire).hexdigest() == QUERY_SHA256[index],
            'native client query differs from both original process bytes')
    return wire


def options(wire, spec):
    _answers, _authority, additional = record_sections(wire)
    require(len(additional) == 1, 'native broad-fallback OPT count differs')
    opt, = additional
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == spec['udp_limit'] and opt.ttl == 0,
            'native broad-fallback OPT header differs')
    found = []
    offset = 0
    while offset < len(opt.data):
        require(offset + 4 <= len(opt.data), 'native broad-fallback option truncated')
        code, length = struct.unpack_from('!HH', opt.data, offset)
        data = opt.data[offset + 4:offset + 4 + length]
        require(len(data) == length, 'native broad-fallback option data truncated')
        found.append((code, data))
        offset += 4 + length
    return found


def native_peer_query_matches(wire, frozen, spec):
    """Require the original query bytes with only candidate DO=1 added."""
    expected = bytes.fromhex(frozen['query_hex'])
    normalized = bytearray(wire)
    ttl_offset = 12 + len(question_wire(spec['name'])) + 5
    require(len(normalized) == len(expected)
            and expected[:2] == b'\0\0'
            and expected[ttl_offset:ttl_offset + 4] == b'\0' * 4
            and normalized[ttl_offset:ttl_offset + 4] == b'\0\0\x80\0',
            'native broad-fallback peer query DNSSEC OK differs')
    normalized[:2] = b'\0\0'
    normalized[ttl_offset:ttl_offset + 4] = b'\0' * 4
    require(bytes(normalized) == expected,
            'native broad-fallback peer query differs from original bytes')


def client_reply(wire, spec, step, index):
    ident, flags, questions, answers, authority, additional = struct.unpack_from('!6H', wire)
    name = question_wire(spec['name'])
    require(ident == spec['first_id'] + index and flags & 0x8000
            and questions == 1 and wire[12:12 + len(name)] == name,
            'native broad-fallback client ID, flags or question differs')
    answer_records, negative, _opt = record_sections(wire)
    require(len(answer_records) == answers and len(negative) == authority,
            'native broad-fallback client section count differs')
    address = ttl = None
    if answers:
        require(answers == 1 and answer_records[0].owner == spec['name']
                and answer_records[0].kind == 1 and answer_records[0].dns_class == 1
                and len(answer_records[0].data) == 4,
                'native broad-fallback client answer shape differs')
        address = str(ipaddress.IPv4Address(answer_records[0].data))
        ttl = answer_records[0].ttl
    edns = options(wire, spec) if additional else []
    ecs = ede = None
    for code, data in edns:
        if code == 8:
            require(ecs is None and len(data) >= 4, 'native broad-fallback ECS duplicate or short')
            family, source, scope = struct.unpack_from('!HBB', data)
            require(family == 1 and source <= 32 and scope <= 32
                    and len(data) == 4 + (source + 7) // 8,
                    'native broad-fallback ECS family or prefix differs')
            ecs = {'source': source, 'scope': scope,
                   'address': str(ipaddress.IPv4Address(
                       data[4:] + bytes(4 - len(data[4:]))))}
        elif code == 15:
            require(ede is None and len(data) >= 2, 'native broad-fallback EDE duplicate or short')
            ede = {'code': int.from_bytes(data[:2], 'big'),
                   'text': data[2:].decode('utf-8')}
        else:
            raise ValueError(f'native broad-fallback unexpected OPT {code}')
    return {'id': ident, 'rcode': flags & 15, 'answer': address,
            'ttl': ttl, 'ecs': ecs, 'ede': ede}


def capture(folder, binary, spec, original):
    raw = []
    typed = []
    processes = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(PEER)
        peer.settimeout(4)
        route = target(peer)
        route['ecs'] = True
        with daemon(peer, views=[{'clients': '0.0.0.0/0', 'default': route}],
                    processes=processes, max_ecs_v4=spec['max_source'],
                    client_ms=spec['client_timeout_ms'],
                    worker_ms=spec['forwarder_timeout_ms'],
                    stale_secs=spec['stale_window'],
                    stale_wait_ms=spec['refresh_wait_ms'],
                    stale_retry_secs=spec['expiry_reset_ttl']) as (client, _):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
                observer.bind(('127.0.0.1', 0))
                marker = b's05-broad-fallback'
                observer.sendto(marker, PEER)
                observed, source = peer.recvfrom(128)
                require(observed == marker and source == observer.getsockname(),
                        'native broad-fallback peer observer control failed')
            for index, step in enumerate(spec['steps']):
                if index == 2:
                    time.sleep(spec['wait_before_lookup_ms'] / 1000)
                request = query(step, spec, index)
                client.send(request)
                observed_peer = []
                deadline = time.monotonic() + spec['client_timeout_ms'] / 1000
                reply = None
                while reply is None:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, f'native broad-fallback {step["id"]} timed out')
                    ready, _, _ = select.select([peer, client], [], [], remaining)
                    require(ready, f'native broad-fallback {step["id"]} timed out')
                    if peer in ready:
                        wire, remote = peer.recvfrom(4096)
                        with (folder / 'peer-query-observed.jsonl').open('a') as observed:
                            observed.write(json.dumps({'step': step['id'],
                                                       'wire_hex': wire.hex()}) + '\n')
                        require(len(observed_peer) == 0 and remote[0] == '127.0.0.1'
                                and 0 < remote[1] <= 65535,
                                'native broad-fallback peer source or bounded count differs')
                        frozen = original['result']['rows'][index]['peer']
                        require(frozen is not None,
                                'native broad-fallback peer query without original peer')
                        native_peer_query_matches(wire, frozen, spec)
                        response = struct.pack('!H', struct.unpack_from('!H', wire)[0]) + \
                            bytes.fromhex(frozen['response_hex'])[2:]
                        peer.sendto(response, remote)
                        observed_peer.append({'query_hex': wire.hex(),
                                              'response_hex': response.hex(),
                                              'requester': f'{remote[0]}:{remote[1]}'})
                    if client in ready:
                        reply = client.recv(4096)
                late, _, _ = select.select([peer], [], [], spec['observation_ms'] / 1000)
                if late:
                    wire, remote = peer.recvfrom(4096)
                    observed_peer.append({'late_query_hex': wire.hex(),
                                          'requester': f'{remote[0]}:{remote[1]}'})
                raw.append({'id': step['id'], 'client_query_hex': request.hex(),
                            'client_reply_hex': reply.hex(), 'peer': observed_peer})
                (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
                sent = next((item['response_hex'] for item in observed_peer
                             if 'response_hex' in item), None)
                typed.append({'id': step['id'], 'client': client_reply(reply, spec, step, index),
                              'peer_requests': len(observed_peer),
                              'late_peer_requests': int(bool(late)),
                              'peer_response_hex': (None if sent is None else
                                                    '0000' + sent[4:])})
    require(len(processes) == 1, 'native broad-fallback daemon PID missing')
    (folder / 'raw.json').write_text(json.dumps(raw, indent=2) + '\n')
    return processes[0].pid, {'observer_control': True,
                              'direct_cache_state_observed': False, 'rows': typed}


def compare_results(first, second):
    require(first['process_id'] != second['process_id'],
            'native broad-fallback daemon process reused')
    require(first['provenance']['daemon_executable_sha256'] ==
            second['provenance']['daemon_executable_sha256'],
            'native broad-fallback executable digest differs')
    require(first['provenance'] == second['provenance'],
            'native broad-fallback provenance differs')
    left = copy.deepcopy(first['result'])
    right = copy.deepcopy(second['result'])
    left_ttls = [row['client'].pop('ttl') for row in left['rows']]
    right_ttls = [row['client'].pop('ttl') for row in right['rows']]
    require(left == right, 'native broad-fallback independent typed outcomes differ')
    require(all((a is None and b is None) or
                (type(a) is int and type(b) is int and abs(a - b) <= 2)
                for a, b in zip(left_ttls, right_ttls, strict=True)),
            'native broad-fallback paired TTL drift exceeds two seconds')


def validate_report(report, *, require_current=True):
    spec, original = fixture()
    build = report['provenance']
    require(report.get('case') == spec['case']
            and report.get('path') == '--resolver-config/udp'
            and build.get('source_committed') is True
            and build.get('input_sha256') == sha(INPUT)
            and build.get('original_reference_sha256') == sha(ORIGINAL)
            and build.get('rustc_version', '').startswith('rustc 1.99.1 ')
            and type(build.get('daemon_executable_sha256')) is str
            and len(build['daemon_executable_sha256']) == 64
            and type(report.get('process_id')) is int and report['process_id'] > 0
            and report['result']['observer_control'] is True
            and report['result']['direct_cache_state_observed'] is False
            and len(report['result']['rows']) == len(spec['steps'])
            and report.get('controls_rejected') == list(CONTROLS),
            'native broad-fallback report identity differs')
    validate_sources(build['source_commit'], build['source_sha256'],
                     require_current=require_current)
    for index, row in enumerate(report['result']['rows']):
        require(row['id'] == spec['steps'][index]['id']
                and row['client']['id'] == spec['first_id'] + index
                and type(row['peer_requests']) is int
                and 0 <= row['peer_requests'] <= 2
                and type(row['late_peer_requests']) is int
                and row['late_peer_requests'] in (0, 1)
                and (row['peer_response_hex'] is None or
                     row['peer_response_hex'] ==
                     original['result']['rows'][index]['peer']['response_hex']),
                'native broad-fallback row or frozen peer response differs')


def controls(first, second):
    edits = (
        lambda r: r['result']['rows'][0]['client'].__setitem__('answer', '192.0.2.99'),
        lambda r: r['result']['rows'][0]['client']['ecs'].__setitem__('scope', 16),
        lambda r: r['result']['rows'][0].__setitem__('peer_requests', 0),
        lambda r: r['result'].__setitem__('observer_control', False),
    )
    for label, edit in zip(CONTROLS, edits, strict=False):
        changed = copy.deepcopy(second)
        edit(changed)
        try:
            compare_results(first, changed)
        except ValueError:
            pass
        else:
            raise ValueError(f'native broad-fallback control accepted: {label}')
    changed = copy.deepcopy(second)
    changed['provenance']['source_sha256'][SOURCES[0]] = '0' * 64
    try:
        validate_report(changed)
    except ValueError:
        pass
    else:
        raise ValueError(f'native broad-fallback control accepted: {CONTROLS[4]}')
    for label, change in ((CONTROLS[5], lambda r: r['provenance'].__setitem__(
            'daemon_executable_sha256', '0' * 64)),
                          (CONTROLS[6], lambda r: r.__setitem__('process_id', first['process_id']))):
        changed = copy.deepcopy(second)
        change(changed)
        try:
            compare_results(first, changed)
        except ValueError:
            pass
        else:
            raise ValueError(f'native broad-fallback control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?')
    parser.add_argument('--check-sources', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--historical-report', type=Path)
    parser.add_argument('--compare', nargs=2, type=Path)
    args = parser.parse_args()
    if args.check_sources:
        commit, committed, _ = sources()
        require(committed, 'native broad-fallback source is uncommitted')
        print(commit)
        return
    if args.report:
        validate_report(json.loads(args.report.read_bytes()))
        print('Native broad-fallback report verified offline.')
        return
    if args.historical_report:
        validate_report(json.loads(args.historical_report.read_bytes()),
                        require_current=False)
        print('Historical native broad-fallback report verified against archived source.')
        return
    if args.compare:
        first, second = [json.loads(path.read_bytes()) for path in args.compare]
        validate_report(first)
        validate_report(second)
        compare_results(first, second)
        controls(first, second)
        result = {'case': first['case'], 'source_commit': first['provenance']['source_commit'],
                  'daemon_executable_sha256': first['provenance']['daemon_executable_sha256'],
                  'process_ids': [first['process_id'], second['process_id']],
                  'first_sha256': sha(args.compare[0]), 'second_sha256': sha(args.compare[1]),
                  'controls_rejected': list(CONTROLS)}
        print(json.dumps(result, indent=2))
        return
    require(args.binary is not None and Path.cwd().resolve() == ROOT,
            'native broad-fallback capture needs tdnsd and repository root')
    isolated()
    spec, original = fixture()
    binary = (ROOT / args.binary).resolve()
    require(binary.is_file(), 'native broad-fallback executable missing')
    folder_root = ROOT / '.reference/native-stale-broad-fallback-runs'
    folder_root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix='run.', dir=folder_root))
    try:
        pid, result = capture(folder, binary, spec, original)
        commit, committed, digests = sources()
        report = {'case': spec['case'], 'path': '--resolver-config/udp',
                  'provenance': {'source_commit': commit, 'source_committed': committed,
                                 'source_sha256': digests,
                                 'daemon_executable_sha256': sha(binary),
                                 'rustc_version': subprocess.check_output(
                                     ['rustc', '+1.99.1', '--version'], text=True).strip(),
                                 'input_sha256': sha(INPUT),
                                 'original_reference_sha256': sha(ORIGINAL)},
                  'process_id': pid, 'result': result,
                  'controls_rejected': list(CONTROLS)}
        (folder / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
        if committed:
            validate_report(report)
        else:
            print('provisional native broad-fallback source', file=sys.stderr)
    except Exception as error:
        (folder / 'failure.txt').write_text(repr(error) + '\n')
        print(folder, file=sys.stderr)
        raise
    print(folder / 'comparison.json')


if __name__ == '__main__':
    main()
