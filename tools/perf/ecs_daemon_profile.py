#!/usr/bin/env python3
"""Measure ECS scope lookup, churn, memory and tail latency through tdnsd."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import select
import socket
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / 'tools/perf'))
from profile_forwarding_tls import read_ready

sys.path.insert(0, str(ROOT / 'tools/reference'))
from runtime_source import capture_runtime_source, dirty_runtime_inputs

DEFAULT_VIEWS = (1, 4, 16, 64)
DEFAULT_SCOPES = (1, 2, 4, 16, 64)
DEFAULT_FAMILIES = ('ipv4', 'ipv6')
WARM_REPEATS = 4
CHURN_PER_VIEW = 8
MIXED_WAVES = 10
TIMEOUT_SECONDS = 5
ANSWER = ipaddress.ip_address('192.0.2.9').packed


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def percentile(samples: list[int], fraction: float) -> int:
    if not samples or not 0 < fraction <= 1:
        raise ValueError('percentile requires samples and a fraction in (0, 1]')
    ordered = sorted(samples)
    return ordered[math.ceil(len(ordered) * fraction) - 1]


def family_spec(label: str) -> tuple[int, int, int]:
    if label == 'ipv4':
        return 1, 24, 3
    if label == 'ipv6':
        return 2, 56, 7
    raise ValueError(f'unsupported address family: {label}')


def subnet_bytes(family: str, index: int) -> bytes:
    if not 0 <= index < 256:
        raise ValueError('synthetic scope index must be in 0..256')
    if family == 'ipv4':
        return bytes((198, 51, index))
    if family == 'ipv6':
        return bytes.fromhex('20010db81000') + bytes((index,))
    raise ValueError(f'unsupported address family: {family}')


def query_wire(ident: int, name: str, family: str, subnet: int) -> bytes:
    family_code, source_prefix, address_bytes = family_spec(family)
    labels = name.rstrip('.').split('.')
    if any(not 0 < len(label.encode('ascii')) <= 63 for label in labels):
        raise ValueError('invalid synthetic DNS name')
    encoded_name = b''.join(bytes((len(label),)) + label.encode('ascii') for label in labels) + b'\0'
    if len(encoded_name) > 255:
        raise ValueError('invalid synthetic DNS name')
    ecs_address = subnet_bytes(family, subnet)
    if len(ecs_address) != address_bytes:
        raise ValueError('ECS address width differs from family')
    option_data = struct.pack('!HBB', family_code, source_prefix, 0) + ecs_address
    option = struct.pack('!HH', 8, len(option_data)) + option_data
    edns = b'\0' + struct.pack('!HHIH', 41, 1232, 0, len(option)) + option
    return struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 1) + encoded_name + b'\0\1\0\1' + edns


def parse_name(wire: bytes, offset: int) -> tuple[str, int]:
    labels = []
    while offset < len(wire):
        size = wire[offset]
        offset += 1
        if size == 0:
            return '.'.join(labels) + '.', offset
        if size & 0xC0 or size > 63 or offset + size > len(wire):
            raise ValueError('invalid synthetic DNS name')
        labels.append(wire[offset:offset + size].decode('ascii').lower())
        offset += size
    raise ValueError('truncated synthetic DNS name')


def question_end(wire: bytes) -> int:
    if len(wire) < 12 or struct.unpack_from('!H', wire, 4)[0] != 1:
        raise ValueError('expected one DNS question')
    return parse_name(wire, 12)[1] + 4


def parse_ecs(wire: bytes) -> tuple[int, int, int, bytes]:
    _, _, _, _, _, additional = struct.unpack_from('!6H', wire, 0)
    offset = question_end(wire)
    found = None
    for _ in range(additional):
        _, offset = parse_name(wire, offset)
        if offset + 10 > len(wire):
            raise ValueError('truncated additional record')
        kind, _, _, length = struct.unpack_from('!HHIH', wire, offset)
        offset += 10
        data = wire[offset:offset + length]
        if len(data) != length:
            raise ValueError('truncated additional record data')
        offset += length
        if kind != 41:
            continue
        cursor = 0
        while cursor < len(data):
            if cursor + 4 > len(data):
                raise ValueError('truncated EDNS option')
            code, size = struct.unpack_from('!HH', data, cursor)
            cursor += 4
            option = data[cursor:cursor + size]
            if len(option) != size:
                raise ValueError('truncated EDNS option value')
            cursor += size
            if code == 8:
                if found is not None or len(option) < 4:
                    raise ValueError('duplicate or short ECS option')
                family, source, scope = struct.unpack_from('!HBB', option)
                expected = (source + 7) // 8
                if family not in (1, 2) or expected != len(option) - 4:
                    raise ValueError('invalid ECS family or address length')
                found = family, source, scope, option[4:]
    if found is None:
        raise ValueError('upstream query omitted ECS')
    return found


def answer_wire(query: bytes, family: str) -> bytes:
    family_code, source_prefix, address_bytes = family_spec(family)
    ecs_family, ecs_source, _, ecs_address = parse_ecs(query)
    if (ecs_family, ecs_source, len(ecs_address)) != (family_code, source_prefix, address_bytes):
        raise ValueError('upstream ECS differs from benchmark input')
    end = question_end(query)
    question = query[12:end]
    ecs = struct.pack('!HBB', family_code, source_prefix, source_prefix) + ecs_address
    option = struct.pack('!HH', 8, len(ecs)) + ecs
    opt = b'\0' + struct.pack('!HHIH', 41, 1232, 0, len(option)) + option
    rr = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, len(ANSWER)) + ANSWER
    ident = struct.unpack_from('!H', query)[0]
    return struct.pack('!HHHHHH', ident, 0x8180, 1, 1, 0, 1) + question + rr + opt


def verify_response(response: bytes, ident: int, name: str, family: str, subnet: int) -> None:
    if len(response) < 12:
        raise ValueError('truncated DNS response')
    actual_id, flags, questions, answers, authority, additional = struct.unpack_from('!6H', response)
    if (actual_id, flags, questions, answers, authority, additional) != (ident, 0x8180, 1, 1, 0, 1):
        raise ValueError('DNS response header differs from the expected synthetic answer')
    actual_name, offset = parse_name(response, 12)
    if actual_name != name or response[offset:offset + 4] != b'\0\1\0\1':
        raise ValueError('DNS response question differs')
    offset += 4
    if response[offset:offset + 2] != b'\xc0\x0c':
        raise ValueError('DNS answer owner differs')
    offset += 2
    if offset + 10 > len(response):
        raise ValueError('truncated DNS answer')
    kind, dns_class, ttl, size = struct.unpack_from('!HHIH', response, offset)
    offset += 10
    data = response[offset:offset + size]
    if (kind, dns_class, data) != (1, 1, ANSWER) or not 1 <= ttl <= 60:
        raise ValueError('DNS answer content differs')
    offset += size
    if response[offset] != 0:
        raise ValueError('OPT owner differs')
    offset += 1
    opt_type, _, _, opt_size = struct.unpack_from('!HHIH', response, offset)
    offset += 10
    option = response[offset:offset + opt_size]
    if opt_type != 41 or offset + opt_size != len(response) or len(option) < 11:
        raise ValueError('DNS OPT response differs')
    code, length = struct.unpack_from('!HH', option)
    if code != 8 or length != opt_size - 4:
        raise ValueError('DNS response omitted ECS')
    family_code, source, scope = struct.unpack_from('!HBB', option, 4)
    expected_family, expected_source, _ = family_spec(family)
    if (family_code, source, scope, option[8:]) != (
            expected_family, expected_source, expected_source, subnet_bytes(family, subnet)):
        raise ValueError('DNS response ECS scope differs')


def rss_kib(pid: int) -> tuple[int, int]:
    fields = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        if line.startswith(('VmRSS:', 'VmHWM:')):
            name, value, *_ = line.split()
            fields[name[:-1]] = int(value)
    return fields['VmRSS'], fields['VmHWM']


def make_forwarding_config(peer: tuple[str, int], views: int) -> dict:
    groups = [f'view-{index}' for index in range(views)]
    return {
        'networkGroupMap': {f'127.0.0.{index + 1}/32': group
                            for index, group in enumerate(groups)},
        'forwarders': [{
            'name': 'controlled-peer', 'forwarderProtocol': 'Udp',
            'forwarderAddresses': [f'{peer[0]}:{peer[1]}'], 'dnssecValidation': False,
        }],
        'groups': [{'name': group, 'forwardings': [{
            'domains': ['profile.example'], 'forwarders': ['controlled-peer'],
        }]} for group in groups],
    }


def await_peer_answer(peer: socket.socket, client: socket.socket,
                      listener: tuple[str, int], request: bytes, name: str,
                      family: str, subnet: int, timeout: float = TIMEOUT_SECONDS) -> int:
    ident = struct.unpack_from('!H', request)[0]
    expected_ecs = (family_spec(family)[0], family_spec(family)[1], 0, subnet_bytes(family, subnet))
    sent = time.perf_counter_ns()
    client.sendto(request, listener)
    peer_seen = False
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('daemon ECS request timed out')
        ready, _, _ = select.select([peer, client], [], [], remaining)
        if not ready:
            raise TimeoutError('daemon ECS request timed out')
        if peer in ready:
            if peer_seen:
                raise ValueError('duplicate controlled-peer ECS request')
            upstream, address = peer.recvfrom(4096)
            upstream_name, _ = parse_name(upstream, 12)
            if upstream_name != name or parse_ecs(upstream) != expected_ecs:
                raise ValueError('daemon emitted an unexpected ECS peer request')
            peer.sendto(answer_wire(upstream, family), address)
            peer_seen = True
        if client in ready:
            response, origin = client.recvfrom(4096)
            if origin[0] != '127.0.0.1':
                raise ValueError('response came from an unexpected daemon address')
            verify_response(response, ident, name, family, subnet)
            if not peer_seen:
                raise ValueError('cold ECS miss completed without controlled-peer work')
            return time.perf_counter_ns() - sent


def warm_wave(clients: list[socket.socket], peer: socket.socket, family: str,
              listener: tuple[str, int], name: str, scope_indices: list[int],
              first_id: int) -> list[int]:
    pending: dict[socket.socket, tuple[int, int, int]] = {}
    latencies = []
    for view, client in enumerate(clients):
        subnet = scope_indices[view % len(scope_indices)]
        ident = (first_id + view) & 0xFFFF
        request = query_wire(ident, name, family, subnet)
        started = time.perf_counter_ns()
        client.sendto(request, listener)
        pending[client] = ident, subnet, started
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('warm ECS wave timed out')
        ready, _, _ = select.select([peer, *pending], [], [], remaining)
        if not ready:
            raise TimeoutError('warm ECS wave timed out')
        if peer in ready:
            raise ValueError('warm ECS cache read generated upstream work')
        for client in (item for item in ready if item is not peer):
            response, origin = client.recvfrom(4096)
            ident, subnet, started = pending.pop(client)
            expected_name = name
            if origin[0] != '127.0.0.1':
                raise ValueError('warm response came from an unexpected daemon address')
            verify_response(response, ident, expected_name, family, subnet)
            latencies.append(time.perf_counter_ns() - started)
    return latencies


def mixed_wave(clients: list[socket.socket], peer: socket.socket,
               listener: tuple[str, int], family: str, name: str,
               subnets: list[int], miss_subnets: set[int],
               first_id: int) -> tuple[list[int], int]:
    pending: dict[socket.socket, tuple[int, int, int]] = {}
    expected_misses = {subnet: subnets.count(subnet) for subnet in miss_subnets}
    for view, (client, subnet) in enumerate(zip(clients, subnets, strict=True)):
        ident = (first_id + view) & 0xFFFF
        request = query_wire(ident, name, family, subnet)
        pending[client] = ident, subnet, time.perf_counter_ns()
        client.sendto(request, listener)
    latencies = []
    peer_queries = 0
    deadline = time.monotonic() + TIMEOUT_SECONDS
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('mixed ECS wave timed out')
        ready, _, _ = select.select([peer, *pending], [], [], remaining)
        if not ready:
            raise TimeoutError('mixed ECS wave timed out')
        if peer in ready:
            upstream, address = peer.recvfrom(4096)
            upstream_name, _ = parse_name(upstream, 12)
            family_code, source, scope, address_bytes = parse_ecs(upstream)
            expected_family, expected_source, _ = family_spec(family)
            if (upstream_name != name or family_code != expected_family
                    or source != expected_source or scope != 0):
                raise ValueError('mixed ECS miss generated an unexpected upstream query')
            subnet = next((index for index, count in expected_misses.items()
                           if count and subnet_bytes(family, index) == address_bytes), None)
            if subnet is None:
                raise ValueError('mixed ECS miss used an unexpected client subnet')
            expected_misses[subnet] -= 1
            peer_queries += 1
            peer.sendto(answer_wire(upstream, family), address)
        for client in (item for item in ready if item is not peer):
            response, origin = client.recvfrom(4096)
            ident, subnet, started = pending.pop(client)
            if origin[0] != '127.0.0.1':
                raise ValueError('mixed response came from an unexpected daemon address')
            verify_response(response, ident, name, family, subnet)
            latencies.append(time.perf_counter_ns() - started)
    if any(expected_misses.values()):
        raise ValueError('mixed ECS wave did not perform the expected cold work')
    return latencies, peer_queries


def one_daemon(binary: Path, family_labels: tuple[str, ...], view_counts: tuple[int, ...],
               scope_counts: tuple[int, ...]) -> dict:
    max_views = max(view_counts)
    results = []
    with ExitStack() as stack:
        peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        stack.enter_context(peer)
        peer.bind(('127.0.0.1', 0))
        peer.setblocking(False)
        clients = []
        for view in range(max_views):
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            stack.enter_context(client)
            client.bind((f'127.0.0.{view + 1}', 0))
            client.setblocking(False)
            clients.append(client)

        with tempfile.TemporaryDirectory(prefix='ecs-daemon-profile-') as scratch:
            config_path = Path(scratch) / 'forwarding.json'
            config_path.write_text(json.dumps(make_forwarding_config(peer.getsockname(), max_views)))
            error_log = open(Path(scratch) / 'daemon.stderr', 'wb')
            stack.callback(error_log.close)
            process = subprocess.Popen(
                [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                 '--forwarding-config', str(config_path), '--forwarder-cache-entries', '65536'],
                stdout=subprocess.PIPE, stderr=error_log,
            )
            stack.callback(_stop_daemon, process)
            try:
                listener = read_ready(process)
            except BaseException:
                if process.poll() is not None:
                    raise RuntimeError(f'tdnsd exited during readiness with {process.returncode}')
                raise
            ident = 1
            rss_before, _ = rss_kib(process.pid)
            for family in family_labels:
                for views in view_counts:
                    selected_clients = clients[:views]
                    for scopes in scope_counts:
                        name = f'f{4 if family == "ipv4" else 6}-v{views}-s{scopes}.profile.example.'
                        before_rss, _ = rss_kib(process.pid)
                        cold_ns = []
                        for view, client in enumerate(selected_clients):
                            for scope in range(scopes):
                                request = query_wire(ident, name, family, scope)
                                ident = (ident + 1) & 0xFFFF
                                cold_ns.append(await_peer_answer(
                                    peer, client, listener, request, name, family, scope))
                        after_fill_rss, peak_rss = rss_kib(process.pid)
                        warm_ns = []
                        warm_requests = views * scopes * WARM_REPEATS
                        for repeat in range(scopes * WARM_REPEATS):
                            scope = repeat % scopes
                            warm_ns.extend(warm_wave(
                                selected_clients, peer, family, listener, name, [scope], ident))
                            ident = (ident + views) & 0xFFFF
                        after_warm_rss, peak_rss = rss_kib(process.pid)
                        mixed_ns = []
                        mixed_peer_queries = 0
                        for wave in range(MIXED_WAVES):
                            if wave == MIXED_WAVES - 1:
                                subnets = [192 + view for view in range(views)]
                                miss_subnets = set(subnets)
                            else:
                                subnets = [(wave + view) % scopes for view in range(views)]
                                miss_subnets = set()
                            latencies, peer_count = mixed_wave(
                                selected_clients, peer, listener, family, name,
                                subnets, miss_subnets, ident)
                            ident = (ident + views) & 0xFFFF
                            mixed_ns.extend(latencies)
                            mixed_peer_queries += peer_count
                        churn_count = min(scopes, CHURN_PER_VIEW)
                        churn_ns = []
                        for view, client in enumerate(selected_clients):
                            for churn in range(churn_count):
                                subnet = 128 + churn
                                request = query_wire(ident, name, family, subnet)
                                ident = (ident + 1) & 0xFFFF
                                churn_ns.append(await_peer_answer(
                                    peer, client, listener, request, name, family, subnet))
                        _, peak_rss = rss_kib(process.pid)
                        results.append({
                            'family': family,
                            'views': views,
                            'scopes_per_view': scopes,
                            'resident_scopes': views * scopes,
                            'cold': {
                                'requests': len(cold_ns), 'peer_queries': len(cold_ns),
                                'hit_rate': 0.0, 'latency_ns': cold_ns,
                                'p50_ns': percentile(cold_ns, 0.50),
                                'p95_ns': percentile(cold_ns, 0.95),
                                'p99_ns': percentile(cold_ns, 0.99),
                            },
                            'warm': {
                                'requests': warm_requests, 'peer_queries': 0,
                                'hit_rate': 1.0, 'latency_ns': warm_ns,
                                'p50_ns': percentile(warm_ns, 0.50),
                                'p95_ns': percentile(warm_ns, 0.95),
                                'p99_ns': percentile(warm_ns, 0.99),
                            },
                            'mixed_90_percent_hit': {
                                'requests': MIXED_WAVES * views,
                                'peer_queries': mixed_peer_queries,
                                'hit_rate': (MIXED_WAVES * views - mixed_peer_queries)
                                / (MIXED_WAVES * views),
                                'latency_ns': mixed_ns,
                                'p50_ns': percentile(mixed_ns, 0.50),
                                'p95_ns': percentile(mixed_ns, 0.95),
                                'p99_ns': percentile(mixed_ns, 0.99),
                            },
                            'churn': {
                                'requests': len(churn_ns), 'peer_queries': len(churn_ns),
                                'unique_scopes_per_view': churn_count,
                                'latency_ns': churn_ns,
                                'p50_ns': percentile(churn_ns, 0.50),
                                'p95_ns': percentile(churn_ns, 0.95),
                                'p99_ns': percentile(churn_ns, 0.99),
                            },
                            'memory_kib': {
                                'before_fill_rss': before_rss,
                                'after_fill_rss': after_fill_rss,
                                'after_warm_rss': after_warm_rss,
                                'process_peak': peak_rss,
                            },
                        })
            final_rss, process_peak = rss_kib(process.pid)
            return {
                'daemon_binary_sha256': sha256(binary.read_bytes()),
                'listener': 'UDP loopback; 64 source-selected policy views maximum',
                'process_rss_before_kib': rss_before,
                'process_rss_final_kib': final_rss,
                'process_peak_rss_kib': process_peak,
                'workloads': results,
            }


def _stop_daemon(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise TimeoutError('tdnsd did not stop within five seconds')
    if process.returncode not in (0, -15):
        raise RuntimeError(f'tdnsd exited unsuccessfully: {process.returncode}')
    if process.stdout is not None:
        process.stdout.close()


def host_facts() -> dict:
    model = 'unavailable'
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.lower().startswith('model name'):
                model = line.split(':', 1)[1].strip()
                break
    except OSError:
        pass
    return {
        'os': platform.platform(), 'architecture': platform.machine(),
        'cpu_model': model, 'visible_cpus': os.cpu_count(),
        'load_average': list(os.getloadavg()) if hasattr(os, 'getloadavg') else None,
        'frequency_governor': _read_optional('/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'),
        'background_load_controlled': False,
    }


def _read_optional(path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return 'unavailable'


def write_report(path: Path, report: dict) -> None:
    """Publish a complete measurement record without replacing an earlier run."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(report, indent=2) + '\n').encode()
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    temporary_path = Path(temporary)
    try:
        os.fchmod(descriptor, 0o644)
        with os.fdopen(descriptor, 'wb') as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/release/tdnsd')
    parser.add_argument('--families', nargs='+', choices=DEFAULT_FAMILIES, default=DEFAULT_FAMILIES)
    parser.add_argument('--views', nargs='+', type=int, default=DEFAULT_VIEWS)
    parser.add_argument('--scopes', nargs='+', type=int, default=DEFAULT_SCOPES)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(f'tdnsd binary is not executable: {binary}')
    if binary.parent.name != 'release':
        parser.error('MI-028 evidence requires an optimized release binary')
    if tuple(sorted(set(args.views))) != tuple(args.views) or any(v not in (1, 4, 16, 64) for v in args.views):
        parser.error('views must be an ascending subset of 1, 4, 16, 64')
    if tuple(sorted(set(args.scopes))) != tuple(args.scopes) or any(s not in (1, 2, 4, 16, 64) for s in args.scopes):
        parser.error('scopes must be an ascending subset of 1, 2, 4, 16, 64')
    if dirty_runtime_inputs(ROOT):
        parser.error('runtime source tree is dirty; commit runtime inputs before profiling')
    base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    snapshot = capture_runtime_source(ROOT, base)
    family_order = tuple(args.families)
    first = one_daemon(binary, family_order, tuple(args.views), tuple(args.scopes))
    second = one_daemon(binary, tuple(reversed(family_order)), tuple(args.views), tuple(args.scopes))
    report = {
        'schema': 1, 'case_id': 'S05-ECS-001', 'material_improvement': 'MI-028',
        'source_commit': base, 'runtime_source': snapshot,
        'harness_sha256': sha256(Path(__file__).read_bytes()),
        'host': host_facts(),
        'build': {
            'command': ['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline',
                        '-p', 'tdnsd', '--bin', 'tdnsd'],
            'rustc': subprocess.check_output(['rustc', '+1.99.1', '-V'], cwd=ROOT, text=True).strip(),
            'cargo': subprocess.check_output(['cargo', '+1.99.1', '-V'], cwd=ROOT, text=True).strip(),
            'cargo_lock_sha256': sha256((ROOT / 'Cargo.lock').read_bytes()),
            'daemon_binary_sha256': first['daemon_binary_sha256'],
            'independent_release_processes': 2,
        },
        'method': {
            'scope': 'synthetic real-daemon profile; current production ECS cache; UDP loopback only',
            'families': list(args.families), 'views': list(args.views), 'scopes_per_view': list(args.scopes),
            'warm_repeats': WARM_REPEATS, 'concurrent_warm_clients': 'one outstanding request per policy view',
            'churn_scopes_per_view': CHURN_PER_VIEW,
            'mixed_hit_rate': '9 warm waves and one unique-scope miss wave, concurrent across policy views',
            'cache_capacity': 65536, 'correctness': 'every client response, answer and returned ECS scope is validated; controlled peer counts are exact',
            'tail_metric': 'nearest-rank p50, p95 and p99 end-to-end DNS UDP client latency in nanoseconds',
            'memory_metric': 'tdnsd VmRSS before and after each fill plus process VmHWM; allocator and kernel socket memory are not separated',
            'order': 'two serialized fresh daemon processes; family order is reversed in run B',
        },
        'environment': host_facts(),
        'runs': [
            {'label': 'run-a', 'family_order': list(family_order), **first},
            {'label': 'run-b', 'family_order': list(reversed(family_order)), **second},
        ],
        'interpretation': {
            'status': 'shared-host synthetic diagnostic; not production capacity qualification',
            'production_claim': False,
            'limitations': [
                'Scope cardinality and hit/churn distributions are synthetic; no production traffic was sampled.',
                'The controlled peer and clients use loopback and do not model WAN latency or NIC limits.',
                'One process and one run do not establish between-process uncertainty or a stable capacity threshold.',
                'VmHWM is process-wide high-water RSS and does not attribute cache payload, allocator overhead or kernel memory.',
            ],
        },
        'recorded_at_utc': datetime.now(timezone.utc).isoformat(),
    }
    write_report(args.output, report)
    print(json.dumps({
        'source_commit': base, 'binary_sha256': first['daemon_binary_sha256'],
        'workloads_per_run': len(first['workloads']), 'independent_processes': 2,
        'output': str(args.output),
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
