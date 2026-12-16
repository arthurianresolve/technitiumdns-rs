"""S15-IO-001. Bounded Linux loopback measurements for a private tdnsd child.

Use Python 3.11+ with --self-test offline, or pass target/release/tdnsd in a
disposable namespace containing only loopback. No upstream is configured. Results
describe offered bursts and client-observed latencies, including generator
overhead. In-flight admission, NIC capacity and backend speedups need separate
instrumentation. No arbitrary server, query, duration or rate arguments.
One run offers 436 requests. A missing reply means none was observed by the
deadline. The timer for throughput ends at the final reply on complete bursts
and at the deadline otherwise. The 100 ms observation tail catches duplicates.
"""
import contextlib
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

# Below, at and above each ingress limit. Nine IPs keep 129 requests at <=15 per IP.
BURSTS = [(1, n) for n in (15, 16, 17)] + [(9, n) for n in (127, 128, 129)]
ZONE = 'lab.example.com'
HOSTS = ('a', 'b')
ADDRESSES = ('192.0.2.41', '192.0.2.42')
TTL = 60


def wire(ident):
    """Fixed A questions and both permitted owner encodings of their exact answer."""
    i = ident % 2
    owner = b''.join(bytes([len(part)]) + part.encode('ascii')
                     for part in (HOSTS[i], *ZONE.split('.'))) + b'\0'
    question = owner + struct.pack('!HH', 1, 1)
    query = struct.pack('!6H', ident, 0, 1, 0, 0, 0) + question
    header = struct.pack('!6H', ident, 0x8400, 1, 1, 0, 0) + question
    data = struct.pack('!HHIH', 1, 1, TTL, 4) + socket.inet_aton(ADDRESSES[i])
    return query, (header + b'\xc0\x0c' + data, header + owner + data)


def correlate(expected, observed):
    """Each sent ID gets exactly one outcome. Duplicates and strays earn no credit."""
    seen, timings = set(), []
    unexpected = duplicate = wrong = 0
    for source, packet, received in observed:
        ident = int.from_bytes(packet[:2], 'big') if len(packet) >= 2 else None
        if ident not in expected or source != expected[ident][0]:
            unexpected += 1
        elif ident in seen:
            duplicate += 1
        else:
            seen.add(ident)
            _, valid, sent = expected[ident]
            if packet in valid:
                timings.append(received - sent)
            else:
                wrong += 1
    timings.sort()
    report = dict(sent=len(expected), matched=len(timings), missing=len(expected) - len(seen),
                  wrong=wrong, duplicate=duplicate, unexpected=unexpected)
    for p in (50, 95, 99):
        rank = (p * len(timings) + 99) // 100
        report[f'p{p}_us'] = timings[rank - 1] / 1000 if timings else None
    return report


def self_test():
    _, a = wire(10)
    _, b = wire(11)
    expected = {10: (0, a, 1000), 11: (1, b, 2000)}
    good = correlate(expected, [(1, b[1], 3000), (0, a[0], 5000)])
    swapped = correlate(expected, [(0, a[0][:2] + b[0][2:], 3000),
                                   (1, b[0][:2] + a[0][2:], 4000)])
    lost = correlate(expected, [(0, a[0], 3000), (0, a[0], 4000), (0, b[0], 5000)])
    if (good['matched'], good['p50_us'], good['p99_us']) != (2, 1, 4):
        raise ValueError('reordered answers or nearest-rank percentiles differ')
    if swapped['matched'] or swapped['wrong'] != 2 or swapped['p99_us'] is not None:
        raise ValueError('identity exchange was not detected')
    if any(lost[key] != 1 for key in ('matched', 'missing', 'duplicate', 'unexpected')):
        raise ValueError('duplicate or wrong-source reply credited to a lost query')
    print('S15-IO-001 offline controls passed. No daemon or performance result.')


def burst(clients, count, start_id):
    # Precompute expected bytes outside timing. Observe all replies for a fixed
    # window, including any duplicates, without including idle time in latency.
    requests = [(n % len(clients), start_id + n, *wire(start_id + n)) for n in range(count)]
    expected, observed = {}, []
    start = time.monotonic_ns()
    for source, ident, query, valid in requests:
        expected[ident] = source, valid, time.monotonic_ns()
        clients[source].send(query)
    deadline = time.monotonic_ns() + 100_000_000
    while (remaining := deadline - time.monotonic_ns()) > 0:
        ready, _, _ = select.select(clients, [], [], remaining / 1e9)
        for client in ready:
            data = client.recv(4096)
            received = time.monotonic_ns()
            if received <= deadline:
                observed.append((clients.index(client), data, received))
            if len(observed) > 2 * count:
                raise ValueError('reply count exceeds observation bound')
    report = correlate(expected, observed)
    end = observed[-1][2] if report['matched'] == count else deadline
    report.update(source_ips=len(clients), elapsed_us=(end - start) / 1000,
                  correct_per_s=round(report['matched'] * 1e9 / max(1, end - start), 2))
    return report


def dns_port(pipe):
    data = b''
    deadline = time.monotonic() + 5
    while data.count(b'\n') < 2:
        if not select.select([pipe], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError('daemon startup deadline')
        chunk = os.read(pipe.fileno(), 1024)
        if not chunk or len(data) + len(chunk) > 2048:
            raise ValueError('missing daemon readiness')
        data += chunk
    admin, dns = data.splitlines()[:2]
    if not (admin.startswith(b'admin listening on 127.0.0.1:') and
            dns.startswith(b'DNS listening on 127.0.0.1:')):
        raise ValueError('expected private loopback listeners')
    port = int(dns.rsplit(b':', 1)[1])
    if not 1024 <= port <= 65535:
        raise ValueError('expected an ephemeral DNS port')
    return port


@contextlib.contextmanager
def authority(binary):
    interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
    if [line.split(':', 1)[0].strip() for line in interfaces] != ['lo']:
        raise RuntimeError('use a disposable Linux network namespace containing only lo')
    records = [dict(name=f'{host}.{ZONE}.', type='A', value=ip, ttl=TTL)
               for host, ip in zip((*HOSTS, 'ns'), (*ADDRESSES, '192.0.2.1'), strict=True)]
    zone = dict(origin=ZONE + '.', serial=1, primary=f'ns.{ZONE}.', records=records)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder).resolve() / 'candidate.json'
        path.write_text(json.dumps(dict(generation=1, zones=[zone])))
        cmd = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--authority-config', str(path)]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, cwd=folder) as proc:
            try:
                yield dns_port(proc.stdout)
            finally:
                proc.terminate()
                try:
                    proc.wait(4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        if proc.returncode:
            raise RuntimeError(f'daemon exited with status {proc.returncode}')


def measure(binary):
    results = []
    with binary.open('rb') as program:
        digest = hashlib.file_digest(program, 'sha256').hexdigest()
    with authority(binary) as port, contextlib.ExitStack() as stack:
        clients = []
        for i in range(9):
            client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            client.bind((f'127.0.0.{2+i}', 0))
            client.connect(('127.0.0.1', port))
            client.settimeout(0.1)
            clients.append(client)
        ident = 1
        for sources, count in [(1, 2), *BURSTS, (1, 2)]:
            results.append(burst(clients[:sources], count, ident))
            ident += count
    print(json.dumps(dict(case='S15-IO-001', workload='loopback-authoritative-A',
                          binary_sha256=digest, observation_after_send_ms=100,
                          baseline=results[0], bursts=results[1:-1], recovery=results[-1]),
                     indent=2))
    if any(row['wrong'] or row['unexpected'] or row['duplicate'] for row in results):
        raise SystemExit('response correlation failed')
    if results[0]['missing'] or results[-1]['missing'] or any(not r['matched'] for r in results):
        raise SystemExit('incomplete baseline, recovery or empty measurement')


if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        self_test()
    elif len(sys.argv) == 2 and Path(sys.argv[1]).name == 'tdnsd':
        measure(Path(sys.argv[1]).resolve(strict=True))
    else:
        raise SystemExit('usage: measure_udp.py --self-test | target/release/tdnsd')
