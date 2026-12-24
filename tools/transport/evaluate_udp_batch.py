#!/usr/bin/env python3
"""S03-UDP-BATCH-001. Fixed, isolated adapter trial; no external target support.

Run the optimized udp_batch_trial example in a fresh loopback-only network
namespace. This is a four-variant adapter experiment, not a tdnsd benchmark.
Keep all samples. Payload-buffer constructions are instrumented events, not
whole-process heap allocations. CPU uses Linux ticks; latency includes Python
generator overhead. No production adoption follows from this experiment alone.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
VARIANTS = [('recvmsg', 'copy'), ('recvmmsg', 'copy'),
            ('recvmsg', 'reuse'), ('recvmmsg', 'reuse')]
# Balanced forward/reverse blocks, six independent processes per variant.
ORDER = [0, 1, 2, 3, 3, 2, 1, 0] * 3
WINDOW = 0.1


def require(value, message):
    if not value:
        raise ValueError(message)


def wire(ident):
    question = b'\x05batch\x03lab\x07example\x03com\0' + struct.pack('!HH', 1, 1)
    query = struct.pack('!6H', ident, 0, 1, 0, 0, ident % 2) + question
    if ident % 2:
        padding = 1232 - len(query) - 15
        query += b'\0' + struct.pack('!HHIH', 41, 1232, 0, padding + 4)
        query += struct.pack('!HH', 12, padding) + bytes(padding)
    reply = query[:2] + b'\x80\x05' + query[4:]
    return query, reply


def correlate(expected, observed):
    seen, timings = set(), []
    bad = duplicate = stray = 0
    for client, source, packet, received in observed:
        ident = int.from_bytes(packet[:2], 'big') if len(packet) >= 2 else None
        if ident not in expected:
            stray += 1
            continue
        index, endpoint, reply, sent = expected[ident]
        if ident in seen:
            duplicate += 1
            continue
        seen.add(ident)
        if client != index or source != endpoint or packet != reply:
            bad += 1
        else:
            timings.append(received - sent)
    timings.sort()
    result = dict(sent=len(expected), correct=len(timings), bad=bad,
                  duplicate=duplicate, stray=stray, loss=len(expected)-len(seen))
    for p in (50, 95, 99):
        result[f'p{p}_us'] = timings[math.ceil(p*len(timings)/100)-1]/1000 if timings else None
    return result


def controls():
    _, reply = wire(1)
    endpoint = ('127.0.0.1', 12345)
    expected = {1: (0, endpoint, reply, 10)}
    require(correlate(expected, [(0, endpoint, reply, 20)])['correct'] == 1, 'positive observer')
    for row in [(1, endpoint, reply, 20), (0, ('127.0.0.2', 12345), reply, 20),
                (0, endpoint, reply[:-1]+b'x', 20)]:
        require(correlate(expected, [row])['bad'] == 1, 'identity/bytes control')
    require(correlate(expected, [])['loss'] == 1, 'loss control')
    require(correlate(expected, [(0, endpoint, reply, 20)]*2)['duplicate'] == 1, 'duplicate control')
    require(correlate(expected, [(0, endpoint, wire(2)[1], 20)])['stray'] == 1, 'stray control')


def line(process):
    output = bytearray()
    deadline = time.monotonic()+5
    while len(output) < 4096:
        require(select.select([process.stdout], [], [], max(0, deadline-time.monotonic()))[0], 'child deadline')
        byte = os.read(process.stdout.fileno(), 1)
        require(byte, 'child exited before report')
        if byte == b'\n':
            return output.decode('ascii')
        output.extend(byte)
    raise ValueError('child line exceeds bound')


def phase(clients, port, batches, start_id):
    expected, observed = {}, []
    ident = start_id
    started = time.monotonic_ns()
    final = started
    for count in batches:
        batch_ids = set()
        # Generate the complete batch outside each send/response latency interval.
        inputs = [(ident+n, *wire(ident+n)) for n in range(count)]
        for key, query, reply in inputs:
            index = key % len(clients)
            endpoint = ('127.0.0.1' if key % 2 else '127.0.0.11', port)
            sent = time.monotonic_ns()
            expected[key] = index, endpoint, reply, sent
            batch_ids.add(key)
            clients[index].sendto(query, endpoint)
        ident += count
        deadline = time.monotonic()+WINDOW
        while batch_ids and time.monotonic() < deadline:
            ready, _, _ = select.select(clients, [], [], max(0, deadline-time.monotonic()))
            for client in ready:
                packet, source = client.recvfrom(8192)
                received = time.monotonic_ns()
                final = received
                observed.append((clients.index(client), source, packet, received))
                batch_ids.discard(int.from_bytes(packet[:2], 'big'))
            require(len(observed) <= 2*len(expected), 'unbounded reply stream')
        if batch_ids:
            final = time.monotonic_ns()
    # A finite quiet tail detects duplicates without inflating complete throughput.
    deadline = time.monotonic()+0.02
    while time.monotonic() < deadline:
        for client in select.select(clients, [], [], max(0, deadline-time.monotonic()))[0]:
            packet, source = client.recvfrom(8192)
            observed.append((clients.index(client), source, packet, time.monotonic_ns()))
        require(len(observed) <= 2*len(expected), 'unbounded tail')
    result = correlate(expected, observed)
    result['elapsed_us'] = (final-started)/1000
    result['correct_per_s'] = result['correct']*1e9/max(1, final-started)
    require(not any(result[k] for k in ('bad', 'duplicate', 'stray')), 'reply identity/correlation failure')
    return result, ident


def process_sample(pid):
    # Linux process CPU in ticks; VmHWM includes startup and all adapter memory.
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    ticks = int(fields[11])+int(fields[12])
    status = Path(f'/proc/{pid}/status').read_text().splitlines()
    peak = next(int(l.split()[1]) for l in status if l.startswith('VmHWM:'))
    return ticks, peak


def trial(binary, variant):
    clients = []
    with subprocess.Popen([str(binary), *variant], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            host, port = line(process).rsplit(':', 1)
            require(host == '127.0.0.1' and 1024 <= int(port) <= 65535, 'private ephemeral endpoint required')
            port = int(port)
            for index in range(9):
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
                client.bind((f'127.0.0.{index+2}', 0))
                clients.append(client)
            # Malformed frames must receive no reply; a valid warm-up follows.
            for packet in (b'x', b'\0\0\x80'+bytes(9), bytes(5000)):
                clients[0].sendto(packet, ('127.0.0.1', port))
            require(not select.select(clients, [], [], WINDOW)[0], 'malformed frame answered')
            warm, ident = phase(clients, port, [32], 1)
            before, _ = process_sample(process.pid)
            profiles = {}
            for name, batches in [('low', [1]*128), ('saturation', [256]*32),
                                  ('overload', [8192]), ('recovery', [1]*32)]:
                profiles[name], ident = phase(clients, port, batches, ident)
            after, peak = process_sample(process.pid)
            clients[0].sendto(b'S03-STOP', ('127.0.0.1', port))
            counters = {k: int(v) for k, v in (part.split('=') for part in line(process).split())}
            require(process.wait(5) == 0, 'nonzero adapter exit')
            require(counters['rejected'] == 3 and counters['max_batch'] <= 16, 'rejection/batch bounds')
            require(warm['loss'] == 0 and profiles['low']['loss'] == profiles['recovery']['loss'] == 0,
                    'warm/low/recovery lost a reply')
            return dict(variant=list(variant), profiles=profiles, warm=warm, counters=counters,
                        cpu_ticks=after-before, clock_ticks_per_s=os.sysconf('SC_CLK_TCK'),
                        peak_rss_kib=peak, native_exit=process.returncode,
                        effective_receive_buffer=clients[0].getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
        finally:
            for client in clients:
                client.close()
            if process.poll() is None:
                process.kill()
                process.wait(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    controls()
    if args.self_test:
        print('S03-UDP-BATCH-001 observer controls passed; no timing claim')
        return
    require(args.binary and args.output, '--binary and --output required')
    require([l.split(':')[0].strip() for l in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'isolated network namespace required')
    binary = args.binary.resolve(strict=True)
    require(binary.name == 'udp_batch_trial', 'expected the project-owned adapter example')
    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    report = dict(schema=1, case='S03-UDP-BATCH-001',
                  method='adapter prototype, six independent processes per variant, balanced order',
                  source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                  dirty_paths=subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True).splitlines(),
                  binary_sha256=sha(binary),
                  toolchain=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], cwd=ROOT, text=True).strip(),
                  build_command='CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0 cargo +1.99.1 build -p tdns-transport --example udp_batch_trial --release --locked --offline',
                  environment_limitations='Shared host, fixed CPU affinity; clock, power and other host workload not controlled. Adapter evidence only.',
                  source_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                 [Path(__file__).resolve(), ROOT/'crates/tdns-transport/examples/udp_batch_trial.rs',
                                  ROOT/'crates/tdns-transport/src/udp_destination.rs', ROOT/'Cargo.lock']},
                  order=ORDER, environment=dict(system=os.uname().sysname, kernel=os.uname().release, architecture=os.uname().machine, load_average=list(os.getloadavg()),
                                                affinity=sorted(os.sched_getaffinity(0))),
                  adoption_rule='at least 5% median saturation throughput gain; low p99 and CPU no more than 5% worse; no greater loss; production ownership and multi-interface validation still required',
                  samples=[], disposition='experimental; no production adoption')
    require(not args.output.exists(), 'preserve existing results')
    for number, variant in enumerate(ORDER):
        try:
            row = trial(binary, VARIANTS[variant])
            row['sequence'] = number
            report['samples'].append(row)
        except Exception as error:
            report['failure'] = dict(sequence=number, error=str(error))
            args.output.write_text(json.dumps(report, indent=2)+'\n')
            raise
        args.output.write_text(json.dumps(report, indent=2)+'\n')
        print(number, VARIANTS[variant], 'completed', flush=True)


if __name__ == '__main__':
    main()
