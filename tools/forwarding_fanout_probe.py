#!/usr/bin/env python3
"""Development-only loopback resource probe for a forwarding rule's target fanout.

Produces raw diagnostic samples under .reference. It is not a release benchmark.
Build tdnsd --release first; no public resolver or production service is used.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import selectors
import socket
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DAEMON = ROOT / 'target/release/tdnsd'
ADDRESS = socket.inet_aton('192.0.2.11')
COUNTS = ((1, 1), (8, 1), (64, 1), (64, 4))


def qname(name):
    return b''.join(bytes([len(part)]) + part.encode() for part in name.split('.')) + b'\0'


def question_end(packet):
    offset = 12
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63:
            raise ValueError('unexpected compressed question')
        offset += length
    return offset + 4


def peer_reply(query):
    ident, flags, questions = struct.unpack_from('!3H', query)
    if flags & 0x8000 or questions != 1:
        raise ValueError('unexpected peer request')
    end = question_end(query)
    if query[end - 4:end] != b'\x00\x01\x00\x01':
        raise ValueError('unexpected question type or class')
    return (struct.pack('!6H', ident, 0x8180, 1, 1, 0, 0) + query[12:end] +
            b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + ADDRESS)


def proc_snapshot(pid):
    fields = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('VmRSS', 'VmHWM', 'Threads'):
            fields[key] = int(value.strip().split()[0])
    stat = Path(f'/proc/{pid}/stat').read_text()
    parts = stat[stat.rfind(')') + 2:].split()
    fields['cpu_ticks'] = int(parts[11]) + int(parts[12])
    return fields


def readiness(process):
    lines = []
    pending = b''
    deadline = time.monotonic() + 5
    while len(lines) < 2:
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f'daemon exited before readiness: {process.poll()}')
        readable, _, _ = select.select([process.stdout], [], [], 0.1)
        if not readable:
            continue
        data = os.read(process.stdout.fileno(), 4096)
        if not data:
            raise RuntimeError('daemon closed readiness stream')
        pending += data
        while b'\n' in pending:
            line, pending = pending.split(b'\n', 1)
            lines.append(line.decode())
    if not lines[0].startswith('admin listening on ') or not lines[1].startswith('DNS listening on '):
        raise RuntimeError(f'unexpected readiness: {lines}')
    return lines[1].removeprefix('DNS listening on ')


def run_one(targets, clients, hold_ms):
    peers = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(targets)]
    sources = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(clients)]
    process = None
    result = None
    try:
        for peer in peers:
            peer.bind(('127.0.0.1', 0))
            peer.setblocking(False)
        for index, source in enumerate(sources):
            source.bind((f'127.0.0.{31 + index}', 0))
            source.setblocking(False)
        names = [f'fanout-{index}.lab.example.com' for index in range(clients)]
        document = {
            'networkGroupMap': {f'127.0.0.{31 + index}/32': 'load' for index in range(clients)},
            'forwarders': [{'name': 'peers', 'forwarderProtocol': 'Udp',
                            'forwarderAddresses': [f'{addr}:{port}' for peer in peers
                                                   for addr, port in [peer.getsockname()]],
                            'dnssecValidation': False}],
            'groups': [{'name': 'load', 'forwardings': [{'domains': names,
                        'forwarders': ['peers']}]}],
        }
        with tempfile.TemporaryDirectory(prefix='tdns-fanout-') as scratch:
            path = Path(scratch) / 'forwarding.json'
            path.write_text(json.dumps(document))
            process = subprocess.Popen([str(DAEMON), '--admin-listen', '127.0.0.1:0',
                                        '--dns-listen', '127.0.0.1:0', '--forwarding-config',
                                        str(path)], stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE)
            endpoint = readiness(process)
            host, port = endpoint.rsplit(':', 1)
            base = proc_snapshot(process.pid)
            selector = selectors.DefaultSelector()
            for peer in peers:
                selector.register(peer, selectors.EVENT_READ)
            for source in sources:
                selector.register(source, selectors.EVENT_READ)
            sent_at = time.monotonic()
            questions = {}
            for index, source in enumerate(sources):
                ident = 63000 + index
                question = qname(names[index]) + struct.pack('!HH', 1, 1)
                query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + question
                questions[ident] = question
                source.sendto(query, (host, int(port)))
            held = []
            received = {}
            first_peer_ms = None
            pre_reply_by_client = {ident: 0 for ident in questions}
            while time.monotonic() - sent_at < hold_ms / 1000:
                for key, _ in selector.select(0.005):
                    packet, source_addr = key.fileobj.recvfrom(4096)
                    if key.fileobj in peers:
                        peer_id = int.from_bytes(packet[:2], 'big')
                        if (peer_id not in questions or
                                packet[12:question_end(packet)] != questions[peer_id] or
                                not source_addr[0].startswith('127.')):
                            raise RuntimeError('peer request changed under fanout')
                        pre_reply_by_client[peer_id] += 1
                        if first_peer_ms is None:
                            first_peer_ms = (time.monotonic() - sent_at) * 1000
                        held.append((key.fileobj, packet, source_addr))
                    else:
                        raise RuntimeError('client reply arrived before peer release')
            during = proc_snapshot(process.pid)
            pre_reply_queries = len(held)
            if clients == 1 and pre_reply_queries != targets:
                raise RuntimeError(f'only {pre_reply_queries}/{targets} peer queries before release')
            deadline = time.monotonic() + 3
            while len(received) < clients and time.monotonic() < deadline:
                for peer, packet, address in held:
                    peer.sendto(peer_reply(packet), address)
                held.clear()
                for key, _ in selector.select(0.005):
                    packet, source_addr = key.fileobj.recvfrom(4096)
                    if key.fileobj in peers:
                        held.append((key.fileobj, packet, source_addr))
                    else:
                        ident, flags, question_count, answers = struct.unpack_from('!4H', packet)
                        if (ident not in questions or flags & 0xF != 0 or question_count != 1 or
                                answers != 1 or packet[12:question_end(packet)] != questions[ident] or
                                packet[-4:] != ADDRESS or source_addr != (host, int(port))):
                            raise RuntimeError('client result changed under fanout')
                        received[ident] = (time.monotonic() - sent_at) * 1000
            if sorted(received) != list(range(63000, 63000 + clients)):
                raise RuntimeError(f'missing client replies: {received}')
            after = proc_snapshot(process.pid)
            result = dict(targets=targets, clients=clients, hold_ms=hold_ms,
                          pre_reply_peer_queries=pre_reply_queries, first_peer_ms=first_peer_ms,
                          pre_reply_by_client=pre_reply_by_client,
                          client_reply_ms=[received[63000 + i] for i in range(clients)],
                          base=base, during=during, after=after)
            return result
    finally:
        if process is not None:
            process.terminate()
            try:
                _, stderr = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                _, stderr = process.communicate()
        for sock in peers + sources:
            sock.close()
        if process is not None and result is not None:
            result['daemon_exit_code'] = process.returncode
            if process.returncode != 0 or stderr:
                raise RuntimeError(f'daemon shutdown failed: {process.returncode}, {stderr!r}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=int, default=3)
    parser.add_argument('--hold-ms', type=int, default=250)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.samples <= 10 or not 50 <= args.hold_ms <= 1000:
        parser.error('samples must be 1..10 and hold-ms 50..1000')
    if not DAEMON.is_file():
        parser.error('build target/release/tdnsd first')
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT,
                                                 text=True).strip(),
                  dirty_paths=subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT,
                                                      text=True).splitlines(),
                  lock_sha256=hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest(),
                  binary_sha256=hashlib.sha256(DAEMON.read_bytes()).hexdigest(),
                  harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '--version'], text=True).strip(),
                  host=dict(system=platform.platform(), machine=platform.machine(),
                            cpu_count=os.cpu_count(), loadavg=os.getloadavg()),
                  workload=dict(counts=COUNTS, hold_ms=args.hold_ms,
                                answer='192.0.2.11/60', transport='UDP loopback',
                                daemon_flags=['--admin-listen 127.0.0.1:0',
                                              '--dns-listen 127.0.0.1:0',
                                              '--forwarding-config synthetic-file'],
                                warmup='none; fresh process per sample'),
                  samples=[])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x') as output:
        output.write(json.dumps(report, indent=2) + '\n')
    for repeat in range(args.samples):
        order = COUNTS if repeat % 2 == 0 else tuple(reversed(COUNTS))
        for targets, clients in order:
            try:
                row = run_one(targets, clients, args.hold_ms)
            except Exception as error:
                report['samples'].append(dict(targets=targets, clients=clients,
                                              repeat=repeat, error=repr(error)))
                args.out.write_text(json.dumps(report, indent=2) + '\n')
                raise
            row['repeat'] = repeat
            report['samples'].append(row)
            args.out.write_text(json.dumps(report, indent=2) + '\n')
            print(f'{targets} targets, {clients} clients: {row["pre_reply_peer_queries"]} '
                  f'peer queries before release; RSS {row["during"]["VmRSS"]} KiB')


if __name__ == '__main__':
    main()
