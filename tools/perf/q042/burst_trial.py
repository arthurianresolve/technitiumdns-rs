"""S15-IO-001 ready-authority diagnostic on isolated Linux loopback."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import time
from unittest.mock import patch

from burst_build import HERE, MODULE, ROOT, receipt, sha
from diagnostic import NAMES, channel, ingress_cases, prime, process, query, read_ready, record_environment, require, usage
from referral import require_loopback
from report import reduce_phase
from socket_trial import target, zones
from q042.schedule import NATIVE


MODES = ('scalar', 'copy', 'single-owned', 'owned', 'hybrid', 'grouped', 'poll', 'grouped-poll')
ACTORS = ('stock', *MODES, *(m + '-double' for m in MODES))
PAIRS = 12
PHASES = {'warm': (4, 64), 'low': (512, 1), 'saturation': (256, 64),
          'overload': (1, 8192), 'recovery': (64, 1)}


def schedule():
    for pair in range(PAIRS):
        offset = pair // 2 * 5 % len(ACTORS)
        order = ACTORS[offset:] + ACTORS[:offset]
        for actor in reversed(order) if pair % 2 else order:
            yield pair, actor


def packets():
    """Construct exact independent expected replies. Only the request has padding."""
    plain = query(0, NAMES['authority'], 1, 0x100)
    padding = 1232 - len(plain) - 4
    padded = plain[:-2] + struct.pack('!HHH', padding + 4, 12, padding) + bytes(padding)
    answer = struct.pack('!HHHIH4B', 0xc00c, 1, 1, 60, 4, 192, 0, 2, 2)
    reply = struct.pack('!5H', 0x8580, 1, 1, 0, 1) + plain[12:-11] + answer + plain[-11:]
    total = sum(rounds * width for rounds, width in PHASES.values())
    return [(i.to_bytes(2, 'big') + (padded if (i + i // 64) % 2 else plain)[2:],
             i.to_bytes(2, 'big') + reply) for i in range(total)]


def drops(endpoints):
    rows = {}
    for line in Path('/proc/net/udp').read_text().splitlines()[1:]:
        fields = line.split()
        ip, port = fields[1].split(':')
        endpoint = socket.inet_ntoa(struct.pack('=I', int(ip, 16))), int(port, 16)
        require(endpoint not in rows, 'ambiguous socket')
        rows[endpoint] = int(fields[-1])
    require(all(key in rows for key in endpoints), 'missing UDP socket')
    return [rows[key] for key in endpoints]


def phase(pid, clients, wires, first, rounds, width):
    poll = select.poll()
    sockets = {sock.fileno(): sock for sock in clients}
    for fd in sockets:
        poll.register(fd, select.POLLIN)
    seen = set()
    latency = []
    slow = 0
    # Linux's process CPU clock includes the daemon's user and kernel CPU time.
    clock = (~pid << 3) | 2
    cpu = time.clock_gettime_ns(clock)
    start = time.monotonic_ns()
    for base in range(first, first + rounds * width, width):
        sent = time.monotonic_ns()
        for i in range(base, base + width):
            wire = wires[i][0]
            require(clients[i % len(clients)].send(wire) == len(wire), 'short query')
        # Keep the 100 ms overload window. At the smaller widths, allow the
        # same two seconds as socket_trial.batch and flag slow rounds.
        deadline = time.monotonic_ns() + (100_000_000 if width == 8192 else 2_000_000_000)
        pending = width
        while pending:
            left = deadline - time.monotonic_ns()
            if left <= 0:
                break
            for fd, _ in poll.poll((left + 999_999) // 1_000_000):
                client = sockets[fd]
                wire = client.recv(4096)
                now = time.monotonic_ns()
                ident = int.from_bytes(wire[:2], 'big')
                require(ident not in seen, f'duplicate reply {ident}')
                require(ident >= base, f'late reply {ident} in round starting at {base}')
                require(ident < base + width, f'unexpected reply {ident}')
                require(client is clients[ident % len(clients)], f'wrong client for {ident}')
                require(wire == wires[ident][1], f'wrong DNS bytes for {ident}')
                seen.add(ident)
                pending -= 1
                if width == 1:
                    latency.append(now - sent)
        if width != 8192 and time.monotonic_ns() - sent >= 100_000_000:
            slow += 1
    elapsed = time.monotonic_ns() - start
    cpu = time.clock_gettime_ns(clock) - cpu
    require(not poll.poll(0), 'extra replies')
    row = dict(offered=rounds * width, matched=len(seen), elapsed_ns=elapsed, cpu_ns=cpu, slow=slow)
    if latency:
        latency.sort()
        row['p99_ns'] = latency[(len(latency) * 99 - 1) // 100]
    return row


def snapshot(proc, path):
    proc.send_signal(signal.SIGUSR1)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        lines = path.read_text().splitlines()
        if len(lines) >= 209:
            require(lines[0] == 'transport_counters version=1', 'unexpected daemon diagnostics')
            return {line.split()[1].split('=')[1]: int(line.split()[2].split('=')[1])
                    for line in lines[1:209] if line.startswith('transport=Udp ')}
        time.sleep(0.005)
    raise TimeoutError('missing transport counters')


def timed(binary, folder, wires, cpu):
    with ExitStack() as stack:
        peer = stack.enter_context(channel())
        authority, resolver = folder / 'authority.json', folder / 'resolver.json'
        authority.write_text(json.dumps(dict(generation=1, zones=zones()[:1])))
        resolver.write_text(json.dumps(dict(views=[dict(clients='127.0.0.0/8', default=target(peer))])))
        log = folder / 'stderr'
        command = ['taskset', '-c', str(cpu), binary, '--admin-listen', '127.0.0.1:0',
                   '--dns-listen', '127.0.0.1:0', '--authority-config', authority, '--resolver-config', resolver]
        stderr = stack.enter_context(log.open('xb'))
        proc = stack.enter_context(subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr, cwd=folder))
        try:
            address = read_ready(proc)
            clients = [stack.enter_context(channel(f'127.0.0.{i+2}')) for i in range(64)]
            for client in clients:
                client.connect(address)
                client.setblocking(False)
            endpoints = [address, *(s.getsockname() for s in clients)]
            before = drops(endpoints)
            first = 0
            samples = {}
            for name, (rounds, width) in PHASES.items():
                row = phase(proc.pid, clients, wires, first, rounds, width)
                first += row['offered']
                after = drops(endpoints)
                row.update(listener=after[0] - before[0], observer=sum(after[1:]) - sum(before[1:]))
                before = after
                samples[name] = row
            require(not select.select([peer, *clients], [], [], 0.02)[0], 'late reply or upstream work')
            stats = snapshot(proc, log)
            peak = usage(proc.pid)['peak_kib']
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        require(proc.returncode == 0, 'daemon exit failed')
        return dict(samples=samples, udp={k: v for k, v in stats.items() if v}, peak_kib=peak)


def trial(source, actor, wires, cpu, control=False):
    mode = actor.removesuffix('-double')
    binary = source / ('stock' if actor == 'stock' else 'experiment')
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ):
        folder = Path(work)
        path = folder / 'receiver'
        if actor != 'stock':
            os.environ.update(Q042_BURST=mode, Q042_RECORD=str(path))
            if actor.endswith('-double'):
                os.environ['Q042_DOUBLE'] = '1'
        if control:
            data = ingress_cases(binary, folder)
            start = 3
            result = {}
            for name, scenario in zip(NATIVE, data['scenarios'], strict=True):
                require(scenario['scenario'] == name, 'wrong control schedule')
                row, start = reduce_phase(name, scenario, start)
                result[name] = row[:3]
        else:
            result = timed(binary, folder, wires, cpu)
        if actor != 'stock':
            actual, queue, reads, reused, sends, probes, hits = path.read_text().split()
            require(actual == mode and int(queue) == (425984 if actor.endswith('-double') else 212992),
                    'receiver mode or queue mismatch')
            if not control:
                result.update(reads=int(reads), reused=int(reused), sends=int(sends),
                              probes=int(probes), hits=int(hits))
        return result


def lifecycle(source):
    with tempfile.TemporaryDirectory() as work, patch.dict(os.environ):
        os.environ['Q042_BURST'] = 'unsupported'
        failed = subprocess.run([source / 'experiment', '--admin-listen', '127.0.0.1:0',
                                 '--dns-listen', '127.0.0.1:54058'], cwd=work, timeout=5, capture_output=True)
        require(failed.returncode != 0 and b'unknown burst mode' in failed.stderr, 'invalid mode accepted')
        for mode in (*MODES, 'stock'):
            os.environ['Q042_BURST'] = mode
            binary = source / ('stock' if mode == 'stock' else 'experiment')
            with channel() as peer, channel() as client, process(mode, binary, work, peer, None) as (_, address):
                client.connect(address)
                prime(peer, client, 'warm', 1)
                if mode != 'stock':
                    client.send(query(2, NAMES['negative'], 1, 0x100))
                    peer.recvfrom(4096)
    return dict(invalid_exit=failed.returncode, held_shutdown=MODES, restart='stock')


def sources():
    files = [Path(__file__), HERE / 'diagnostic.py', HERE / 'schedule.py', HERE / 'report.py',
             ROOT / 'tools/perf/socket_trial.py', ROOT / 'tools/reference/replay_authority.py']
    return {str(path.relative_to(ROOT)): sha(path) for path in files}


def capture(source, output, pilot):
    require_loopback()
    require(not {'Q042_BURST', 'Q042_RECORD', 'Q042_DOUBLE'}.intersection(os.environ), 'preselected mode')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992', 'unexpected default queue')
    build = json.loads((source / 'burst.json').read_text())
    require(build == receipt(source, build['commit']) and build['sources'][MODULE]
            == sha(HERE / 'burst.rs'), 'build changed')
    sender, server = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    wires = packets()
    output.mkdir()
    record = dict(case='S15-IO-001', target_credit=0, build=build, pilot=pilot, cpus=[sender, server],
                  pressure_start=Path('/proc/pressure/cpu').read_text().splitlines()[0],
                  host=record_environment.host_environment(), sources=sources(), lifecycle=lifecycle(source),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  workload=hashlib.sha256(b''.join(q + a for q, a in wires)).hexdigest(),
                  controls={}, runs=[])
    for actor in ACTORS:
        record['controls'][actor] = trial(source, actor, wires, server, control=True)
    print('All ingress controls passed', flush=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, actor in schedule():
            if pilot and pair:
                break
            row = dict(pair=pair, actor=actor, **trial(source, actor, wires, server))
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
            if actor == ACTORS[0] or pilot:
                print(pair, actor, row['udp'], flush=True)
    require(build == receipt(source, build['commit']) and record['sources'] == sources(),
            'build or workload changed')
    record['pressure_end'] = Path('/proc/pressure/cpu').read_text().splitlines()[0]
    (output / 'capture.json').write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    capture(args.source.resolve(), args.output, args.pilot)
