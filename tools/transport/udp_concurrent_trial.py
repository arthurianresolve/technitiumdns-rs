"""Drain UDP bursts on a third CPU and reconcile per-socket drops for S03-UDP-BATCH-002."""

import argparse
import copy
from contextlib import ExitStack
import json
import multiprocessing
import os
from pathlib import Path
import platform
import select
import socket
import subprocess
import sys
import time

import evaluate_udp_batch as driver
from evaluate_udp_batch import require
import evaluate_udp_replies as experiment
import udp_affinity_trial as affinity
from verify_udp_batch import integer

SCRIPT = Path(__file__).resolve()
PHASES = {'warm': [32], 'low': [1]*128, 'saturation': [256]*32, 'overload': [8192], 'recovery': [1]*32}


def cpu_pressure():
    line = next(s for s in Path('/proc/pressure/cpu').read_text().splitlines() if s.startswith('some '))
    return int(line.split('total=')[1])


def drain(clients, channel, cpu, batches, first):
    os.sched_setaffinity(0, {cpu})
    channel.send(sorted(os.sched_getaffinity(0)))
    observed = []
    bound = 2*sum(batches)

    def receive(client):
        packet, source = client.recvfrom(8192)
        now = time.monotonic_ns()
        require(len(observed) < bound, 'excessive response stream')
        observed.append((clients.index(client), source, packet, now))
        return int.from_bytes(packet[:2], 'big')

    for size in batches:
        missing = set(range(first, first+size))
        first += size
        deadline = time.monotonic()+5
        sending = True
        while sending or missing:
            readers = [*clients, channel] if sending else clients
            ready = select.select(readers, [], [], max(0, deadline-time.monotonic()))[0]
            if not ready:
                require(not sending, 'sender stalled')
                break
            for reader in ready:
                if reader is channel:
                    deadline = channel.recv() + driver.WINDOW
                    sending = False
                else:
                    missing.discard(receive(reader))
            if not sending and time.monotonic() >= deadline:
                break
        channel.send(time.monotonic_ns() if missing else observed[-1][-1])
    deadline = time.monotonic()+0.02
    while time.monotonic() < deadline:
        for client in select.select(clients, [], [], max(0, deadline-time.monotonic()))[0]:
            receive(client)
    channel.send(observed)


def concurrent_phase(clients, port, batches, ident, cpu):
    context = multiprocessing.get_context('fork')
    expected = {}
    with ExitStack() as stack:
        parent, child = (stack.enter_context(c) for c in context.Pipe())
        receiver = context.Process(target=drain, args=(clients, child, cpu, batches, ident))
        receiver.start()
        child.close()
        try:
            require(parent.poll(5) and parent.recv() == [cpu], 'receiver CPU differs')
            started = time.monotonic_ns()
            for size in batches:
                inputs = [(key, *driver.wire(key)) for key in range(ident, ident+size)]
                for key, query, reply in inputs:
                    index = key % len(clients)
                    endpoint = ('127.0.0.1' if key % 2 else '127.0.0.11', port)
                    expected[key] = index, endpoint, reply, time.monotonic_ns()
                    require(clients[index].sendto(query, endpoint) == len(query), 'short query send')
                ident += size
                parent.send(time.monotonic())
                require(parent.poll(5), 'receiver stalled during burst')
                final = parent.recv()
            require(parent.poll(5), 'receiver did not finish')
            observed = parent.recv()
            receiver.join(5)
            require(receiver.exitcode == 0, 'receiver failed')
        finally:
            if receiver.is_alive():
                receiver.kill()
                receiver.join()
            receiver.close()
    result = driver.correlate(expected, observed)
    require(not any(result[k] for k in ('bad', 'duplicate', 'stray')), 'reply identity/correlation failure')
    result.update(elapsed_us=(final-started)/1000, correct_per_s=result['correct']*1e9/(final-started))
    return result, ident


def drops(endpoints):
    rows = [line.split() for line in Path('/proc/net/udp').read_text().splitlines()[1:]]
    values = {}
    for row in rows:
        address, port = row[1].split(':')
        ip = socket.inet_ntoa(int(address, 16).to_bytes(4, sys.byteorder))
        values[ip, int(port, 16)] = int(row[-1])
    require(len(rows) == len(values) == len(endpoints) and set(values) == set(endpoints), 'UDP socket set differs')
    return [values[key] for key in endpoints]


def sample(mode, cpu):
    with ExitStack() as stack:
        adapter = stack.enter_context(subprocess.Popen([affinity.SCRIPT, *mode], stdout=subprocess.PIPE,
                                                       stderr=subprocess.PIPE))
        try:
            host, port = driver.line(adapter).rsplit(':', 1)
            port = int(port)
            require(host == '127.0.0.1' and 1024 <= port <= 65535, 'unexpected adapter endpoint')
            clients = []
            for i in range(9):
                client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
                client.bind((f'127.0.0.{i+2}', 0))
                clients.append(client)
            endpoints = [('0.0.0.0', port), *(c.getsockname() for c in clients)]
            for packet in (b'x', b'\0\0\x80'+bytes(9), bytes(5000)):
                clients[0].sendto(packet, (host, port))
            require(not select.select(clients, [], [], driver.WINDOW)[0], 'malformed frame answered')
            profiles, losses = {}, {}
            ident = 1
            previous = drops(endpoints)
            require(previous == [0]*10, 'unexpected initial socket drops')
            for name, batches in PHASES.items():
                if name in ('saturation', 'overload'):
                    profiles[name], ident = concurrent_phase(clients, port, batches, ident, cpu)
                else:
                    profiles[name], ident = driver.phase(clients, port, batches, ident)
                current = drops(endpoints)
                losses[name] = [end-start for start, end in zip(previous, current, strict=True)]
                previous = current
                if name == 'warm':
                    before, _ = driver.process_sample(adapter.pid)
            after, peak = driver.process_sample(adapter.pid)
            clients[0].sendto(b'S03-STOP', (host, port))
            counters = dict(part.split('=') for part in driver.line(adapter).split())
            out, err = adapter.communicate(timeout=5)
            require(adapter.returncode == 0 and not out and not err, 'adapter did not exit cleanly')
            return dict(variant=mode, warm=profiles.pop('warm'), profiles=profiles,
                        counters={k: int(v) for k, v in counters.items()}, cpu_ticks=after-before,
                        clock_ticks_per_s=os.sysconf('SC_CLK_TCK'), peak_rss_kib=peak, native_exit=adapter.returncode,
                        effective_receive_buffer=clients[0].getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)), losses
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(5)


def verify(report):
    require(set(report) == {'driver_sha256', 'receiver_cpu', 'adapter_run', 'socket_drops', 'host_pressure'}
            and report['driver_sha256'] == experiment.digest(SCRIPT), 'concurrent driver differs')
    run = report['adapter_run']
    require(integer(report['receiver_cpu']) and report['receiver_cpu'] not in
            (run['driver_cpu'], run['adapter_cpu']), 'receiver CPU overlaps')
    summary = affinity.validate(run)
    for row, losses, pressure in zip(run['trial']['samples'], report['socket_drops'],
                                     report['host_pressure'], strict=True):
        require(set(pressure) == {'elapsed_us', 'some_us'} and integer(pressure['elapsed_us'], 1)
                and integer(pressure['some_us']), 'missing host pressure sample')
        require(set(losses) == set(PHASES), 'phase drop counts missing')
        for name, deltas in losses.items():
            phase = row['warm'] if name == 'warm' else row['profiles'][name]
            require(len(deltas) == 10 and all(integer(n) for n in deltas) and
                    sum(deltas) == phase['loss'], 'socket drops differ from client observations')
        require(sum(d[0] for d in losses.values()) + row['counters']['replied'] ==
                sum(sum(b) for b in PHASES.values()), 'listener drop attribution differs')
    return summary


def describe(report):
    summary = verify(report)
    modes = {}
    rows = report['adapter_run']['trial']['samples']
    for mode, metrics in summary['modes'].items():
        observations = [d for row, d in zip(rows, report['socket_drops'], strict=True)
                        if row['variant'][1] == mode]
        losses = {name: dict(listener=sum(d[name][0] for d in observations),
                             clients=sum(sum(d[name][1:]) for d in observations))
                  for name in ('saturation', 'overload')}
        modes[mode] = dict(drops=losses, median_replies_s=metrics['median_replies_s'])
        if 'pairs' in metrics:
            ratios = [p['throughput'] for p in metrics['pairs']]
            modes[mode].update(throughput_range=[min(ratios), max(ratios)],
                               paired_medians=metrics['paired_medians'],
                               worst_loss_delta=metrics['worst_loss_delta'],
                               adapter_margin_met=metrics['adapter_margin_met'])
    return modes


def controls(report):
    def misattribute(record):
        for sample in record['socket_drops']:
            for deltas in sample.values():
                if sum(deltas):
                    source = next(i for i, count in enumerate(deltas) if count)
                    deltas[source] -= 1
                    deltas[1 if source == 0 else 0] += 1
                    return
        record['socket_drops'][0]['saturation'][0] = 1

    for change in (misattribute, lambda r: r['socket_drops'].pop(),
                   lambda r: r['socket_drops'][0]['warm'].__setitem__(1, False),
                   lambda r: r['socket_drops'][0]['low'].pop(),
                   lambda r: r.update(receiver_cpu=r['adapter_run']['adapter_cpu'])):
        altered = copy.deepcopy(report)
        change(altered)
        try:
            verify(altered)
        except ValueError:
            continue
        raise ValueError('invalid per-socket evidence was credited')


def collect(output, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != parent and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    require(not experiment.command('git', 'status', '--porcelain', '--untracked-files=all'), 'dirty checkout')
    driver.controls()
    sender, adapter, receiver = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    os.environ['S03_ADAPTER_CPU'] = str(adapter)
    original = affinity.baseline()
    require(experiment.digest(experiment.BINARY) == original['binary_sha256'], 'adapter changed')
    record = dict(original, samples=[], complete=False, commit=experiment.command('git', 'rev-parse', 'HEAD'))
    record['environment'] = dict(kernel=os.uname().release, machine=os.uname().machine,
        python=platform.python_version(), affinity=[sender, adapter], load=list(os.getloadavg()),
        namespace=namespace, parent_namespace=parent, limitations='Concurrent receiver on a third CPU. '
        'Shared host with uncontrolled clock, power and other workload.')
    run = dict(launcher_sha256=experiment.digest(affinity.SCRIPT), driver_cpu=sender, adapter_cpu=adapter,
               trial=record, deltas=[])
    report = dict(driver_sha256=experiment.digest(SCRIPT), receiver_cpu=receiver, adapter_run=run,
                  socket_drops=[], host_pressure=[])
    with output.open('x') as stream:
        for i, index in enumerate(experiment.ORDER):
            before = affinity.udp_stats()
            started, pressure = time.monotonic_ns(), cpu_pressure()
            result, losses = sample(experiment.MODES[index], receiver)
            report['host_pressure'].append(dict(some_us=cpu_pressure()-pressure,
                                                elapsed_us=(time.monotonic_ns()-started)//1000))
            run['deltas'].append({k: v-before[k] for k, v in affinity.udp_stats().items()})
            record['samples'].append(dict(sequence=i, **result))
            report['socket_drops'].append(losses)
            if i == len(experiment.ORDER)-1:
                require(experiment.digest(experiment.BINARY) == original['binary_sha256'] and
                        record['commit'] == experiment.command('git', 'rev-parse', 'HEAD'), 'trial inputs changed')
                record['complete'] = True
            stream.seek(0)
            json.dump(report, stream, indent=2)
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(i, result['variant'], flush=True)
    verify(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--collect', action='store_true')
    parser.add_argument('--parent-namespace')
    args = parser.parse_args()
    if args.parent_namespace:
        collect(args.report, args.parent_namespace)
    elif args.collect:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        str(SCRIPT), str(args.report.resolve()), '--parent-namespace',
                        os.readlink('/proc/self/ns/net')], check=True)
    else:
        record = json.loads(args.report.read_bytes())
        result = describe(record)
        controls(record)
        print(json.dumps(result, indent=2))
