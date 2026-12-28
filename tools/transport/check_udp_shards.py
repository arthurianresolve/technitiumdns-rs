"""Reproduce listener overflow with the receiver paused for a fixed loopback burst."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

from check_udp_waitone import exercise
from evaluate_udp_batch import correlate, line, require, wire
import udp_compact_trial as compact
from udp_shards_observer import PORTS
from udp_shards_trial import BINARY, COUNT, SocketDrops, affinity, original, trial


def sent():
    keys, values = (line.split()[1:] for line in Path('/proc/net/snmp').read_text().splitlines()
                    if line.startswith('Udp:'))
    return int(values[keys.index('OutDatagrams')])


def burst(binary, queues, ports, *, grouped=False, padded=False):
    """Stall both drains in sequence, attributing loss at each bounded queue."""
    before = affinity.udp_stats()
    with ExitStack() as stack:
        adapter = stack.enter_context(subprocess.Popen(
            [binary, *trial.MODES[4 if grouped else 1]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, S03_RX='poll', S03_QUEUE='double')))
        try:
            host, port = line(adapter).rsplit(':', 1)
            require(host == '127.0.0.1', 'unexpected listener')
            port = int(port)
            clients = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                       for _ in range(9*ports)]
            for index, client in enumerate(clients):
                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 212992)
                require(client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 425984, 'client queue differs')
                client.bind((f'127.0.0.{index%9+2}', 0))
            endpoints = [('0.0.0.0', port), *(c.getsockname() for c in clients)]
            monitor = SocketDrops(queues)
            require(not any(monitor(endpoints)), 'unexpected initial drops')
            expected, observed = {}, []
            adapter.send_signal(signal.SIGSTOP)
            deadline = time.monotonic()+2
            while True:
                pid, status = os.waitpid(adapter.pid, os.WUNTRACED | os.WNOHANG)
                if pid:
                    require(os.WIFSTOPPED(status), 'receiver exited before burst')
                    break
                require(time.monotonic() < deadline, 'receiver did not stop')
                time.sleep(0.001)
            for i in range(8192):
                key = i+1
                query, reply = wire(key)
                if padded and key % 2 == 0:
                    # Preserve ID, client and destination. Use the odd query's
                    # EDNS padding for both halves of the workload.
                    request, response = wire(key-1)
                    query, reply = query[:2]+request[2:], reply[:2]+response[2:]
                if padded:
                    require(len(query) == len(reply) == 1232, 'padded query or reply size differs')
                index = key % len(clients)
                endpoint = (host if key % 2 else '127.0.0.11', port)
                expected[key] = index, endpoint, reply, time.monotonic_ns()
                require(clients[index].sendto(query, endpoint) == len(query), 'short send')
            queued = monitor(endpoints)
            # Let the adapter finish sending before draining any client. Waiting
            # for the namespace counter also avoids a stop overtaking other queues.
            replies = len(expected)-queued[0]
            target = sent()+replies
            adapter.send_signal(signal.SIGCONT)
            deadline = time.monotonic()+3
            while sent() < target:
                require(time.monotonic() < deadline, 'adapter did not drain the burst')
                time.sleep(0.001)
            losses = monitor(endpoints)
            require(losses[0] == queued[0] and not any(queued[1:]), 'unexpected listener or early client loss')
            deadline = time.monotonic()+2
            while time.monotonic() < deadline:
                available = select.select(clients, [], [], max(0, deadline-time.monotonic()))[0]
                if not available:
                    break
                for client in available:
                    packet, source = client.recvfrom(8192)
                    observed.append((clients.index(client), source, packet, time.monotonic_ns()))
                    require(len(observed) <= len(expected), 'excess replies')
                if len(observed) + sum(losses) == len(expected):
                    deadline = min(deadline, time.monotonic()+0.05)
            result = correlate(expected, observed)
            require(result['loss'] == sum(losses) and result['correct'] + result['loss'] == len(expected)
                    and not result['duplicate'] and not result['stray'], 'burst reply identity or loss differs')
            require(losses == monitor(endpoints), 'late loss')
            clients[0].sendto(b'S03-STOP', (host, port))
            counts = dict(part.split('=') for part in line(adapter).split())
            if queues > 1:
                received = [int(counts[f'rx{i}']) for i in range(queues)]
                require(min(received) > 0 and sum(received) == replies+1,
                        'queue distribution or stop accounting differs')
            if grouped:
                require(int(counts['copied_bytes']) == 0 and 1 < int(counts['max_send']) <= 16
                        and int(counts['send_attempts']) < replies, 'expected in-place grouped replies')
            out, err = adapter.communicate(timeout=2)
            require(adapter.returncode == 0 and not out and not err and int(counts['queue']) == 425984
                    and int(counts['replied']) == replies, 'adapter accounting differs')
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(timeout=2)
    delta = {key: value-before[key] for key, value in affinity.udp_stats().items()}
    require(delta.pop('RcvbufErrors') == delta.pop('InErrors') == result['loss']
            and not any(delta.values()), 'kernel drop accounting differs')
    return losses[0], sum(losses[1:])


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if sys.argv[1:] in ([], ['--compact']):
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        Path(__file__).resolve(), namespace, *sys.argv[1:]], check=True)
    else:
        require(sys.argv[2:] in ([], ['--compact']) and namespace != sys.argv[1]
                and socket.if_nameindex() == [(1, 'lo')],
                'private loopback required')
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        exercise('shards', 'double', 425984)
        baseline = burst(original.BINARY, 1, 1)
        narrow = burst(BINARY, COUNT, 1)
        expanded = burst(BINARY, COUNT, PORTS)
        require(baseline[0] > 0 and baseline[1] == 0 and narrow[0] == 0 and narrow[1] > 0
                and expanded == (0, 0), 'listener overflow, observer overflow or recovery differs')
        print(f'8192 datagrams each. Listener and observer losses {baseline}, {narrow}, {expanded}.')

        if '--compact' not in sys.argv:
            sys.exit(0)
        exercise('compact', 'double', 425984, grouped=True)
        for ports in (1, PORTS):
            listener, client = burst(compact.BINARY, compact.COUNT, ports, grouped=True)
            require(listener == 0 and (client > 0 if ports == 1 else client == 0),
                    'compact listener or observer loss differs')
            print(f'Grouped replies with {9*ports} ports. Listener loss {listener}, client loss {client}.')
