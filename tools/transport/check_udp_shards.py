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
from udp_shards_trial import BINARY, COUNT, SocketDrops, affinity, original, trial


def burst(binary, queues):
    before = affinity.udp_stats()
    with ExitStack() as stack:
        adapter = stack.enter_context(subprocess.Popen(
            [binary, *trial.MODES[1]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, S03_RX='poll', S03_QUEUE='double')))
        try:
            host, port = line(adapter).rsplit(':', 1)
            require(host == '127.0.0.1', 'unexpected listener')
            port = int(port)
            clients = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                       for _ in range(128)]
            for index, client in enumerate(clients):
                client.bind((f'127.0.1.{index+1}', 0))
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
                key = i+1  # Same mixed sizes as the unpaced overload phase.
                query, reply = wire(key)
                index = i % len(clients)
                endpoint = (host if i % 2 else '127.0.0.11', port)
                expected[key] = index, endpoint, reply, time.monotonic_ns()
                require(clients[index].sendto(query, endpoint) == len(query), 'short send')
            queued = monitor(endpoints)
            adapter.send_signal(signal.SIGCONT)
            deadline = time.monotonic()+2
            while time.monotonic() < deadline:
                available = select.select(clients, [], [], max(0, deadline-time.monotonic()))[0]
                if not available:
                    break
                for client in available:
                    packet, source = client.recvfrom(8192)
                    observed.append((clients.index(client), source, packet, time.monotonic_ns()))
                    require(len(observed) <= len(expected), 'excess replies')
                if len(observed) + queued[0] == len(expected):
                    deadline = min(deadline, time.monotonic()+0.05)
            result = correlate(expected, observed)
            require(result['loss'] == queued[0] and result['correct'] + result['loss'] == len(expected)
                    and not result['duplicate'] and not result['stray'], 'burst reply identity or loss differs')
            require(queued == monitor(endpoints) and not any(queued[1:]), 'client drops or late loss')
            clients[0].sendto(b'S03-STOP', (host, port))
            counts = dict(part.split('=') for part in line(adapter).split())
            if queues > 1:
                received = [int(counts[f'rx{i}']) for i in range(queues)]
                require(min(received) > 0 and sum(received) == result['correct']+1,
                        'queue distribution or stop accounting differs')
            out, err = adapter.communicate(timeout=2)
            require(adapter.returncode == 0 and not out and not err and int(counts['queue']) == 425984
                    and int(counts['replied']) == result['correct'], 'adapter accounting differs')
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(timeout=2)
    delta = {key: value-before[key] for key, value in affinity.udp_stats().items()}
    require(delta.pop('RcvbufErrors') == delta.pop('InErrors') == result['loss']
            and not any(delta.values()), 'kernel drop accounting differs')
    return result['loss']


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if len(sys.argv) == 1:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        Path(__file__).resolve(), namespace], check=True)
    else:
        require(len(sys.argv) == 2 and namespace != sys.argv[1] and socket.if_nameindex() == [(1, 'lo')],
                'private loopback required')
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        exercise('shards', 'double', 425984)
        baseline = burst(original.BINARY, 1)
        candidate = burst(BINARY, COUNT)
        require(baseline > 0 and candidate == 0, 'expected single-queue overflow and complete sharded drain')
        print(f'8192 datagrams, listener losses {baseline} single and {candidate} sharded, zero client loss.')
