#!/usr/bin/env python3
"""Exercise idle wake-up, burst identity, malformed input and termination in isolation."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

from evaluate_udp_batch import ROOT, line, require


def exercise(kind, queue, expected_queue, *, grouped=False):
    binary = ROOT/f'.reference/udp-{kind}/udp-reply-trial'
    with ExitStack() as stack:
        adapter = stack.enter_context(subprocess.Popen(
            [binary, 'recvmmsg', 'grouped' if grouped else 'reuse'], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, S03_RX='poll' if grouped or kind in ('poll', 'poll-queue') else 'waitone', S03_QUEUE=queue)))
        try:
            host, port = line(adapter).rsplit(':', 1)
            require(host == '127.0.0.1', 'unexpected listener address')
            port = int(port)
            clients = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                       for _ in range(2)]
            for index, client in enumerate(clients):
                client.bind((f'127.0.0.{index+2}', 0))
            time.sleep(0.25)
            for packet in (bytes(11), bytes(2)+b'\x80'+bytes(9), bytes(4097), bytes(5000)):
                clients[0].sendto(packet, (host, port))
            require(not select.select(clients, [], [], 0.05)[0], 'malformed datagram answered')
            expected = {}
            for ident in range(32):
                client = clients[ident % 2]
                endpoint = (host if ident % 4 < 2 else '127.0.0.11', port)
                query = ident.to_bytes(2, 'big') + bytes(4094 if ident % 3 else 10)
                expected[ident] = client, endpoint, query[:2]+b'\x80\x05'+query[4:]
                client.sendto(query, endpoint)
            deadline = time.monotonic()+2
            while expected:
                ready = select.select(clients, [], [], max(0, deadline-time.monotonic()))[0]
                require(ready, 'missing burst response')
                for client in ready:
                    reply, source = client.recvfrom(8192)
                    require(expected.pop(int.from_bytes(reply[:2], 'big'), None) == (client, source, reply),
                            'wrong or duplicate response after idle')
            clients[0].sendto(b'S03-STOP', (host, port))
            counters = {k: int(v) for k, v in (part.split('=') for part in line(adapter).split())}
            out, err = adapter.communicate(timeout=2)
            require(adapter.returncode == 0 and not out and not err, 'unclean adapter exit')
            if grouped:
                require(counters['copied_bytes'] == 0 and 1 <= counters['max_send'] <= counters['max_batch']
                        and 1 <= counters['send_attempts'] <= 32, 'invalid grouped sends')
            else:
                require(counters['send_attempts'] == 32, 'expected individual sends')
            require(counters['timeouts'] > 0 and counters['singletons'] > 0 and
                    counters['replied'] == 32 and counters['received'] == 35 and
                    counters['rejected'] == 4 and 1 <= counters['max_batch'] <= 16 and
                    counters['queue'] == expected_queue, 'idle, truncation or receive bounds differ')
        finally:
            if adapter.poll() is None:
                adapter.kill()
                adapter.wait(timeout=2)


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if len(sys.argv) == 1:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        Path(__file__).resolve(), namespace], check=True)
    else:
        require(len(sys.argv) == 2 and namespace != sys.argv[1] and socket.if_nameindex() == [(1, 'lo')],
                'private loopback required')
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        exercise('waitone', 'default', 212992)
        exercise('buffered', 'double', 425984)
        exercise('poll', 'default', 212992)
        exercise('poll-queue', 'double', 425984)
        print('All four receivers resumed after idle, rejected four invalid frames and returned 32 exact replies.')
