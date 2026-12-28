#!/usr/bin/env python3
"""Locate S03-UDP-BATCH-008 loss before either paused drain resumes."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from unittest.mock import patch

import check_udp_shards as check
import udp_grouped64_trial as grouped
from udp_shards_trial import SocketDrops, affinity, require, trial

SCRIPT = Path(__file__).resolve()
LIMIT = 425984
PORTS = grouped.observer.PORTS


def schedule():
    # Balance the order of the listener control, candidate and observer control.
    cases = [('compact', PORTS), ('grouped64', PORTS), ('grouped64', 1)]
    for i in range(6):
        offset = i % len(cases)
        yield from cases[offset:] + cases[:offset]


def queues():
    """Read kernel receive memory charges and drop counts, keyed by live inode."""
    rows = (line.split() for line in Path('/proc/net/udp').read_text().splitlines()[1:])
    return {int(r[9]): [int(r[4].split(':')[1], 16), int(r[-1])] for r in rows}


def calibrate():
    """Measure one queued datagram independently of the stalled burst."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, LIMIT//2)
        receiver.bind(('127.0.0.1', 0))
        require(receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == LIMIT, 'receive limit differs')
        query, _ = check.wire(1)
        require(len(query) == sender.sendto(query, receiver.getsockname()) == 1232, 'calibration send differs')
        inode = os.fstat(receiver.fileno()).st_ino
        charge, drops = queues()[inode]
        require(charge > 0 and not drops and receiver.recv(8192) == query, 'calibration failed')
        return charge


class Pressure(SocketDrops):
    """Reuse the original endpoint and inode checks at all four burst barriers."""

    def __call__(self, endpoints):
        drops = super().__call__(endpoints)
        sockets = queues()
        listeners = [sockets[i] for i in self.identities[0]]
        clients = [sockets[i] for i, in self.identities[1:]]
        require(len(sockets) == len(listeners)+len(clients)
                and self.history[-1] == [d for _, d in listeners]
                and drops[1:] == [d for _, d in clients], 'socket snapshot changed')
        stats = affinity.udp_stats()
        stage = len(self.history)
        if stage == 1:
            self.initial = stats
        if stage in (1, 4):
            require(not any(b for b, _ in listeners+clients), 'receive queue not empty')
        elif stage == 2:
            require(not any(b for b, _ in clients), 'reply before receiver resumed')
            self.listeners = listeners
            self.stopped = {k: v-self.initial[k] for k, v in stats.items()}
        elif stage == 3:
            require(not any(b for b, _ in listeners), 'listener still queued')
            self.clients = clients
        return drops


def measure(policy, ports):
    binary, count, _ = grouped.VARIANTS[policy]
    monitor = Pressure(count)
    with patch.object(check, 'SocketDrops', return_value=monitor):
        listener, client = check.burst(binary, count, ports, grouped=True, padded=True)
    return dict(policy=policy, ports=ports, listeners=monitor.listeners, clients=monitor.clients,
                stopped=monitor.stopped, listener=listener, client=client)


def collect(parent):
    require(os.readlink('/proc/self/ns/net') != parent and socket.if_nameindex() == [(1, 'lo')],
            'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    pinned = grouped.inputs()
    record = dict(case='S03-UDP-BATCH-008', **pinned, collector=trial.digest(SCRIPT),
                  kernel=platform.release(), limit=LIMIT, charge=calibrate(),
                  bursts=[measure(*case) for case in schedule()])
    require(grouped.inputs() == pinned, 'inputs changed during trial')
    with (grouped.WORK/'pressure.json').open('x') as stream:
        json.dump(record, stream, separators=(',', ':'))
        stream.write('\n')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, os.readlink('/proc/self/ns/net')], check=True)
    else:
        collect(sys.argv[1])
