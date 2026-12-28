#!/usr/bin/env python3
"""Repeat both BATCH-008 schedules with seven ports per client during overload."""

from contextlib import ExitStack
import os
from pathlib import Path
import socket
import subprocess
import sys
from unittest.mock import patch

import udp_shards_trial as capture
from udp_shards_trial import SocketDrops, concurrent, require, trial

SCRIPT = Path(__file__).resolve()
PORTS = 7
original_phase = concurrent.concurrent_phase
original_sample = concurrent.sample
original_sources = capture.sources


def sources():
    return {**original_sources(), str(SCRIPT.relative_to(trial.ROOT)): trial.digest(SCRIPT)}


def sample(mode, cpu):
    """Expand only the observer during the unpaced burst. Keep all socket losses."""
    extra = []

    def phase(clients, port, batches, ident, receiver):
        if batches != concurrent.PHASES['overload']:
            return original_phase(clients, port, batches, ident, receiver)
        with ExitStack() as stack:
            expanded = clients.copy()
            for _ in range(PORTS-1):
                for client in clients:
                    endpoint = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 212992)
                    require(endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == 425984,
                            'client receive buffer differs')
                    endpoint.bind((client.getsockname()[0], 0))
                    expanded.append(endpoint)
            endpoints = [('0.0.0.0', port), *(c.getsockname() for c in expanded)]
            monitor = SocketDrops(concurrent.drops.count)
            first = monitor(endpoints)
            result = original_phase(expanded, port, batches, ident, receiver)
            last = monitor(endpoints)
            extra.extend((b-a) for a, b in zip(first, last, strict=True))
            return result

    with patch.object(concurrent, 'concurrent_phase', phase):
        row, drops = original_sample(mode, cpu)
    require(len(extra) == 1+9*PORTS and extra[:10] == drops['overload'], 'primary socket accounting differs')
    row['overload_ports'] = extra[1:]
    drops['overload'] = [extra[0], *(sum(extra[i::9]) for i in range(1, 10))]
    return row, drops


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ('0', '1'):
        sys.exit('usage: udp_shards_observer.py 0|1')
    if len(sys.argv) == 2:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], namespace], check=True)
    else:
        require(namespace != sys.argv[2] and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        with patch.object(concurrent, 'sample', sample), patch.object(capture, 'sources', sources):
            capture.collect(int(sys.argv[1]), namespace, sys.argv[2])
