#!/usr/bin/env python3
"""S03-UDP-BATCH-008 follow-up. Compare one and eight queues on private loopback."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time
from unittest.mock import patch

import udp_poll_queue_trial as original
from udp_queue_trial import affinity, concurrent, trial, require, validate_sample

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-shards'
BINARY = WORK/'udp-reply-trial'
COUNT = 8


def schedule(repetition):
    # Keep the original order, replacing only the default-buffer control.
    for policy in original.schedule(repetition):
        yield 'shards' if policy == 'copy' else policy


def sources():
    files = ('build_udp_shards.sh', 'udp_shards.patch', 'udp_shards.rs', SCRIPT.name,
             'udp_queue_trial.py', 'verify_udp_queue.py')
    return {**original.sources(), **{f'tools/transport/{p}': trial.digest(SCRIPT.with_name(p)) for p in files}}


def inputs():
    require(not trial.command('git', 'status', '--porcelain', '--untracked-files=all'), 'clean source required')
    files = ['udp-reply-trial', 'adapter/Cargo.toml', 'adapter/Cargo.lock',
             *[f'adapter/src/{name}.rs' for name in ('main', 'reply', 'poll', 'waitone')]]
    artifacts = {folder.name: {p: trial.digest(folder/p) for p in files}
                 for folder in (original.WORK, WORK)}
    artifacts[WORK.name]['adapter/src/shards.rs'] = trial.digest(WORK/'adapter/src/shards.rs')
    require(artifacts[WORK.name]['adapter/src/shards.rs'] == trial.digest(SCRIPT.with_name('udp_shards.rs')),
            'rebuild the sharded adapter')
    return dict(commit=trial.command('git', 'rev-parse', 'HEAD'), sources=sources(), artifacts=artifacts)


class SocketDrops:
    """Track listener sockets by inode even when all share a single endpoint."""

    def __init__(self, count):
        self.count = count
        self.identities = None
        self.history = []

    def __call__(self, endpoints):
        sockets = {key: {} for key in endpoints}
        for line in Path('/proc/net/udp').read_text().splitlines()[1:]:
            row = line.split()
            address, port = row[1].split(':')
            key = socket.inet_ntoa(int(address, 16).to_bytes(4, sys.byteorder)), int(port, 16)
            inode = int(row[9])
            require(key in sockets and inode > 0 and inode not in sockets[key], 'unexpected UDP socket')
            sockets[key][inode] = int(row[-1])
        identities = [sorted(sockets[key]) for key in endpoints]
        require([len(ids) for ids in identities] == [self.count] + [1]*(len(endpoints)-1),
                'missing or additional UDP sockets')
        if self.identities is None:
            self.identities = identities
        require(identities == self.identities, 'UDP socket replaced during trial')
        self.history.append([sockets[endpoints[0]][i] for i in identities[0]])
        return [sum(sockets[key].values()) for key in endpoints]

    def phases(self):
        return {phase: [b-a for a, b in zip(before, after, strict=True)]
                for phase, before, after in zip(concurrent.PHASES, self.history[:-1], self.history[1:], strict=True)}


def collect(repetition, namespace, parent):
    trial.controls()
    require(sorted(os.sched_getaffinity(0)) == [0, 1, 2], 'pin CPUs 0,1,2')
    pinned = inputs()
    record = dict(case='S03-UDP-BATCH-008', repetition=repetition, rule=trial.RULE, **pinned,
                  compiler=trial.command('rustc', '+1.99.1', '-Vv'), flags=trial.FLAGS,
                  kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                  cpus=[0, 1, 2], namespace=namespace, parent_namespace=parent, load=list(os.getloadavg()),
                  samples=[])
    os.sched_setaffinity(0, {0})
    os.environ['S03_QUEUE'] = 'double'
    with (WORK/f'run-{repetition}.json').open('x') as stream:
        for index, policy in enumerate(schedule(repetition)):
            os.environ['S03_RX'] = 'fixed' if policy == 'double-copy' else 'poll'
            os.environ['S03_VARIANT'] = policy
            monitor = SocketDrops(COUNT if policy == 'shards' else 1)
            before = affinity.udp_stats()
            start, pressure = time.monotonic_ns(), concurrent.cpu_pressure()
            with patch.object(affinity, 'SCRIPT', SCRIPT), patch.object(concurrent, 'drops', monitor):
                row, drops = concurrent.sample(trial.MODES[int(policy != 'double-copy')], 2)
            row.update(sequence=index, policy=policy, queue='double', drops=drops, listeners=monitor.phases(),
                       some_us=concurrent.cpu_pressure()-pressure, elapsed_us=(time.monotonic_ns()-start)//1000,
                       deltas={k: v-before[k] for k, v in affinity.udp_stats().items()})
            validate_sample(row)
            record['samples'].append(row)
            print(index, policy, row['profiles']['overload']['loss'], flush=True)
        require(inputs() == pinned, 'inputs changed during trial')
        json.dump(record, stream, separators=(',', ':'))
        stream.write('\n')


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if sys.argv[1:] in trial.MODES[:2]:
        os.sched_setaffinity(0, {1})
        binary = BINARY if os.environ['S03_VARIANT'] == 'shards' else original.BINARY
        os.execv(binary, [str(binary), *sys.argv[1:]])
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ('0', '1'):
        sys.exit('usage: udp_shards_trial.py 0|1')
    if len(sys.argv) == 2:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], namespace], check=True)
    else:
        require(namespace != sys.argv[2] and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        collect(int(sys.argv[1]), namespace, sys.argv[2])
