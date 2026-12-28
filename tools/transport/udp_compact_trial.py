#!/usr/bin/env python3
"""Compare grouped in-place replies with copy and the original sharded receiver."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time
from unittest.mock import patch

import udp_shards_observer as observer
import udp_shards_trial as shards
from udp_queue_trial import affinity, concurrent, require, trial, validate_sample

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-compact'
BINARY = WORK/'udp-reply-trial'
COUNT = 48
# Preserve both original control binaries and the seven-port overload observer.
VARIANTS = {
    'double-copy': (shards.original.BINARY, 1, trial.MODES[0]),
    'shards': (shards.BINARY, shards.COUNT, trial.MODES[1]),
    'compact': (BINARY, COUNT, trial.MODES[4]),
}


def schedule(repetition):
    for policy in shards.schedule(repetition):
        yield 'compact' if policy == 'poll' else policy


def sources():
    files = (SCRIPT.name, 'build_udp_compact.sh', 'udp_compact.patch', 'udp_compact.rs')
    return {**observer.sources(), **{f'tools/transport/{p}': trial.digest(SCRIPT.with_name(p)) for p in files}}


def inputs():
    pinned = shards.inputs()
    pinned['sources'] = sources()
    files = [*pinned['artifacts'][shards.WORK.name], 'adapter/src/compact.rs']
    artifacts = {name: trial.digest(WORK/name) for name in files}
    require(artifacts['adapter/src/compact.rs'] == trial.digest(SCRIPT.with_name('udp_compact.rs')),
            'rebuild the in-place adapter')
    pinned['artifacts'][WORK.name] = artifacts
    return pinned


def sample(index, policy):
    _, queues, mode = VARIANTS[policy]
    monitor = shards.SocketDrops(queues)
    before = affinity.udp_stats()
    start, pressure = time.monotonic_ns(), concurrent.cpu_pressure()
    with patch.object(affinity, 'SCRIPT', SCRIPT), patch.object(concurrent, 'drops', monitor), \
            patch.dict(os.environ, S03_QUEUE='double', S03_VARIANT=policy,
                       S03_RX='fixed' if policy == 'double-copy' else 'poll'):
        row, drops = observer.sample(mode, 2)
    row.update(sequence=index, policy=policy, queue='double', drops=drops, listeners=monitor.phases(),
               some_us=concurrent.cpu_pressure()-pressure, elapsed_us=(time.monotonic_ns()-start)//1000,
               deltas={k: v-before[k] for k, v in affinity.udp_stats().items()})
    validate_sample(row)
    return row


def collect(repetition, namespace, parent):
    require(namespace != parent and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    require(sorted(os.sched_getaffinity(0)) == [0, 1, 2], 'pin CPUs 0,1,2')
    trial.controls()
    pinned = inputs()
    record = dict(case='S03-UDP-BATCH-008', repetition=repetition, rule=trial.RULE, **pinned,
                  compiler=trial.command('rustc', '+1.99.1', '-Vv'), flags=trial.FLAGS,
                  kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                  cpus=[0, 1, 2], namespace=namespace, parent_namespace=parent, load=list(os.getloadavg()),
                  samples=[])
    os.sched_setaffinity(0, {0})
    with (WORK/f'run-{repetition}.json').open('x') as stream:
        for index, policy in enumerate(schedule(repetition)):
            row = sample(index, policy)
            record['samples'].append(row)
            print(index, policy, row['profiles']['overload']['loss'], flush=True)
        require(inputs() == pinned, 'inputs changed during trial')
        json.dump(record, stream, separators=(',', ':'))
        stream.write('\n')


if __name__ == '__main__':
    namespace = os.readlink('/proc/self/ns/net')
    if sys.argv[1:] in trial.MODES:
        os.sched_setaffinity(0, {1})
        binary, _, mode = VARIANTS[os.environ['S03_VARIANT']]
        require(sys.argv[1:] == mode, 'adapter mode differs')
        os.execv(binary, [str(binary), *mode])
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ('0', '1'):
        sys.exit('usage: udp_compact_trial.py 0|1')
    if len(sys.argv) == 2:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], namespace], check=True)
    else:
        collect(int(sys.argv[1]), namespace, sys.argv[2])
