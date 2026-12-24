#!/usr/bin/env python3
"""S03-UDP-BATCH-003. Interleave default and bounded listener queues."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time

import evaluate_udp_replies as trial
import udp_affinity_trial as affinity
import udp_concurrent_trial as concurrent
from evaluate_udp_batch import require
from verify_udp_batch import validate_sample

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-queue'
BINARY = WORK/'udp-reply-trial'
QUEUES = {'default': 212992, 'double': 425984}
PATCH = SCRIPT.with_name('udp_queue.patch')


def schedule(repetition):
    # Reverse the order of the two queues across half-blocks and replications.
    for start in range(0, len(trial.ORDER), len(trial.MODES)):
        names = list(QUEUES)
        if (start//len(trial.MODES) + repetition) % 2:
            names.reverse()
        for name in names:
            for index in trial.ORDER[start:start+len(trial.MODES)]:
                yield name, trial.MODES[index]


def sources():
    paths = (PATCH, SCRIPT, concurrent.SCRIPT, affinity.SCRIPT)
    return {**trial.sources(), **{str(p.relative_to(trial.ROOT)): trial.digest(p) for p in paths}}


def collect(repetition, output, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != parent and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    trial.controls()
    sender, adapter, receiver = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    # The original launcher hardcodes the original binary. Replace just the
    # subprocess entry point, keeping the sender, drain and observer intact.
    source_hashes = sources()
    launcher = affinity.SCRIPT
    affinity.SCRIPT = SCRIPT
    os.environ['S03_ADAPTER_CPU'] = str(adapter)
    record = dict(case='S03-UDP-BATCH-003', repetition=repetition, rule=trial.RULE,
                  commit=trial.command('git', 'rev-parse', 'HEAD'), sources=source_hashes,
                  binary=trial.digest(BINARY), adapter_main=trial.digest(WORK/'adapter/src/main.rs'),
                  compiler=trial.command('rustc', '+1.99.1', '-Vv'), flags=trial.FLAGS,
                  kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                  cpus=[sender, adapter, receiver], namespace=namespace, parent_namespace=parent,
                  load=list(os.getloadavg()), samples=[])
    with output.open('x') as stream:
        for sequence, (name, mode) in enumerate(schedule(repetition)):
            os.environ['S03_QUEUE'] = name
            before = affinity.udp_stats()
            start, pressure = time.monotonic_ns(), concurrent.cpu_pressure()
            row, drops = concurrent.sample(mode, receiver)
            row.update(sequence=sequence, queue=name, drops=drops, some_us=concurrent.cpu_pressure()-pressure,
                       elapsed_us=(time.monotonic_ns()-start)//1000,
                       deltas={k: v-before[k] for k, v in affinity.udp_stats().items()})
            validate_sample(row)
            require(row['counters']['queue'] == QUEUES[name], 'listener buffer differs')
            record['samples'].append(row)
            stream.seek(0)
            json.dump(record, stream, separators=(',', ':'))
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(sequence, name, mode[1], flush=True)
    affinity.SCRIPT = launcher
    require(source_hashes == sources(), 'trial sources changed')
    require(record['binary'] == trial.digest(BINARY) and record['commit'] == trial.command('git', 'rev-parse', 'HEAD'),
            'binary or commit changed')


if __name__ == '__main__':
    if sys.argv[1:] in trial.MODES:
        cpu = int(os.environ['S03_ADAPTER_CPU'])
        os.sched_setaffinity(0, {cpu})
        require(os.sched_getaffinity(0) == {cpu}, 'adapter CPU differs')
        os.execv(BINARY, [str(BINARY), *sys.argv[1:]])
    if len(sys.argv) == 2 and sys.argv[1] in ('0', '1'):
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], os.readlink('/proc/self/ns/net')], check=True)
    elif len(sys.argv) == 3 and sys.argv[1] in ('0', '1'):
        collect(int(sys.argv[1]), WORK/f'run-{sys.argv[1]}.json', sys.argv[2])
    else:
        sys.exit('usage: udp_queue_trial.py 0|1')
