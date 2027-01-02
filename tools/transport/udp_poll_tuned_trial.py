#!/usr/bin/env python3
"""S03-UDP-BATCH-010. Check a 192-microsecond polling window against two copy queue sizes."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time

from unittest.mock import patch

import udp_poll_trial as polling
import udp_buffered_trial as previous
import udp_queue_trial as queue
from udp_queue_trial import affinity, concurrent, trial, require, validate_sample

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-poll-tuned-192'
BINARY = WORK/'udp-reply-trial'
PATCH = SCRIPT.with_name('udp_poll_queue.patch')


def schedule(repetition):
    for policy in previous.schedule(repetition):
        yield 'poll' if policy == 'waitone' else policy


def sources():
    paths = (PATCH, SCRIPT, SCRIPT.with_name('build_udp_poll_tuned.sh'),
             SCRIPT.with_name('udp_poll_tuned.rs'))
    return {**previous.sources(), **polling.sources(), **{str(p.relative_to(trial.ROOT)): trial.digest(p) for p in paths}}


def collect(repetition, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != parent and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    trial.controls()
    require(not trial.command('git', 'status', '--porcelain', '--untracked-files=all'), 'clean source required')
    require(sorted(os.sched_getaffinity(0)) == [0, 1, 2], 'pin CPUs 0,1,2')
    module = WORK/'adapter/src/waitone.rs'
    expected = 'c05b105c6ae1112456e923a0047c50cf25f77e9cca1ba9c129dfc5220151e416'
    poll_source = WORK/'adapter/src/poll.rs'
    require(trial.digest(poll_source) == trial.digest(SCRIPT.with_name('udp_poll_tuned.rs')), 'poll source changed')
    require(trial.digest(module) == expected, 'patched receive module changed')
    sender, adapter, receiver = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    os.environ['S03_ADAPTER_CPU'] = str(adapter)
    record = dict(case='S03-UDP-BATCH-010', repetition=repetition, rule=trial.RULE,
                  commit=trial.command('git', 'rev-parse', 'HEAD'), sources=sources(),
                  binary=trial.digest(BINARY), adapter_main=trial.digest(WORK/'adapter/src/main.rs'),
                  compiler=trial.command('rustc', '+1.99.1', '-Vv'), flags=trial.FLAGS,
                  kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                  cpus=[sender, adapter, receiver], namespace=namespace, parent_namespace=parent,
                  load=list(os.getloadavg()), samples=[])
    with patch.object(affinity, 'SCRIPT', SCRIPT), (WORK/f'run-{repetition}.json').open('x') as stream:
        for index, variant in enumerate(schedule(repetition)):
            os.environ['S03_RX'] = 'poll' if variant == 'poll' else 'fixed'
            name = 'default' if variant == 'copy' else 'double'
            os.environ['S03_QUEUE'] = name
            before = affinity.udp_stats()
            start, pressure = time.monotonic_ns(), concurrent.cpu_pressure()
            row, drops = concurrent.sample(trial.MODES[1 if variant == 'poll' else 0], receiver)
            row.update(sequence=index, queue=name, policy=variant, drops=drops,
                       some_us=concurrent.cpu_pressure()-pressure, elapsed_us=(time.monotonic_ns()-start)//1000,
                       deltas={k: v-before[k] for k, v in affinity.udp_stats().items()})
            validate_sample(row)
            require(row['counters']['queue'] == queue.QUEUES[name], 'unexpected listener queue')
            record['samples'].append(row)
            stream.seek(0)
            json.dump(record, stream, separators=(',', ':'))
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(index, variant, flush=True)
    require(record['sources'] == sources() and record['binary'] == trial.digest(BINARY)
            and record['adapter_main'] == trial.digest(WORK/'adapter/src/main.rs')
            and trial.digest(poll_source) == trial.digest(SCRIPT.with_name('udp_poll_tuned.rs'))
            and trial.digest(module) == expected
            and record['commit'] == trial.command('git', 'rev-parse', 'HEAD'), 'trial inputs changed')


if __name__ == '__main__':
    if sys.argv[1:] in trial.MODES[:2]:
        cpu = int(os.environ['S03_ADAPTER_CPU'])
        os.sched_setaffinity(0, {cpu})
        require(os.sched_getaffinity(0) == {cpu}, 'adapter CPU differs')
        os.execv(BINARY, [str(BINARY), *sys.argv[1:]])
    if len(sys.argv) == 2 and sys.argv[1] in ('0', '1'):
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], os.readlink('/proc/self/ns/net')], check=True)
    elif len(sys.argv) == 3 and sys.argv[1] in ('0', '1'):
        collect(int(sys.argv[1]), sys.argv[2])
    else:
        sys.exit('usage: udp_poll_queue_trial.py 0|1')
