#!/usr/bin/env python3
"""S03-UDP-BATCH-007. Compare bounded polling, blocking receipt and copy."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import time

from unittest.mock import patch

import udp_waitone_trial as previous
import udp_queue_trial as queue
from udp_queue_trial import affinity, concurrent, trial, require, validate_sample

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-poll'
BINARY = WORK/'udp-reply-trial'
PATCH = SCRIPT.with_name('udp_poll.patch')


def schedule(repetition):
    for policy in previous.schedule(repetition):
        yield {'copy': 'copy', 'reuse': 'waitone', 'waitone': 'poll'}[policy]


def sources():
    paths = (PATCH, SCRIPT, SCRIPT.with_name('build_udp_poll.sh'), SCRIPT.with_name('udp_poll.rs'))
    return {**previous.sources(), **{str(p.relative_to(trial.ROOT)): trial.digest(p) for p in paths}}


def check_modules():
    require(trial.digest(WORK/'adapter/src/waitone.rs') ==
            '1791e2490a9297b0a450f1f3e821d720ebcc75d598eaf40e847fd3da33a3252d'
            and trial.digest(WORK/'adapter/src/poll.rs') == trial.digest(SCRIPT.with_name('udp_poll.rs')),
            'receiver source changed')


def collect(repetition, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != parent and socket.if_nameindex() == [(1, 'lo')], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    trial.controls()
    check_modules()
    require(not trial.command('git', 'status', '--porcelain', '--untracked-files=all'), 'clean source required')
    require(sorted(os.sched_getaffinity(0)) == [0, 1, 2], 'pin CPUs 0,1,2')
    sender, adapter, receiver = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    os.environ['S03_ADAPTER_CPU'] = str(adapter)
    record = dict(case='S03-UDP-BATCH-007', repetition=repetition, rule=trial.RULE,
                  commit=trial.command('git', 'rev-parse', 'HEAD'), sources=sources(),
                  binary=trial.digest(BINARY), adapter_main=trial.digest(WORK/'adapter/src/main.rs'),
                  compiler=trial.command('rustc', '+1.99.1', '-Vv'), flags=trial.FLAGS,
                  kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                  cpus=[sender, adapter, receiver], namespace=namespace, parent_namespace=parent,
                  load=list(os.getloadavg()), samples=[])
    with patch.object(affinity, 'SCRIPT', SCRIPT), (WORK/f'run-{repetition}.json').open('x') as stream:
        for index, variant in enumerate(schedule(repetition)):
            os.environ['S03_RX'] = 'fixed' if variant == 'copy' else variant
            before = affinity.udp_stats()
            start, pressure = time.monotonic_ns(), concurrent.cpu_pressure()
            row, drops = concurrent.sample(trial.MODES[0 if variant == 'copy' else 1], receiver)
            row.update(sequence=index, queue='default', policy=variant, drops=drops,
                       some_us=concurrent.cpu_pressure()-pressure, elapsed_us=(time.monotonic_ns()-start)//1000,
                       deltas={k: v-before[k] for k, v in affinity.udp_stats().items()})
            validate_sample(row)
            require(row['counters']['queue'] == queue.QUEUES['default'], 'unexpected listener queue')
            record['samples'].append(row)
            stream.seek(0)
            json.dump(record, stream, separators=(',', ':'))
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(index, variant, flush=True)
    check_modules()
    require(record['sources'] == sources() and record['binary'] == trial.digest(BINARY)
            and record['adapter_main'] == trial.digest(WORK/'adapter/src/main.rs')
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
        sys.exit('usage: udp_poll_trial.py 0|1')
