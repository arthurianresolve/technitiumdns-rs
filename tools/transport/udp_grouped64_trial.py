#!/usr/bin/env python3
"""S03-UDP-BATCH-008. Hold either queue count or grouped processing constant."""

import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from unittest.mock import patch

import udp_compact_trial as compact
from check_udp_shards import burst, exercise
from udp_compact_trial import observer, require, shards, trial

SCRIPT = Path(__file__).resolve()
WORK = trial.ROOT/'.reference/udp-grouped64'
VARIANTS = {
    'shards': compact.VARIANTS['shards'],
    'compact': compact.VARIANTS['compact'],
    'grouped64': (WORK/'udp-reply-trial', shards.COUNT, trial.MODES[4]),
}


def schedule(repetition):
    for policy in compact.schedule(repetition):
        yield 'grouped64' if policy == 'double-copy' else policy


def sources():
    files = (SCRIPT.name, 'build_udp_grouped64.sh', 'check_udp_shards.py', 'check_udp_waitone.py')
    return {**compact.sources(), **{f'tools/transport/{p}': trial.digest(SCRIPT.with_name(p)) for p in files}}


def inputs():
    """Reject any generated-source difference other than the queue count."""
    pinned = compact.inputs()
    pinned['sources'] = sources()
    artifacts = pinned['artifacts']
    del artifacts[shards.original.WORK.name]
    baseline = artifacts[compact.WORK.name]
    candidate = {name: trial.digest(WORK/name) for name in baseline}
    for name in baseline.keys() - {'udp-reply-trial', 'adapter/src/shards.rs'}:
        require(candidate[name] == baseline[name], f'grouped adapters differ in {name}')
    path = 'adapter/src/shards.rs'
    old = (compact.WORK/path).read_bytes()
    new = (WORK/path).read_bytes()
    require(old != new and old.replace(b'COUNT: usize = 48;', b'COUNT: usize = 64;', 1) == new,
            'unexpected change in queue selection')
    artifacts[WORK.name] = candidate
    return pinned


def stalled(repetition):
    """Run six interleaved triples per size outside the timed schedules."""
    exercise('grouped64', 'double', 425984, grouped=True)
    for padded in (False, True):
        for index, policy in enumerate(schedule(repetition)):
            if index == 18:
                break
            binary, queues, mode = VARIANTS[policy]
            listener, client = burst(binary, queues, observer.PORTS, grouped=mode == trial.MODES[4], padded=padded)
            yield dict(policy=policy, padded=padded, listener=listener, client=client)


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
        # Keep the original driver, observer, five phases and loss accounting.
        with patch.object(compact, 'SCRIPT', SCRIPT), patch.object(compact, 'VARIANTS', VARIANTS):
            for index, policy in enumerate(schedule(repetition)):
                row = compact.sample(index, policy)
                record['samples'].append(row)
                print(index, policy, row['profiles']['overload']['loss'], flush=True)
        record['stalled'] = list(stalled(repetition))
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
        sys.exit('usage: udp_grouped64_trial.py 0|1')
    if len(sys.argv) == 2:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        SCRIPT, sys.argv[1], namespace], check=True)
    else:
        collect(int(sys.argv[1]), namespace, sys.argv[2])
