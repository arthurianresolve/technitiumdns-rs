"""S15-IO-001. Ordinary UDP receives before and after a ready burst."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from unittest.mock import patch

import burst_trial
from idle_build import ACTORS, HERE, sha
from reuse_trim import THRESHOLD, faults
from reuse_trial import PAIRS, control, inputs, require, require_loopback, workloads


MODES = (*ACTORS, *(a + '-trim' for a in ACTORS))
PHASES = {**burst_trial.PHASES, 'after_idle': (4096, 1)}
IDLE_NS = 500_000_000


def schedule(series):
    # Reverse adjacent blocks. Balance the four builds within each allocator
    # group and swap which group goes first in the second series.
    for pair in range(PAIRS):
        order = ACTORS if (pair // 2 + series) % 2 == 0 else (
            'copy-pool', 'busy', 'stock', 'compact')
        groups = [order, tuple(a + '-trim' for a in order)]
        if (pair // 2 + series) % 2:
            groups.reverse()
        modes = groups[0] + groups[1]
        for mode in reversed(modes) if (pair + series) % 2 else modes:
            yield pair, mode


def traffic():
    old = workloads()
    with patch.object(burst_trial, 'PHASES', PHASES):
        extended = burst_trial.packets()
    require(extended[:len(old['mixed'])] == old['mixed'], 'original traffic changed')
    return extended, dict(previous=inputs(old),
                          extended=hashlib.sha256(b''.join(q + a for q, a in extended)).hexdigest())


def memory(pid):
    rows = Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines()
    values = {}
    for line in rows:
        key, _, fields = line.partition(':')
        if key in ('Rss', 'Anonymous'):
            value, unit = fields.split()
            require(unit == 'kB', 'unexpected memory units')
            values[key] = int(value)
    require(values['Rss'] >= values['Anonymous'] > 0, 'missing resident memory')
    return values


def run(binary, wires, server):
    original = burst_trial.phase
    snapshots = {}
    counts = {}
    names = iter(PHASES)
    idle = None

    def observed(pid, *args):
        nonlocal idle
        name = next(names)
        if name == 'warm':
            snapshots['ready'] = memory(pid)
        elif name == 'after_idle':
            start = time.monotonic_ns()
            time.sleep(IDLE_NS / 1e9)
            idle = time.monotonic_ns() - start
            snapshots['idle'] = memory(pid)
        before = faults(pid)
        row = original(pid, *args)
        counts[name] = [b - a for a, b in zip(before, faults(pid), strict=True)]
        if name in ('warm', 'recovery', 'after_idle'):
            snapshots[name] = memory(pid)
        return row

    with tempfile.TemporaryDirectory() as folder, patch.object(burst_trial, 'PHASES', PHASES), \
            patch.object(burst_trial, 'phase', observed):
        result = burst_trial.timed(binary, Path(folder), wires, server)
    return dict(**result, faults=counts, memory_kib=snapshots, idle_ns=idle)


def configuration(mode):
    return {'MALLOC_TRIM_THRESHOLD_': THRESHOLD} if mode.endswith('-trim') else {}


def capture(source, output, series):
    require_loopback()
    require(not any(k.startswith(('MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD')) for k in os.environ),
            'unexpected allocator setting')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'receive queue changed')
    sender, server = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    output.mkdir()
    wires, workload = traffic()
    build = json.loads((source / 'idle.json').read_bytes())

    def verify():
        for actor in ACTORS:
            require(sha(source / actor) == build['actors'][actor]['binary'], 'executable changed')

    verify()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  libc=os.confstr('CS_GNU_LIBC_VERSION'), cpus=[sender, server],
                  host=burst_trial.record_environment.host_environment(),
                  driver=sha(Path(__file__)), workload=workload,
                  allocator={a: configuration(a) for a in MODES}, controls={}, runs=[])
    for mode in MODES:
        with patch.dict(os.environ, configuration(mode)):
            record['controls'][mode] = control(mode, source / mode.removesuffix('-trim'))
    print('All eight controls passed', flush=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, mode in schedule(series):
            pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
            with patch.dict(os.environ, configuration(mode)):
                observed = run(source / mode.removesuffix('-trim'), wires, server)
            row = dict(pair=pair, actor=mode, pressure=pressure, **observed)
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
            if len(record['runs']) % len(MODES) == 0:
                print('Finished block', pair, flush=True)
    verify()
    require(record['driver'] == sha(Path(__file__)) and record['workload'] == traffic()[1],
            'driver or workload changed')
    (output / 'capture.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.series)
