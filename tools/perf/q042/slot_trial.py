"""Measure request-allocation reuse on the original mixed S15-IO-001 schedule."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from idle_trial import control, require, require_loopback, run, traffic
from slot_build import ACTORS, HERE, sha, verify_slot
from turn_alloc import PHASES, observe
import turn_trial as turn


def schedule(series):
    for pair, profile, name in turn.schedule(series):
        if profile == 'mixed':
            yield pair, ACTORS[turn.ACTORS.index(name)]


def drivers():
    return {**turn.drivers(), 'slot_trial.py': sha(Path(__file__)), 'turn_alloc.py': sha(HERE / 'turn_alloc.py')}


def summarize(record):
    verify_slot(record['build'])
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['rustc'].startswith('rustc 1.99.1 ')
            and record['drivers'] == drivers() and record['cpus'] == [2, 3]
            and record['workload'] == traffic()[1], 'experiment changed')
    counts = {name: list(map(sum, zip(*turn.expectations(name)))) for name in turn.NATIVE}
    require(record['controls'] == dict.fromkeys(ACTORS, counts), 'ingress control failed')
    require(record['held'] == dict.fromkeys(ACTORS, dict(warm=1024, released=16)), 'held work differs')
    groups = {a: [] for a in ACTORS}
    for row, expected in zip(record['runs'], schedule(record['series']), strict=True):
        require((row['pair'], row['actor']) == expected, 'wrong block order')
        turn.validate(row)
        groups[row['actor']].append(row)
    return {a: {b: turn.paired(groups[b], groups[a]) for b in ACTORS[:i]}
            for i, a in enumerate(ACTORS) if i}


def capture(source, output, mode):
    require_loopback()
    require(not any(k.startswith(('MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD', 'MEMUSAGE_'))
                    for k in os.environ), 'preselected allocator configuration')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'default queue changed')
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'slot.json').read_bytes())
    verify_slot(build)
    output.mkdir()
    packets, identity = traffic()

    def verify():
        for actor in ACTORS:
            require(sha(source / actor) == build['actors'][actor]['binary'], 'executable changed')

    verify()
    record = dict(case='S15-IO-001', target_credit=0, build=build,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  libc=os.confstr('CS_GNU_LIBC_VERSION'), cpus=[2, 3],
                  host=turn.record_environment.host_environment(), drivers=drivers(), workload=identity,
                  runs=[])
    if mode == 'allocations':
        order = [(a, p) for a in ACTORS for p in PHASES]
        record['observer'] = 'libmemusage.so'
        for i, sequence in enumerate((order, reversed(order))):
            for actor, profile in sequence:
                record['runs'].append(dict(series=i, actor=actor, profile=profile,
                                           **observe(source / actor, profile, packets)))
    else:
        series = int(mode)
        record.update(series=series, held={a: turn.held_and_ready(a, source / a) for a in ACTORS},
                      controls={a: control(a, source / a) for a in ACTORS})
        print('All ingress controls passed', flush=True)
        with (output / 'runs.jsonl').open('x') as raw:
            for pair, actor in schedule(series):
                pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
                row = dict(pair=pair, actor=actor, pressure=pressure, **run(source / actor, packets, 3))
                raw.write(json.dumps(row) + '\n')
                raw.flush()
                record['runs'].append(row)
                if len(record['runs']) % len(ACTORS) == 0:
                    print('Finished block', pair, flush=True)
        (output / 'summary.json').write_text(json.dumps(summarize(record), separators=(',', ':')) + '\n')
    verify()
    (output / 'capture.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('mode', choices=('allocations', '0', '1'))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.mode)
