"""S15-IO-001. Compare first-poll dispatch with and without payload reuse."""

import argparse
import json
import os
from pathlib import Path
import subprocess

import burst_trial
from first_poll_build import ACTORS, BUILD, DISPATCH, HERE, REVISION, sha
from idle_report import expectations, paired, validate
from idle_trial import control, require, require_loopback, run, traffic
from reuse_trial import NATIVE, PAIRS


def schedule(series):
    for pair in range(PAIRS):
        order = ACTORS if (pair // 2 + series) % 2 == 0 else (
            'copy-pool', 'first-pool', 'stock', 'first')
        for actor in reversed(order) if (pair + series) % 2 else order:
            yield pair, actor


def drivers():
    return {p: sha(HERE / p) for p in ('first_poll_trial.py', 'idle_trial.py', 'reuse_trim.py')}


def summarize(record):
    build = record['build']
    require(build['commit'] == REVISION and build['command'] == BUILD
            and build['patcher'] == sha(HERE / 'first_poll_build.py')
            and tuple(build['actors']) == ACTORS
            and len({a['binary'] for a in build['actors'].values()}) == len(ACTORS)
            and all(build['actors'][a]['inputs'][DISPATCH] == sha(HERE / 'first_poll.rs')
                    for a in ACTORS[2:]), 'first poll build differs')
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['rustc'].startswith('rustc 1.99.1 ')
            and record['workload'] == traffic()[1] and record['drivers'] == drivers(), 'experiment changed')
    counts = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(ACTORS, counts), 'ingress control failed')
    groups = {a: [] for a in ACTORS}
    for row, expected in zip(record['runs'], schedule(record['series']), strict=True):
        require((row['pair'], row['actor']) == expected, 'wrong block order')
        validate(row)
        groups[row['actor']].append(row)
    return {a: {b: paired(groups[b], groups[a]) for b in ACTORS[:index]}
            for index, a in enumerate(ACTORS) if index}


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
    build = json.loads((source / 'first.json').read_bytes())

    def verify():
        for actor in ACTORS:
            require(sha(source / actor) == build['actors'][actor]['binary'], 'executable changed')

    verify()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  libc=os.confstr('CS_GNU_LIBC_VERSION'), cpus=[sender, server],
                  host=burst_trial.record_environment.host_environment(),
                  drivers=drivers(), workload=workload,
                  controls={a: control(a, source / a) for a in ACTORS}, runs=[])
    print('All four controls passed', flush=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, actor in schedule(series):
            pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
            row = dict(pair=pair, actor=actor, pressure=pressure, **run(source / actor, wires, server))
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
            if len(record['runs']) % len(ACTORS) == 0:
                print('Finished block', pair, flush=True)
    verify()
    summarize(record)
    (output / 'capture.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.series)
