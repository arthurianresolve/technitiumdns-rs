"""S15-IO-001. Cross the UDP copy pool with a process-local glibc trim threshold."""

import argparse
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

import burst_trial
from reuse_build import ACTORS, HERE, sha
from reuse_report import compare, expectations, validate_accounting, verify_build
from reuse_trial import NATIVE, control, inputs, require, require_loopback, schedule, workloads


THRESHOLD = '2097152'
MODES = ('stock', 'copy-pool', 'stock-trim', 'copy-pool-trim')
ORDER = dict(zip(ACTORS, MODES, strict=True))


def plan(series):
    for pair, profile, actor in schedule(series):
        if profile == 'mixed':
            yield pair, ORDER[actor]


def faults(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return int(fields[7]), int(fields[9])  # minflt and majflt, fields 10 and 12


def run(root, mode, wires, server, check=False):
    binary = root / mode.removesuffix('-trim')
    env = {'MALLOC_TRIM_THRESHOLD_': THRESHOLD} if mode.endswith('-trim') else {}
    with patch.dict(os.environ, env):
        if check:
            return control(mode, binary)
        original = burst_trial.phase
        counts = []

        def observed(pid, *args):
            before = faults(pid)
            sample = original(pid, *args)
            counts.append([b - a for a, b in zip(before, faults(pid))])
            return sample

        with tempfile.TemporaryDirectory() as folder, patch.object(burst_trial, 'phase', observed):
            row = burst_trial.timed(binary, Path(folder), wires, server)
        row['faults'] = dict(zip(row['samples'], counts, strict=True))
        return row


def capture(root, output, series):
    require_loopback()
    require(not any(k.startswith(('MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD')) for k in os.environ),
            'preselected allocator configuration')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'unexpected default queue')
    build = json.loads((root / 'reuse.json').read_bytes())
    verify_build(build)
    sender, server = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    wires = workloads()
    output.mkdir()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build,
                  threshold=THRESHOLD, libc=os.confstr('CS_GNU_LIBC_VERSION'),
                  page_size=os.sysconf('SC_PAGE_SIZE'), cpus=[sender, server],
                  host=burst_trial.record_environment.host_environment(),
                  driver=sha(Path(__file__)), inputs=inputs(wires), controls={}, runs=[])
    for mode in MODES:
        actor = mode.removesuffix('-trim')
        require(sha(root / actor) == build['actors'][actor]['binary'], 'executable changed')
        record['controls'][mode] = run(root, mode, wires['mixed'], server, check=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, mode in plan(series):
            row = dict(pair=pair, actor=mode, **run(root, mode, wires['mixed'], server))
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
    for actor in ('stock', 'copy-pool'):
        require(sha(root / actor) == build['actors'][actor]['binary'], 'executable changed')
    summarize(record)
    (output / 'capture.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


def summarize(record):
    verify_build(record['build'])
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['threshold'] == THRESHOLD
            and record['inputs'] == inputs(workloads()) and record['driver'] == sha(HERE / 'reuse_trim.py'),
            'trim experiment identity differs')
    counts = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(MODES, counts), 'ingress control failed')
    groups = {mode: [] for mode in MODES}
    for row, expected in zip(record['runs'], plan(record['series']), strict=True):
        require((row['pair'], row['actor']) == expected, 'wrong trim block order')
        validate_accounting(row)
        require(row['faults'].keys() == row['samples'].keys() and all(
            len(pair) == 2 and all(type(n) is int and n >= 0 for n in pair)
            for pair in row['faults'].values()), 'invalid page fault counts')
        groups[row['actor']].append(row)
    return {mode: {base: compare(groups[base], groups[mode]) for base in MODES[:index]}
            for index, mode in enumerate(MODES) if index}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.series)
