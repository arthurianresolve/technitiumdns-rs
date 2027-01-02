"""MI-074. Compare named daemon builds using the S15-IO-001 loopback diagnostic."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from statistics import median
import tempfile
from unittest.mock import patch

import turn_trial as trial
import idle_trial
import q042_builds as builds
from burst_trial import PAIRS, ingress_cases, reduce_phase, require, sha
from q042.schedule import REGULAR

ACTORS = tuple(builds.RECIPES)


def order(series, pair):
    # Rotate all positions and reverse consecutive blocks within each series.
    indices = (0, 1, 5, 2, 4, 3)
    start = pair // 2 + 3 * series
    actors = [ACTORS[(start + i) % len(ACTORS)] for i in indices]
    return actors[::-1] if (pair + series) % 2 else actors


def schedule(series):
    for pair in range(PAIRS):
        n = (pair + series) % len(trial.PROFILES)
        for profile in trial.PROFILES[n:] + trial.PROFILES[:n]:
            for actor in order(series, pair):
                yield pair, profile, actor


def verify_build(source, build):
    require(build['source'] == builds.runtime_inputs() and build['builder'] == sha(Path(builds.__file__))
            and build['rustc'].startswith('rustc 1.99.1 ') and build['cargo'].startswith('cargo 1.99.1 ')
            and build['incremental'] is False, 'build inputs changed')
    records = build['builds']
    require(tuple(records) == ACTORS and len({b['sha256'] for b in records.values()}) == len(ACTORS),
            'missing or repeated build')
    for actor, entry in records.items():
        binary = source / actor
        require(entry['command'] == builds.command(actor) and entry['sha256'] == sha(binary)
                and entry['size_bytes'] == binary.stat().st_size > 0, f'{actor} recipe or executable changed')


def memory(pid):
    fields = {}
    for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
        key, _, tail = line.partition(':')
        if key in ('Rss', 'Anonymous', 'AnonHugePages'):
            value, unit = tail.split()
            require(unit == 'kB', 'unexpected memory units')
            fields[key] = int(value)
    return fields


def validate(row):
    trial.validate(row)
    for point in row['memory_kib'].values():
        huge = point.get('AnonHugePages')
        require(type(huge) is int and 0 <= huge <= point['Anonymous'], 'invalid huge page observation')


def policy():
    root = Path('/sys/kernel/mm/transparent_hugepage')
    return {f: (root / f).read_text().strip() for f in ('enabled', 'defrag', 'hpage_pmd_size')}


def ingress(series, source):
    # Keep these short, single-CPU scenarios separate from the saturation screen.
    for pair in range(PAIRS):
        for actor in order(series, pair):
            with tempfile.TemporaryDirectory() as folder:
                yield dict(pair=pair, actor=actor, result=ingress_cases(source / actor, Path(folder)))


def ingress_summary(series, rows):
    groups = {a: {name: [] for name in REGULAR} for a in ACTORS}
    keys = ((i, actor) for i in range(PAIRS) for actor in order(series, i))
    for row, key in zip(rows, keys, strict=True):
        result = row['result']
        require((row['pair'], row['actor']) == key and result['resolver_workers'] == 160, 'wrong ingress run')
        start = 3
        for name, scenario in zip(trial.NATIVE, result['scenarios'], strict=True):
            require(scenario['scenario'] == name, 'wrong ingress order')
            metrics, start = reduce_phase(name, scenario, start)
            if name in REGULAR:
                groups[row['actor']][name].append(metrics[3])
    return {a: {name: round(median(x / y for x, y in zip(times, groups['stock'][name], strict=True)), 5)
                for name, times in group.items()} for a, group in groups.items()}


def totals(rows):
    saturated = [r['samples']['saturation'] for r in rows]
    idle = [r['memory_kib']['idle'] for r in rows]
    return dict(saturation_qps=round(median(r['matched'] * 1e9 / r['elapsed_ns'] for r in saturated)),
                peak_kib=median(r['peak_kib'] for r in rows),
                idle_anon_kib=median(p['Anonymous'] for p in idle),
                idle_huge_kib=median(p['AnonHugePages'] for p in idle),
                losses={phase: sum(r['samples'][phase]['offered'] - r['samples'][phase]['matched']
                                   for r in rows) for phase in ('saturation', 'overload')})


def summarize(record, source):
    series = record['series']
    verify_build(source, record['build'])
    require(series in (0, 1) and record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['cpus'] == [2, 3] and record['drivers'] == drivers()
            and record['workloads'] == {p: identity for p, (_, identity) in trial.workloads().items()},
            'experiment changed')
    require(record['held'] == dict.fromkeys(ACTORS, dict(warm=1024, released=16)), 'held work differs')
    groups = {p: {a: [] for a in ACTORS} for p in trial.PROFILES}
    for row, key in zip(record['runs'], schedule(series), strict=True):
        require((row['pair'], row['profile'], row['actor']) == key, 'wrong block order')
        validate(row)
        groups[row['profile']][row['actor']].append(row)
    return dict(ingress_elapsed_ratios=ingress_summary(series, record['ingress']),
                totals={p: {a: totals(rows) for a, rows in g.items()} for p, g in groups.items()},
                comparisons={p: {a: {b: trial.paired(g[b], g[a]) for b in ACTORS[:i]}
                                 for i, a in enumerate(ACTORS) if i} for p, g in groups.items()})


def drivers():
    return {**trial.drivers(), 'allocator_trial.py': sha(Path(__file__))}


def capture(source, output, series):
    trial.require_loopback()
    require(not any(k.startswith(('MIMALLOC_', 'MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD', 'Q042_'))
                    for k in os.environ), 'unexpected allocator or driver setting')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'default queue changed')
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'builds.json').read_bytes())
    verify_build(source, build)
    output.mkdir(mode=0o700)
    packets = trial.workloads()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build, cpus=[2, 3],
                  start=datetime.now(timezone.utc).isoformat(), thp=policy(),
                  host=trial.record_environment.host_environment(), libc=os.confstr('CS_GNU_LIBC_VERSION'),
                  drivers=drivers(), workloads={p: identity for p, (_, identity) in packets.items()},
                  held={a: trial.held_and_ready(a, source / a) for a in ACTORS}, runs=[])
    for actor in ACTORS:
        trial.reuse_trial.boundary(actor, source / actor)
    record['ingress'] = list(ingress(series, source))
    ingress_summary(series, record['ingress'])
    print('All ingress controls passed', flush=True)
    (output / 'start.json').write_text(json.dumps(record) + '\n')
    with patch.object(idle_trial, 'memory', memory), (output / 'runs.jsonl').open('x') as raw:
        for pair, profile, actor in schedule(series):
            pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
            row = dict(pair=pair, profile=profile, actor=actor, pressure=pressure,
                       **trial.run(source / actor, packets[profile][0], 3))
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            validate(row)
            record['runs'].append(row)
            if len(record['runs']) % (len(trial.PROFILES) * len(ACTORS)) == 0:
                print('Finished block', pair + 1, flush=True)
    record['finish'] = datetime.now(timezone.utc).isoformat()
    require(record['thp'] == policy(), 'huge page policy changed')
    summary = summarize(record, source)
    for name, data in [('capture', record), ('summary', summary)]:
        (output / f'{name}.json').write_text(json.dumps(data) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    if args.check:
        data = json.loads((args.output / 'capture.json').read_bytes())
        require(data['series'] == args.series and data['runs'] == [
            json.loads(line) for line in (args.output / 'runs.jsonl').read_text().splitlines()], 'samples differ')
        require(summarize(data, args.source) == json.loads((args.output / 'summary.json').read_bytes()),
                'summary differs')
    else:
        capture(args.source.resolve(), args.output.resolve(), args.series)
