"""Verify S15-IO-001 latency and memory after the fixed recovery interval."""

import argparse
from fractions import Fraction
import json
from pathlib import Path
from statistics import median
from unittest.mock import patch

import burst_report
from burst_report import compare, expectations, spread, validate_accounting
from idle_build import ACTORS, BUILD, HERE, INGRESS, MODULE, REVISION, sha
from idle_trial import IDLE_NS, MODES, PHASES, configuration, require, schedule, traffic
from reuse_trial import NATIVE


def verify_build(build):
    require(build['command'] == BUILD and build['commit'] == REVISION
            and build['patchers'] == {p: sha(HERE / p) for p in ('idle_build.py', 'reuse_build.py', 'reuse.rs')},
            'build inputs changed')
    actors = build['actors']
    require(tuple(actors) == ACTORS and len({a['binary'] for a in actors.values()}) == len(ACTORS),
            'missing or repeated build')
    pool, compact, busy = [actors[a]['inputs'] for a in ACTORS[1:]]
    require(pool[MODULE] == sha(HERE / 'reuse.rs') and compact[MODULE] != pool[MODULE]
            and compact == {**pool, MODULE: compact[MODULE], INGRESS: compact[INGRESS]}
            and busy == {**compact, INGRESS: busy[INGRESS]} and compact != busy,
            'unexpected variant inputs')


def validate(row):
    with patch.object(burst_report, 'PHASES', PHASES):
        validate_accounting(row)
    require(type(row['idle_ns']) is int and row['idle_ns'] >= IDLE_NS, 'short idle period')
    points = row['memory_kib']
    require(tuple(points) == ('ready', 'warm', 'recovery', 'idle', 'after_idle') and
            all(type(p['Rss']) is int and type(p['Anonymous']) is int
                and p['Rss'] >= p['Anonymous'] > 0 for p in points.values()),
            'invalid memory observation')
    require(tuple(row['faults']) == tuple(PHASES) and all(
        len(v) == 2 and all(type(n) is int and n >= 0 for n in v) for v in row['faults'].values()),
        'invalid fault observation')


def paired(base, candidate):
    result = compare(base, candidate)
    # Keep the original screen and the additional low-load check separate.
    longer = {}
    for metric in ('cpu_ns', 'p99_ns'):
        values = [Fraction(y['samples']['after_idle'][metric], x['samples']['after_idle'][metric])
                  for x, y in zip(base, candidate, strict=True)]
        longer[metric] = dict(ratios=spread(values), within_limit=median(values) <= Fraction(105, 100))
    result['after_idle'] = longer
    result['idle_anon_delta_kib'] = spread(
        y['memory_kib']['idle']['Anonymous'] - x['memory_kib']['idle']['Anonymous']
        for x, y in zip(base, candidate, strict=True))
    return result


def summarize(record):
    verify_build(record['build'])
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['rustc'].startswith('rustc 1.99.1 ')
            and record['workload'] == traffic()[1] and record['driver'] == sha(HERE / 'idle_trial.py')
            and record['allocator'] == {a: configuration(a) for a in MODES}, 'experiment changed')
    counts = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(MODES, counts), 'ingress control failed')
    groups = {a: [] for a in MODES}
    for row, expected in zip(record['runs'], schedule(record['series']), strict=True):
        require((row['pair'], row['actor']) == expected, 'wrong block order')
        validate(row)
        groups[row['actor']].append(row)
    results = {}
    for actor in MODES[1:]:
        mode = actor.removesuffix('-trim')
        suffix = actor[len(mode):]
        bases = ['stock', *(a + suffix for a in ACTORS[:ACTORS.index(mode)])]
        if suffix:
            bases.append(mode)
        results[actor] = {base: paired(groups[base], groups[actor]) for base in dict.fromkeys(bases)}
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    print(json.dumps(summarize(json.loads(parser.parse_args().capture.read_bytes())), indent=2))
