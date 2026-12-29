"""Reconcile the ordinary-socket builds and apply the unchanged burst screen."""

import argparse
from collections import defaultdict
import json
from pathlib import Path

from burst_report import compare, expectations, validate_accounting
from reuse_build import ACTORS, BUILD, HERE, MODULE, REVISION, sha
from reuse_trial import NATIVE, PROFILES, inputs, require, schedule, workloads


def verify_build(build):
    require(build['commit'] == REVISION and build['command'] == BUILD
            and build['patcher'] == sha(HERE / 'reuse_build.py'), 'unexpected build')
    actors = build['actors']
    require(set(actors) == set(ACTORS) and len({a['binary'] for a in actors.values()}) == len(ACTORS),
            'missing or repeated binary')
    stock, early, pooled, handoff = [actors[name]['inputs'] for name in ACTORS]
    engine = 'crates/tdns-engine/src/lib.rs'
    ingress = 'crates/tdns-transport/src/ingress.rs'
    require(early == {**stock, engine: early[engine]} and early != stock,
            'early release changed more than the engine')
    require(pooled[MODULE] == sha(HERE / 'reuse.rs') and handoff == {**pooled, ingress: handoff[ingress]}
            and handoff != pooled, 'pool and handoff differ outside ingress')


def summarize(record):
    verify_build(record['build'])
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['rustc'].startswith('rustc 1.99.1 ')
            and record['inputs'] == inputs(workloads()), 'scope or workload changed')
    counts = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(ACTORS, counts), 'ingress control failed')
    groups = defaultdict(list)
    for row, expected in zip(record['runs'], schedule(record['series']), strict=True):
        require((row['pair'], row['profile'], row['actor']) == expected, 'wrong block order')
        validate_accounting(row)
        groups[row['profile'], row['actor']].append(row)
    return {
        profile: {actor: {base: compare(groups[profile, base], groups[profile, actor])
                          for base in ACTORS[:index]}
                  for index, actor in enumerate(ACTORS) if index}
        for profile in PROFILES
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    print(json.dumps(summarize(json.loads(parser.parse_args().capture.read_bytes())), indent=2))
