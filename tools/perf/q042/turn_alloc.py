"""Profile whole-process glibc allocation totals separately from UDP timing."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import tempfile
from unittest.mock import patch

import burst_trial
from idle_trial import require, require_loopback, traffic
from turn_build import ACTORS, sha
from turn_trial import verify_build


PHASES = {'primed': {}, 'sequential': {'low': (512, 1)}, 'burst': {'saturation': (8, 64)}}


def heap_totals(stderr):
    text = re.sub(r'\x1b\[[0-9;]*m', '', stderr)
    heaps = re.findall(r'heap total:\s*(\d+),', text)
    rows = re.findall(r'^\s*(malloc|calloc|realloc)\|\s*(\d+)\s+(\d+)\s+(\d+)', text, re.MULTILINE)
    require(len(heaps) == 1 and sorted(r[0] for r in rows) == ['calloc', 'malloc', 'realloc']
            and all(int(r[3]) == 0 for r in rows) and sum(int(r[2]) for r in rows) == int(heaps[0]),
            'unexpected heap report')
    return dict(calls=sum(int(r[1]) for r in rows), requested_bytes=int(heaps[0]))


def observe(binary, profile, wires):
    phases = {'warm': (4, 64), **PHASES[profile]}
    with tempfile.TemporaryDirectory() as folder, patch.object(burst_trial, 'PHASES', phases):
        work = Path(folder)
        launcher = work / 'instrument'
        launcher.write_text('#!/bin/sh\nexport LC_ALL=C MEMUSAGE_NO_TIMER=1 LD_PRELOAD=libmemusage.so\n'
                            f'exec {shlex.quote(str(binary))} "$@"\n')
        launcher.chmod(0o700)
        result = burst_trial.timed(launcher, work, wires, 3)
        count = sum(n * width for n, width in phases.values())
        require(result['udp'] == dict.fromkeys(('received', 'dispatched', 'replied'), count)
                and all(s['listener'] == s['observer'] == 0 and s['offered'] == s['matched']
                        for s in result['samples'].values()), 'allocation workload differs')
        return dict(replies=count, **heap_totals((work / 'stderr').read_text()))


def capture(source):
    require_loopback()
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    require(not any(k.startswith(('MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD', 'MEMUSAGE_'))
                    for k in os.environ), 'preselected allocator configuration')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'turn.json').read_bytes())
    verify_build(build)
    wires, identity = traffic()
    rows = []
    order = [(a, p) for a in ACTORS for p in PHASES]
    for series, sequence in enumerate((order, reversed(order))):
        for actor, profile in sequence:
            binary = source / actor
            require(sha(binary) == build['actors'][actor]['binary'], 'executable changed')
            rows.append(dict(series=series, actor=actor, profile=profile, **observe(binary, profile, wires)))
    return dict(case='S15-IO-001', target_credit=0, driver=sha(Path(__file__)),
                observer='libmemusage.so', libc=os.confstr('CS_GNU_LIBC_VERSION'),
                workload=identity['extended'], build=build, runs=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    print(json.dumps(capture(args.source.resolve()), indent=2))
