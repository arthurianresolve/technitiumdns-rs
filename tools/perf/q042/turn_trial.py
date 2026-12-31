"""S15-IO-001. Interleave packet sizes and bound consecutive inline polls."""

import argparse
import json
import os
from pathlib import Path
import select
import subprocess
import tempfile

from burst_trial import record_environment
from diagnostic import prime, process
from first_poll_sizes import fixed_size
from idle_report import expectations, paired, validate
from idle_trial import control, require, require_loopback, run, traffic
import reuse_trial
from reuse_trial import NATIVE, PROFILES
from socket_trial import ADDRESSES, batch, channel, hold_query, query, release, verify
from turn_build import ACTORS, BUILD, DEST, DISPATCH, HERE, INGRESS, INPUTS, MODULE, REVISION, TURN, sha, sources


def schedule(series):
    names = dict(zip(reuse_trial.ACTORS, ACTORS, strict=True))
    for pair, profile, original in reuse_trial.schedule(series):
        yield pair, profile, names[original]


def workloads():
    return {p: traffic() if p == 'mixed' else fixed_size(p) for p in PROFILES}


def drivers():
    return {p: sha(HERE / p) for p in ('turn_trial.py', 'first_poll_sizes.py', 'idle_trial.py',
                                       'reuse_trim.py', 'idle_report.py', 'burst_report.py')}


def held_and_ready(actor, binary):
    """Keep a real upstream read pending while a second peer drains warm hits."""
    with tempfile.TemporaryDirectory() as folder, channel() as peer, \
            channel('127.0.0.2') as slow, channel('127.0.0.3') as fast:
        with process(actor, binary, folder, peer, None) as (_, address):
            slow.connect(address)
            fast.connect(address)
            prime(peer, fast, 'warm', 1)
            hits = released = 0
            for i in range(16):
                ident = 2 + i * 65
                name = f'n{ident}.forward.example.com'
                request = query(ident, name, 1, 0x100)
                slow.send(request)
                # The direct --upstream-udp route forwards this non-DO query.
                held = hold_query(peer, name, dnssec_ok=False)
                for start in range(ident + 1, ident + 65, 8):
                    hits += batch(peer, [fast], start, ['warm'] * 8, 8)['replies']
                require(not select.select([slow, peer], [], [], 0)[0], 'unexpected work before release')
                release(peer, held, ADDRESSES['cold'], 60)
                verify(slow.recv(4096), request, 'cold')
                released += 1
            require(not select.select([slow, fast, peer], [], [], 0.05)[0], 'late reply or peer work')
            return dict(warm=hits, released=released)


def verify_build(build):
    actors = build['actors']
    require(build['commit'] == REVISION and build['command'] == BUILD and build['sources'] == sources()
            and tuple(actors) == ACTORS and len({a['binary'] for a in actors.values()}) == len(ACTORS),
            'unexpected build')
    stock, first, bounded, pool = (actors[a]['inputs'] for a in ACTORS)
    lib, _, engine = INPUTS
    require(set(stock) == {*INPUTS, DEST} and stock[DEST] != build['blocked_send_fixture']
            and first == {**stock, lib: first[lib], INGRESS: first[INGRESS], DISPATCH: sha(HERE / 'first_poll.rs')}
            and bounded == {**first, lib: bounded[lib], INGRESS: bounded[INGRESS], TURN: sha(HERE / 'turn.rs')}
            and pool == {**bounded, lib: pool[lib], INGRESS: pool[INGRESS], engine: pool[engine],
                         MODULE: sha(HERE / 'reuse.rs')}
            and len({a[INGRESS] for a in (stock, first, bounded, pool)}) == 4,
            'unexpected source change')


def summarize(record):
    verify_build(record['build'])
    require(record['case'] == 'S15-IO-001' and record['target_credit'] == 0
            and record['series'] in (0, 1) and record['rustc'].startswith('rustc 1.99.1 ')
            and record['drivers'] == drivers() and record['cpus'] == [2, 3]
            and record['workloads'] == {p: identity for p, (_, identity) in workloads().items()},
            'experiment changed')
    counts = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(ACTORS, counts), 'ingress control failed')
    require(record['held'] == dict.fromkeys(ACTORS, dict(warm=1024, released=16)), 'held work differs')
    groups = {p: {a: [] for a in ACTORS} for p in PROFILES}
    for row, expected in zip(record['runs'], schedule(record['series']), strict=True):
        require((row['pair'], row['profile'], row['actor']) == expected, 'wrong block order')
        validate(row)
        groups[row['profile']][row['actor']].append(row)
    return {p: {a: {b: paired(group[b], group[a]) for b in ACTORS[:i]}
                for i, a in enumerate(ACTORS) if i} for p, group in groups.items()}


def capture(source, output, series):
    require_loopback()
    require(not any(k.startswith(('MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD')) for k in os.environ),
            'unexpected allocator setting')
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'default queue changed')
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'turn.json').read_bytes())
    verify_build(build)
    output.mkdir()
    packets = workloads()

    def verify():
        for actor in ACTORS:
            require(sha(source / actor) == build['actors'][actor]['binary'], 'executable changed')

    verify()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  libc=os.confstr('CS_GNU_LIBC_VERSION'), cpus=[2, 3],
                  host=record_environment.host_environment(), drivers=drivers(),
                  workloads={p: identity for p, (_, identity) in packets.items()},
                  held={a: held_and_ready(a, source / a) for a in ACTORS},
                  controls={a: control(a, source / a) for a in ACTORS}, runs=[])
    print('All ingress controls passed', flush=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, profile, actor in schedule(series):
            pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
            row = dict(pair=pair, profile=profile, actor=actor, pressure=pressure,
                       **run(source / actor, packets[profile][0], 3))
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
            if len(record['runs']) % (len(PROFILES) * len(ACTORS)) == 0:
                print('Finished block', pair, flush=True)
    verify()
    summary = summarize(record)
    for name, data in [('capture', record), ('summary', summary)]:
        (output / f'{name}.json').write_text(json.dumps(data, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.series)
