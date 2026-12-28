"""Reduce complete isolated captures to reviewed synthetic observations for Q042 and Q027."""

import argparse
import json
from pathlib import Path

from diagnostic import PAIRS, ROUNDS, ROOT, SCOPES, VARIANTS, require, sha
from referral import validate
from prepare_q042 import digest, read

REGULAR = ('authority', 'policy', 'warm', 'cold', 'negative', 'mixed')
NATIVE = (*REGULAR, 'single', 'distributed', 'recovery')
COLUMNS = ['offered', 'replies', 'peer', 'elapsed_ns', 'p50_us', 'p95_us', 'p99_us', 'cpu_ticks', 'peak_kib']


def schedule():
    for index in range(PAIRS):
        for actor in (('stock', 'technitium') if index % 2 else ('technitium', 'stock')):
            yield index, actor
    for index in range(PAIRS):
        order = VARIANTS[index:] + VARIANTS[:index]
        for actor in (reversed(order) if index % 2 else order):
            yield index, actor


def expectations(name):
    """Use the declared admission caps, never infer them from the observed replies."""
    if name in ('single', 'distributed'):
        limit = 16 if name == 'single' else 128
        return [(n, min(n, limit), min(n, limit)) for n in (limit - 1, limit, limit + 1)]
    if name == 'recovery':
        return [(1, 1, 1)]
    return [(8, 8, {'cold': 8, 'mixed': 2}.get(name, 0))] * ROUNDS


def reduce_phase(name, result, start):
    latencies = []
    elapsed = 0
    expected = expectations(name)
    for batch, counts in zip(result['batches'], expected, strict=True):
        sent, received, peer = counts
        for key, count in zip(('offered', 'replies', 'upstream'), counts, strict=True):
            require(type(batch[key]) is int and batch[key] == count, f'{name} {key} differs')
        ids = batch['unanswered_ids']
        require(len(ids) == sent - received and all(type(i) is int and start <= i < start + sent for i in ids),
                f'{name} admission differs')
        start += sent
        cost = batch['elapsed_ns']
        values = batch['latency_us']
        require(type(cost) is int and cost > 0 and len(values) == received and
                all(type(n) is int and 0 <= n <= cost // 1000 for n in values), f'{name} time differs')
        elapsed += cost
        latencies.extend(values)
    latencies.sort()
    percentiles = [latencies[(len(latencies) * p - 1) // 100] for p in (50, 95, 99)]
    cpu, peak = result['cpu_ticks'], result.get('peak_kib', result.get('process_peak_kib'))
    require(type(cpu) is int and cpu >= 0 and type(peak) is int and peak > 0, 'missing resource counts')
    return [*map(sum, zip(*expected)), elapsed, *percentiles, cpu, peak], start


def reduce_runs(rows, ticks):
    runs = []
    sockets = {}
    for row, (index, actor) in zip(rows, schedule(), strict=True):
        require(type(row['index']) is int and row['index'] == index and row['actor'] == actor, 'run order differs')
        result = row['result']
        if actor in VARIANTS:
            sock = result['socket']
            require(sock == sockets.setdefault(actor, sock) and
                    all(type(n) is int and n > 0 for n in sock.values()) and
                    sock['receivers'] == (4 if actor in ('shared', 'reuseport') else 1), 'receiver changed')
            require(result['clock_ticks_per_second'] == ticks and result['resolver_workers'] == 160
                    and tuple(r['scenario'] for r in result['scenarios']) == NATIVE, 'native profile differs')
            phases = [(r['scenario'], r) for r in result['scenarios']]
        else:
            require(tuple(result) == tuple(SCOPES), 'forwarder profile differs')
            phases = result.items()
        start = 3
        samples = {}
        for name, phase in phases:
            samples[name], start = reduce_phase(name, phase, start)
        runs.append(dict(index=index, actor=actor, samples=samples))
    for mode, sock in sockets.items():
        control = sockets['queue' if mode.endswith('queue') else 'control']
        require(all(sock[k] == control[k] for k in ('receive', 'send')), 'unmatched socket queues')
    return dict(columns=COLUMNS, sockets=sockets, runs=runs)


def collect(directory, referrals):
    manifest = read(directory / 'manifest.json')
    env = read(directory / 'environment.json')
    complete = read(directory / 'complete.json')
    require(complete == dict(raw=sha(directory / 'raw.jsonl'), manifest=sha(directory / 'manifest.json')),
            'incomplete or modified diagnostic')
    identity = env.pop('environment_id')
    require(identity == digest(env) == manifest['environment_id'] and env['source']['dirty']['clean'] is True
            and env['source']['commit'] == manifest['commit'] and env['build']['profile'] == 'release'
            and env['scope'] == manifest['scope'] == 'shared-host-loopback-diagnostic'
            and manifest['target_credit'] == 0 and manifest['pairs'] == PAIRS and manifest['rounds'] == ROUNDS
            and manifest['harness'] == sha(Path(__file__).with_name('diagnostic.py')), 'capture identity differs')
    binaries = manifest['binaries']
    require(set(binaries) == {'stock', 'experiment', 'technitium'} and
            binaries == {k: v['sha256'] for k, v in env['build']['artifacts'].items()} and
            binaries['experiment'] == manifest['overlay']['binary'], 'executable differs')
    with (directory / 'raw.jsonl').open() as source:
        report = reduce_runs(map(json.loads, source), manifest['ticks_per_second'])
    controls = []
    profiles = [('technitium', 30), ('stock', 30), ('stock', 0), ('stock', 7), ('stock', 86400)]
    for path in referrals:
        rows = []
        for line, (actor, ttl) in zip(path.read_text().splitlines(), profiles, strict=True):
            row = json.loads(line)
            require(row.pop('binary') == binaries[actor], 'referral binary differs')
            validate(row, actor, ttl)
            rows.append(row)
        controls.append(dict(sha256=sha(path), profiles=rows))
    require(len(controls) == 2 and not referrals[0].samefile(referrals[1]), 'two referral replays required')
    env['environment_id'] = identity
    return dict(schema=1, manifest=manifest, environment=env, complete=complete, diagnostic=report,
                referral=controls, reference_pins=sha(ROOT / 'evidence/s00/current/rebuild.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('referrals', type=Path, nargs=2)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    data = collect(args.directory, args.referrals)
    with args.output.open('x') as out:
        json.dump(data, out, separators=(',', ':'))
        out.write('\n')
