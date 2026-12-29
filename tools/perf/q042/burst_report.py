"""Reconcile local S15-IO-001 burst samples and compare every matched pair."""

import argparse
from collections import defaultdict
from fractions import Fraction
import hashlib
import json
from pathlib import Path
from statistics import median

from burst_build import BUILD, HERE, MODULE, POLL, sha
from burst_trial import ACTORS, MODES, NATIVE, PHASES, packets, require, schedule, sources
from q042.schedule import expectations


def validate_accounting(row):
    samples = row['samples']
    require(tuple(samples) == tuple(PHASES), 'wrong phases')
    replies = rejections = 0
    for phase, (rounds, width) in PHASES.items():
        sample = samples[phase]
        require(all(type(n) is int and n >= 0 for n in sample.values())
                and sample['slow'] <= rounds, 'invalid sample')
        require(sample['offered'] == rounds * width and sample['matched'] > 0
                and sample['cpu_ns'] > 0 and sample['elapsed_ns'] > 0, 'workload or clock differs')
        if width == 1:
            require(0 < sample['p99_ns'] <= sample['elapsed_ns'], 'missing latency')
        loss = sample['offered'] - sample['matched']
        require(sample['observer'] == 0 and 0 <= sample['listener'] <= loss, 'socket accounting differs')
        require(phase in ('overload', 'saturation') or loss == 0, 'lost control reply')
        replies += sample['matched']
        rejections += loss - sample['listener']
    udp = row['udp']
    require(all(type(n) is int and n > 0 for n in udp.values()) and row['peak_kib'] > 0
            and udp.keys() <= {'received', 'dispatched', 'replied', 'global_limit', 'peer_limit'}
            and udp['received'] == replies + rejections and udp['dispatched'] == udp['replied'] == replies
            and udp.get('global_limit', 0) + udp.get('peer_limit', 0) == rejections,
            'daemon accounting differs')
    return replies


def validate_run(row):
    replies = validate_accounting(row)
    udp = row['udp']
    actor = row['actor'].removesuffix('-double')
    if actor != 'stock':
        reads, reused, sends, probes, hits = (row[k] for k in ('reads', 'reused', 'sends', 'probes', 'hits'))
        require(all(type(n) is int and n >= 0 for n in (reads, reused, sends, probes, hits))
                and reads <= udp['received'] and bool(reads) == (actor not in ('scalar', 'single-owned'))
                and reused <= replies and bool(reused) == (actor not in ('scalar', 'copy'))
                and sends < replies and bool(sends) == actor.startswith('grouped')
                and (not sends or sends * 8 >= replies)
                and hits <= min(probes, reads) and (actor.endswith('poll') or probes == 0),
                'experimental path differs')


def spread(values):
    ordered = sorted(values)
    return [round(float(n), 5) for n in
            (ordered[0], ordered[2], median(ordered), ordered[-3], ordered[-1])]


def compare(baseline, candidate):
    ratios = defaultdict(list)
    losses = []
    for i, (a, b) in enumerate(zip(baseline, candidate, strict=True)):
        base, trial = a['samples'], b['samples']
        for name in PHASES:
            extra = base[name]['matched'] - trial[name]['matched']
            if extra > 0:
                losses.append([i, name, extra])
        x, y = base['saturation'], trial['saturation']
        ratios['saturation'].append(Fraction(y['matched'] * x['elapsed_ns'], x['matched'] * y['elapsed_ns']))
        ratios['saturation_cpu'].append(Fraction(y['cpu_ns'] * x['matched'], x['cpu_ns'] * y['matched']))
        # A loss waits out the observer window. Count overload replies without
        # interpreting that deadline as a sustainable offered rate.
        ratios['overload_replies'].append(Fraction(trial['overload']['matched'], base['overload']['matched']))
        for key in ('cpu_ns', 'p99_ns'):
            ratios[key].append(Fraction(trial['low'][key], base['low'][key]))
    medians = {k: median(v) for k, v in ratios.items()}
    limit = Fraction(105, 100)
    passed = (medians['saturation'] >= limit and medians['cpu_ns'] <= limit
              and medians['p99_ns'] <= limit and not losses)
    return dict(local_pass=passed, extra_loss=losses, ratios={k: spread(v) for k, v in ratios.items()})


def summarize(record):
    build = record['build']
    require(build['command'] == BUILD and build['sources'][MODULE] == sha(HERE / 'burst.rs')
            and build['patcher'] == sha(HERE / 'burst_build.py') and build['poll'] == sha(POLL)
            and build['binaries']['stock'] != build['binaries']['experiment']
            and record['rustc'].startswith('rustc 1.99.1 '), 'build identity differs')
    require(record['case'] == 'S15-IO-001' and record['pilot'] is False
            and record['target_credit'] == 0 and record['sources'] == sources()
            and record['workload'] == hashlib.sha256(b''.join(q + a for q, a in packets())).hexdigest(),
            'scope or workload differs')
    expected = {name: list(map(sum, zip(*expectations(name)))) for name in NATIVE}
    require(record['controls'] == dict.fromkeys(ACTORS, expected)
            and record['lifecycle'] == dict(invalid_exit=1, held_shutdown=list(MODES), restart='stock'),
            'failed ingress control')
    groups = defaultdict(list)
    for row, (pair, actor) in zip(record['runs'], schedule(), strict=True):
        require(row['pair'] == pair and row['actor'] == actor, 'wrong run order')
        validate_run(row)
        groups[actor].append(row)
    results = {}
    for actor in ACTORS[1:]:
        mode = actor.removesuffix('-double')
        suffix = actor[len(mode):]
        controls = ['stock', 'scalar' + suffix]
        if mode not in ('scalar', 'copy', 'single-owned'):
            controls.extend(['copy' + suffix, 'owned' + suffix])
        if suffix:
            controls.append(mode)
        if mode in ('owned', 'hybrid'):
            controls.append('single-owned' + suffix)
        if mode == 'grouped-poll':
            controls.extend(['grouped' + suffix, 'poll' + suffix])
        results[actor] = {base: compare(groups[base], groups[actor])
                          for base in controls if base != actor}
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    print(json.dumps(summarize(json.loads(parser.parse_args().capture.read_bytes())), indent=2))
