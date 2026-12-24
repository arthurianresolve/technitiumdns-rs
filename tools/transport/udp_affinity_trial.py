#!/usr/bin/env python3
"""Repeat S03-UDP-BATCH-002 with distinct CPUs and isolated UDP queue accounting."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from evaluate_udp_batch import require, trial
import evaluate_udp_replies as experiment
from verify_udp_batch import SENT, integer
from verify_udp_replies import summarize

SCRIPT = Path(__file__).resolve()
BASELINE = experiment.ROOT/'evidence/s03/udp-reply-evaluation/shared.json'
BASELINE_SHA256 = 'c23fc922f0dc75a1173f035e51107f701b5d26fa4ec5fb48143b3dd1539f8c6b'
FIELDS = ('InErrors', 'RcvbufErrors', 'SndbufErrors', 'NoPorts', 'InCsumErrors', 'MemErrors')


def udp_stats():
    keys, values = (line.split()[1:] for line in Path('/proc/net/snmp').read_text().splitlines()
                    if line.startswith('Udp:'))
    stats = dict(zip(keys, map(int, values), strict=True))
    return {key: stats[key] for key in FIELDS}


def validate(report):
    require(set(report) == {'launcher_sha256', 'driver_cpu', 'adapter_cpu', 'trial', 'deltas'}
            and report['launcher_sha256'] == experiment.digest(SCRIPT), 'affinity trial inputs differ')
    record = report['trial']
    original = baseline()
    require(all(record[key] == original[key] for key in ('binary_sha256', 'compiler', 'build', 'flags')),
            'adapter or build differs from shared-CPU run')
    require(record['environment']['affinity'] == [report['driver_cpu'], report['adapter_cpu']]
            and all(integer(report[k]) for k in ('driver_cpu', 'adapter_cpu')), 'CPU allocation differs')
    summary = summarize(record)
    require(len(report['deltas']) == len(record['samples']), 'missing queue observations')
    for row, delta in zip(record['samples'], report['deltas'], strict=True):
        require(set(delta) == set(FIELDS) and all(integer(n) for n in delta.values()),
                'missing UDP queue counters')
        missing = sum(profile['loss'] for profile in row['profiles'].values())
        require(delta['InErrors'] == delta['RcvbufErrors'] == missing and
                not any(delta[k] for k in FIELDS[2:]), 'client loss and private UDP queue counters differ')
        require(0 <= sum(SENT.values()) - row['counters']['replied'] <= missing,
                'listener and client loss totals differ')
    return summary


def baseline():
    require(experiment.digest(BASELINE) == BASELINE_SHA256, 'shared-CPU record changed')
    original = json.loads(BASELINE.read_bytes())
    summarize(original)
    return original


def run(output, parent):
    require(os.readlink('/proc/self/ns/net') != parent, 'new network namespace required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    require([l.split(':')[0].strip() for l in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'isolated loopback required')
    require(not experiment.command('git', 'status', '--porcelain', '--untracked-files=all'), 'dirty checkout')
    experiment.controls()
    driver, adapter = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {driver})
    os.environ['S03_ADAPTER_CPU'] = str(adapter)
    # Reuse the exact immutable adapter, workload, build metadata and sample
    # plan. The outer record identifies this separate measurement regime.
    original = baseline()
    require(experiment.digest(experiment.BINARY) == original['binary_sha256'], 'adapter binary changed')
    record = dict(original, complete=False, samples=[], commit=experiment.command('git', 'rev-parse', 'HEAD'))
    record['environment'] = dict(kernel=os.uname().release, machine=os.uname().machine,
        python=platform.python_version(), affinity=[driver, adapter], load=list(os.getloadavg()),
        namespace=os.readlink('/proc/self/ns/net'), parent_namespace=parent,
        limitations='Separate CPUs on a shared host. Clock, power and other host workload uncontrolled.')
    report = dict(launcher_sha256=experiment.digest(SCRIPT), driver_cpu=driver, adapter_cpu=adapter,
                  trial=record, deltas=[])
    with output.open('x') as stream:
        for sequence, index in enumerate(experiment.ORDER):
            before = udp_stats()
            row = trial(SCRIPT, experiment.MODES[index])
            delta = {k: v-before[k] for k, v in udp_stats().items()}
            record['samples'].append(dict(sequence=sequence, **row))
            report['deltas'].append(delta)
            if sequence == len(experiment.ORDER)-1:
                require(experiment.digest(experiment.BINARY) == original['binary_sha256'] and
                        record['commit'] == experiment.command('git', 'rev-parse', 'HEAD'), 'adapter or commit changed')
                record['complete'] = True
            stream.seek(0)
            json.dump(report, stream, indent=2)
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(sequence, row['variant'], flush=True)
    validate(report)


if __name__ == '__main__':
    if sys.argv[1:] in experiment.MODES:
        cpu = int(os.environ['S03_ADAPTER_CPU'])
        os.sched_setaffinity(0, {cpu})
        require(os.sched_getaffinity(0) == {cpu}, 'adapter CPU differs')
        os.execv(experiment.BINARY, [str(experiment.BINARY), *sys.argv[1:]])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--collect', action='store_true')
    parser.add_argument('--parent-namespace')
    args = parser.parse_args()
    if args.parent_namespace:
        run(args.report, args.parent_namespace)
    elif args.collect:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        str(SCRIPT), str(args.report.resolve()),
                        '--parent-namespace', os.readlink('/proc/self/ns/net')], check=True)
    else:
        print(json.dumps(validate(json.loads(args.report.read_bytes())), indent=2))
