"""Recompute sparse-first comparisons and verify both receive paths ran."""

from copy import deepcopy
import json
from statistics import median

import udp_adaptive_trial as capture
from evaluate_udp_replies import MODES, ROOT, digest
from verify_udp_batch import integer, require
from verify_udp_queue import compare, provenance, validate_row

FOLDER = ROOT/'evidence/s03/udp-adaptive-evaluation'
HASHES = ('cc66c77765ce462c5c148e7d7cebcec12c35cd2a533a41741b34e65042db7fd3', 'ef0928fd67285a9b1b18bb57d4488e6900ac901939ca1a3f2ffe906b94e19705')
BINARY = '4ae28f4455d6a6833e12407161443a7ba8a23254f622c3c77da2a04555a50fdf'
MAIN = '46e75f07818f5140655022676a78d8661a5a8b01ed9e7c79280240614eb681a8'


def validate(record, repetition):
    provenance(record, repetition, 'S03-UDP-BATCH-004', 'cfcae463cc609a9c6f5bf7960514404ec877202b',
               capture.sources(), BINARY, MAIN)
    for index, (row, policy) in enumerate(zip(record['samples'], capture.schedule(repetition), strict=True)):
        counts = row['counters'].copy()
        singles = counts.pop('singles')
        validate_row(dict(row, counters=counts), 'default', MODES[0 if policy == 'copy' else 1], index)
        calls = counts['calls']
        require(row['policy'] == policy and integer(singles) and
                ((policy == 'copy' and singles == calls) or (policy == 'reuse' and singles == 0) or
                 (policy == 'adaptive' and 0 < singles < calls and counts['max_batch'] > 1)),
                'adaptive receive path differs')


def summarize(record, repetition):
    validate(record, repetition)
    groups = {policy: [r for r in record['samples'] if r['policy'] == policy]
              for policy in ('copy', 'reuse', 'adaptive')}
    result = {}
    for policy, rows in groups.items():
        stats = dict(median_replies_s=median(r['profiles']['saturation']['correct_per_s'] for r in rows),
                     median_singles=median(r['counters']['singles'] for r in rows),
                     median_receive_calls=median(r['counters']['calls'] for r in rows),
                     listener_drops={p: sum(r['drops'][p][0] for r in rows) for p in ('saturation', 'overload')},
                     client_drops=sum(sum(d[1:]) for r in rows for d in r['drops'].values()))
        if policy != 'copy':
            stats['vs_copy'] = compare(groups['copy'], rows)
        if policy == 'adaptive':
            stats['vs_reuse'] = compare(groups['reuse'], rows)
        result[policy] = stats
    return result


def controls(record, repetition):
    def adaptive(r):
        return next(t for t in r['samples'] if t['policy'] == 'adaptive')

    for change in (lambda r: r['samples'].pop(), lambda r: r.update(production_approved=True),
                   lambda r: adaptive(r).update(policy='reuse'), lambda r: r.update(binary='0'*64),
                   lambda r: adaptive(r)['counters'].update(singles=0),
                   lambda r: adaptive(r)['counters'].update(singles=adaptive(r)['counters']['calls']),
                   lambda r: adaptive(r)['counters'].update(singles=True),
                   lambda r: adaptive(r)['counters'].update(max_batch=1),
                   lambda r: adaptive(r)['profiles']['saturation'].update(correct_per_s=1),
                   lambda r: adaptive(r)['drops']['overload'].pop()):
        altered = deepcopy(record)
        change(altered)
        try:
            validate(altered, repetition)
        except ValueError:
            continue
        raise ValueError('invalid adaptive evidence credited')


if __name__ == '__main__':
    summaries = []
    for i, expected in enumerate(HASHES):
        path = FOLDER/f'run-{i}.json'
        require(digest(path) == expected, 'adaptive capture changed')
        report = json.loads(path.read_bytes())
        summaries.append(summarize(report, i))
        controls(report, i)
    require(summaries == json.loads((FOLDER/'summary.json').read_bytes()), 'adaptive summary differs')
    print('S03-UDP-BATCH-004 verified 144 processes, three receive policies and 20 rejection controls.')
