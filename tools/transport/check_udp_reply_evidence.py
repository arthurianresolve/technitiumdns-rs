"""Reproduce S03-UDP-BATCH-002 decisions and queue accounting offline."""

import copy
import json

from evaluate_udp_batch import require
from evaluate_udp_replies import digest
from udp_affinity_trial import BASELINE, baseline, validate
import udp_concurrent_trial as concurrent
from verify_udp_batch import SENT
from verify_udp_replies import controls, summarize

SEPARATE = BASELINE.with_name('separate.json')
SEPARATE_SHA256 = 'd6dd8284904eabbf9411219bb00aaa1c33e3239f4104fb1d14faa75a279b476f'
CONCURRENT = {
    'concurrent': 'cdb5fd7849b9fd7f28ad3924f4c9f08b2c1f024509b765f42ceead6ac8b4e639',
    'quiet-start': '9c54d3fca1fbebcb1cb0f9420da64ea671cb78bacee3b629259d2ec33442c84c',
}


def verify_concurrent():
    results = {}
    for name, expected in CONCURRENT.items():
        path = BASELINE.with_name(name+'.json')
        require(digest(path) == expected, 'concurrent UDP evidence changed')
        record = json.loads(path.read_bytes())
        modes = concurrent.describe(record)
        concurrent.controls(record)
        pressure = record['host_pressure']
        results[name] = dict(modes=modes, host_some_us=sum(p['some_us'] for p in pressure),
                             elapsed_us=sum(p['elapsed_us'] for p in pressure))
    return results


def describe(record, summary):
    results = {}
    for mode, metrics in summary['modes'].items():
        rows = [r for r in record['samples'] if r['variant'][1] == mode]
        losses = {phase: sum(r['profiles'][phase]['loss'] for r in rows)
                  for phase in ('saturation', 'overload')}
        unsent = sum(sum(SENT.values()) - r['counters']['replied'] for r in rows)
        result = dict(samples=len(rows), **losses, unsent=unsent,
                      sent_but_missing=sum(losses.values())-unsent,
                      median_replies_s=metrics['median_replies_s'],
                      median_send_attempts=metrics['median_send_attempts'])
        if 'pairs' in metrics:
            ratios = [p['throughput'] for p in metrics['pairs']]
            result.update(throughput_range=[min(ratios), max(ratios)],
                          paired_medians=metrics['paired_medians'],
                          worst_loss_delta=metrics['worst_loss_delta'],
                          adapter_margin_met=metrics['adapter_margin_met'])
        results[mode] = result
    return results


def verify():
    shared = baseline()
    require(digest(SEPARATE) == SEPARATE_SHA256, 'separate CPU report changed')
    separate = json.loads(SEPARATE.read_bytes())
    split = validate(separate)
    controls(shared)
    controls(separate['trial'])
    for change in (lambda r: r['deltas'].pop(),
                   lambda r: r['deltas'][0].update(InErrors=0, RcvbufErrors=0),
                   lambda r: r.update(adapter_cpu=r['driver_cpu']),
                   lambda r: r['trial'].update(binary_sha256='0'*64)):
        altered = copy.deepcopy(separate)
        change(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('invalid queue or affinity evidence credited')
    return dict(shared=describe(shared, summarize(shared)),
                separate=describe(separate['trial'], split),
                receive_buffer_errors=sum(d['RcvbufErrors'] for d in separate['deltas']))


if __name__ == '__main__':
    result = verify()
    require(result == json.loads(BASELINE.with_name('summary.json').read_bytes()),
            'UDP comparison summary differs')
    require(verify_concurrent() == json.loads(BASELINE.with_name('concurrent-summary.json').read_bytes()),
            'concurrent UDP summary differs')
    print('S03-UDP-BATCH-002 verified 240 adapter samples including 120 with per-socket drop counts.')
