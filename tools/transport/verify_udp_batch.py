#!/usr/bin/env python3
"""Validate the bounded adapter experiment; never grant daemon or MC/DC credit."""
import copy
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

from evaluate_udp_batch import ORDER, ROOT, VARIANTS

SOURCE_PATHS = ('tools/transport/evaluate_udp_batch.py',
                'crates/tdns-transport/examples/udp_batch_trial.rs',
                'crates/tdns-transport/src/udp_destination.rs', 'Cargo.lock')
SENT = dict(warm=32, low=128, saturation=8192, overload=8192, recovery=32)


def require(value, message):
    if not value:
        raise ValueError(message)


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= 2**64-1


def finite(value, minimum=0):
    return type(value) in (float, int) and math.isfinite(value) and value >= minimum


def validate_sample(sample):
    require(type(sample['native_exit']) is int and sample['native_exit'] == 0 and
            integer(sample['cpu_ticks']) and integer(sample['clock_ticks_per_s'], 1) and
            integer(sample['peak_rss_kib'], 1) and integer(sample['effective_receive_buffer'], 1),
            'missing process/resource measurements')
    require(set(sample['profiles']) == set(SENT)-{'warm'}, 'profile set differs')
    correct = 0
    for name, count in SENT.items():
        phase = sample['warm'] if name == 'warm' else sample['profiles'][name]
        require(all(integer(phase[k]) for k in ('sent', 'correct', 'bad', 'duplicate', 'stray', 'loss')) and
                phase['sent'] == count and phase['correct'] + phase['loss'] == count and
                phase['bad'] == phase['duplicate'] == phase['stray'] == 0, 'reply identity/count differs')
        require(phase['correct'] > 0 and finite(phase['elapsed_us'], 1) and
                finite(phase['correct_per_s'], 1) and
                math.isclose(phase['correct_per_s'], phase['correct']*1e6/phase['elapsed_us'], rel_tol=1e-10),
                'throughput interval differs')
        require(all(finite(phase[f'p{p}_us']) for p in (50, 95, 99)) and
                phase['p50_us'] <= phase['p95_us'] <= phase['p99_us'], 'missing latency measurements')
        if name in ('warm', 'low', 'recovery'):
            require(phase['loss'] == 0, 'low-load or recovery loss')
        correct += phase['correct']
    return correct


def validate(report):
    require(set(report) == {'schema', 'case', 'method', 'source_commit', 'dirty_paths',
                           'binary_sha256', 'toolchain', 'build_command', 'environment_limitations',
                           'source_sha256', 'order', 'environment', 'adoption_rule', 'samples', 'disposition'} and
            type(report.get('schema')) is int and report['schema'] == 1 and
            report.get('case') == 'S03-UDP-BATCH-001' and
            report.get('disposition') == 'experimental; no production adoption', 'scope or schema differs')
    require(type(report.get('order')) is list and all(type(i) is int for i in report['order']) and
            report['order'] == ORDER and type(report.get('samples')) is list and
            len(report.get('samples', [])) == len(ORDER), 'incomplete sample plan')
    expected = {p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in SOURCE_PATHS}
    require(report.get('source_sha256') == expected, 'workload or adapter source differs')
    require(type(report.get('binary_sha256')) is str and len(report['binary_sha256']) == 64 and
            all(c in '0123456789abcdef' for c in report['binary_sha256']), 'missing binary identity')
    require(report.get('environment', {}).get('affinity') and
            report.get('environment_limitations') and report.get('toolchain', '').startswith('rustc 1.99.1 '),
            'environment or compiler identity missing')
    require('5%' in report.get('adoption_rule', '') and 'production ownership' in report['adoption_rule'],
            'adoption boundary missing')
    for sequence, (sample, variant) in enumerate(zip(report['samples'], ORDER, strict=True)):
        require(type(sample['sequence']) is int and sample['sequence'] == sequence and
                sample['variant'] == list(VARIANTS[variant]), 'variant/order differs')
        correct = validate_sample(sample)
        counter = sample['counters']
        require(set(counter) == {'calls', 'received', 'replied', 'rejected', 'payload_buffer_constructions',
                                'max_batch', 'retained_payload_capacity'} and
                all(integer(value) for value in counter.values()), 'counter set/types differ')
        width = 16 if sample['variant'][0] == 'recvmmsg' else 1
        reuse = sample['variant'][1] == 'reuse'
        require(1 <= counter['max_batch'] <= width and counter['rejected'] == 3 and
                correct <= counter['replied'] <= sum(SENT.values()) and
                counter['received'] == counter['replied']+2 and
                counter['calls']*width >= counter['received']+2, 'receive/correctness bounds differ')
        require(counter['payload_buffer_constructions'] == width+(1 if reuse else counter['replied']) and
                counter['retained_payload_capacity'] == (4097 if reuse else 0), 'payload ownership counter differs')
    return len(report['samples'])


def summary(report):
    validate(report)
    result = []
    for variant in VARIANTS:
        rows = [r for r in report['samples'] if r['variant'] == list(variant)]
        row = dict(variant=list(variant), samples=len(rows))
        metrics = {
            'saturation_correct_per_s': [r['profiles']['saturation']['correct_per_s'] for r in rows],
            'low_p99_us': [r['profiles']['low']['p99_us'] for r in rows],
            'cpu_ms': [r['cpu_ticks']*1000/r['clock_ticks_per_s'] for r in rows],
            'rss_kib': [r['peak_rss_kib'] for r in rows],
            'receive_calls': [r['counters']['calls'] for r in rows],
            'payload_buffer_constructions': [r['counters']['payload_buffer_constructions'] for r in rows],
            'saturation_loss': [r['profiles']['saturation']['loss'] for r in rows],
            'overload_loss': [r['profiles']['overload']['loss'] for r in rows],
        }
        row['metrics'] = {key: dict(median=statistics.median(values), minimum=min(values), maximum=max(values))
                          for key, values in metrics.items()}
        result.append(row)
    baseline = result[0]['metrics']
    for row in result:
        m = row['metrics']
        row['median_ratios_to_baseline'] = {key: m[key]['median']/baseline[key]['median']
                                           if baseline[key]['median'] else None
                                           for key in ('saturation_correct_per_s', 'low_p99_us', 'cpu_ms')}
    # Pair each forward half with its preceding baseline, and each reverse
    # half with its following baseline. Preserve all six ratios and losses.
    for variant, row in enumerate(result[1:], 1):
        pairs = []
        for offset in range(0, len(ORDER), 8):
            for base_index, candidate_index in ((offset, offset+variant),
                                                 (offset+7, offset+7-variant)):
                base, candidate = (report['samples'][i] for i in (base_index, candidate_index))
                cpu_base = base['cpu_ticks']/base['clock_ticks_per_s']
                pairs.append(dict(
                    sequences=[base_index, candidate_index],
                    throughput_ratio=candidate['profiles']['saturation']['correct_per_s']/base['profiles']['saturation']['correct_per_s'],
                    low_p99_ratio=candidate['profiles']['low']['p99_us']/base['profiles']['low']['p99_us'],
                    cpu_ratio=(candidate['cpu_ticks']/candidate['clock_ticks_per_s'])/cpu_base if cpu_base else None,
                    loss_deltas={name: candidate['profiles'][name]['loss']-base['profiles'][name]['loss']
                                 for name in ('low', 'saturation', 'overload', 'recovery')}))
        row['pairs'] = pairs
        row['paired_medians'] = {key: statistics.median(p[key] for p in pairs)
                                 if all(p[key] is not None for p in pairs) else None
                                 for key in ('throughput_ratio', 'low_p99_ratio', 'cpu_ratio')}
        m = row['paired_medians']
        row['adapter_margin_met'] = (m['throughput_ratio'] >= 1.05 and m['low_p99_ratio'] <= 1.05
                                     and m['cpu_ratio'] is not None and m['cpu_ratio'] <= 1.05
                                     and all(d <= 0 for p in pairs for d in p['loss_deltas'].values()))
    return dict(case=report['case'], variants=result,
                disposition='Adapter-only descriptive results; production optimization remains deferred. '
                            'Payload constructions exclude other heap allocations; CPU uses process ticks. '
                            'No daemon, multi-interface, MC/DC or general performance acceptance.')


def controls(report):
    validate(report)
    changes = [lambda r: r['samples'].pop(),
               lambda r: r['order'].__setitem__(1, True),
               lambda r: r.update(independent_review='approved'),
               lambda r: r['samples'][0].update(sequence=True),
               lambda r: r['samples'][0].update(variant=['recvmmsg', 'reuse']),
               lambda r: r['samples'][0]['profiles']['low'].update(loss=1),
               lambda r: r['samples'][0]['profiles']['overload'].update(bad=1),
               lambda r: r['samples'][0]['profiles']['low'].update(p99_us=float('nan')),
               lambda r: r['samples'][0]['profiles']['low'].update(correct_per_s=1),
               lambda r: r['samples'][0]['counters'].update(max_batch=17),
               lambda r: r['samples'][0]['counters'].update(rejected=False),
               lambda r: r['samples'][0]['counters'].update(payload_buffer_constructions=0),
               lambda r: r['source_sha256'].update({'Cargo.lock': '0'*64}),
               lambda r: r.update(disposition='accepted')]
    for change in changes:
        altered = copy.deepcopy(report)
        change(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('mutation control was credited')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: verify_udp_batch.py REPORT.json')
    report = json.loads(Path(sys.argv[1]).read_bytes())
    controls(report)
    print(json.dumps(summary(report), indent=2))
