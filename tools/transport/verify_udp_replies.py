"""Verify S03-UDP-BATCH-002 and derive all pairs without dropping losses."""

import copy
import json
from pathlib import Path
import re
from statistics import median
import sys

from evaluate_udp_replies import BUILD, CASE, FLAGS, MODES, ORDER, RULE, sources
from evaluate_udp_batch import require, wire
from verify_udp_batch import SENT, integer, validate_sample


def validate(report):
    require(set(report) == {'case', 'schema', 'scope', 'rule', 'order', 'commit', 'source_sha256',
                            'compiler', 'build', 'flags', 'binary_sha256', 'environment', 'samples', 'complete'}
            and report['case'] == CASE and type(report['schema']) is int and report['schema'] == 1
            and report['complete'] is True and report['scope'] == 'IPv4 loopback adapter only'
            and report['rule'] == RULE, 'trial incomplete or scope differs')
    require(report['source_sha256'] == sources() and re.fullmatch('[0-9a-f]{40}', report['commit'])
            and re.fullmatch('[0-9a-f]{64}', report['binary_sha256']) and report['build'] == BUILD
            and report['flags'] == FLAGS and report['compiler'].startswith('rustc 1.99.1 '),
            'adapter, driver or build identity differs')
    env = report['environment']
    require(len(env['affinity']) == 2 and all(integer(i) for i in env['affinity'])
            and env['affinity'][0] < env['affinity'][1] and env['namespace'] != env['parent_namespace']
            and all(re.fullmatch(r'net:\[\d+\]', env[k]) for k in ('namespace', 'parent_namespace'))
            and env['kernel'] and env['machine'] and env['python'] and env['limitations'], 'environment differs')
    rows = report['samples']
    require(report['order'] == ORDER and all(integer(i) for i in report['order'])
            and len(rows) == len(ORDER), 'sample plan differs')
    total = sum(SENT.values())
    small, large = (len(wire(i)[0]) for i in (2, 1))
    for sequence, (row, mode) in enumerate(zip(rows, ORDER, strict=True)):
        require(integer(row['sequence']) and row['sequence'] == sequence and row['variant'] == MODES[mode],
                'sample order or mode differs')
        correct = validate_sample(row)
        require(row['cpu_ticks'] > 0 and row['clock_ticks_per_s'] == rows[0]['clock_ticks_per_s']
                and row['effective_receive_buffer'] == rows[0]['effective_receive_buffer'], 'sampling differs')
        c = row['counters']
        require(set(c) == {'calls', 'received', 'replied', 'rejected', 'max_batch', 'send_attempts',
                           'max_send', 'copied_bytes'} and all(integer(n) for n in c.values()), 'counters differ')
        require(correct <= c['replied'] <= total and c['received'] == c['replied'] + 2 and c['rejected'] == 3
                and 1 <= c['max_batch'] <= (16 if mode else 1)
                and c['calls'] * c['max_batch'] >= c['received'] + 2, 'receive totals differ')
        require(1 <= c['max_send'] <= c['max_batch'] and c['send_attempts'] * c['max_send'] >= c['replied']
                and (c['max_send'] > 1 if mode == 4 else c['max_send'] == 1)
                and (mode >= 3 or c['send_attempts'] == c['replied']), 'send totals differ')
        if mode < 2:
            large_count, remainder = divmod(c['copied_bytes'] - small*c['replied'], large-small)
            require(remainder == 0 and 0 <= large_count <= total//2 and
                    0 <= c['replied']-large_count <= total//2, 'copy byte total differs')
        else:
            require(c['copied_bytes'] == 0, 'unexpected payload copy')


def pair(base, row):
    return dict(sequences=[base['sequence'], row['sequence']],
                throughput=row['profiles']['saturation']['correct_per_s']/base['profiles']['saturation']['correct_per_s'],
                low_p99=row['profiles']['low']['p99_us']/base['profiles']['low']['p99_us'],
                cpu=row['cpu_ticks']/base['cpu_ticks'],
                loss_delta={k: row['profiles'][k]['loss']-base['profiles'][k]['loss'] for k in base['profiles']})


def summarize(report):
    validate(report)
    rows = report['samples']
    results = {}
    for index, (_, mode) in enumerate(MODES):
        samples = []
        pairs = []
        for i in range(0, len(rows), len(MODES)):
            matched = {r['variant'][1]: r for r in rows[i:i+len(MODES)]}
            row = matched[mode]
            samples.append(row)
            if index:
                pairs.append(pair(matched['copy'], row))
        result = dict(median_replies_s=median(r['profiles']['saturation']['correct_per_s'] for r in samples),
                      median_receive_calls=median(r['counters']['calls'] for r in samples),
                      median_send_attempts=median(r['counters']['send_attempts'] for r in samples),
                      median_copied_bytes=median(r['counters']['copied_bytes'] for r in samples),
                      median_peak_kib=median(r['peak_rss_kib'] for r in samples))
        results[mode] = result
        if pairs:
            ratios = {k: median(p[k] for p in pairs) for k in ('throughput', 'low_p99', 'cpu')}
            worst = max(max(p['loss_delta'].values()) for p in pairs)
            result.update(pairs=pairs, paired_medians=ratios, worst_loss_delta=worst,
                          adapter_margin_met=ratios['throughput'] >= RULE['paired_median_saturation_min']
                          and ratios['low_p99'] <= RULE['paired_median_low_p99_max']
                          and ratios['cpu'] <= RULE['paired_median_cpu_max']
                          and worst <= RULE['worst_paired_loss_increase_max'])
    return dict(case=CASE, scope=report['scope'], modes=results)


def controls(report):
    mutations = [
        lambda r: r['samples'].pop(),
        lambda r: r.update(complete=False),
        lambda r: r['rule'].update(paired_median_saturation_min=1.01),
        lambda r: r['source_sha256'].clear(),
        lambda r: r['samples'].reverse(),
        lambda r: r['samples'][0]['profiles']['low'].update(bad=1),
        lambda r: r['samples'][0]['profiles']['saturation'].update(correct_per_s=1),
        lambda r: r['samples'][0]['counters'].update(copied_bytes=0),
        lambda r: r['samples'][2]['counters'].update(copied_bytes=1),
        lambda r: r['samples'][3]['counters'].update(max_send=2),
        lambda r: r['samples'][4]['counters'].update(max_send=1),
        lambda r: r['samples'][4]['counters'].update(send_attempts=True),
        lambda r: r.update(production_approved=True),
    ]
    for mutate in mutations:
        altered = copy.deepcopy(report)
        mutate(altered)
        try:
            validate(altered)
        except ValueError:
            continue
        raise ValueError('mutation was credited')


if __name__ == '__main__':
    record = json.loads(Path(sys.argv[1]).read_bytes())
    summary = summarize(record)
    controls(record)
    print(json.dumps(summary, indent=2))
