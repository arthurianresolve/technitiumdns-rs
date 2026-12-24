"""Recompute the bounded UDP queue comparisons without dropping any pair."""

import copy
import json
from statistics import median

import udp_queue_trial as capture
from evaluate_udp_batch import require, wire
from evaluate_udp_replies import FLAGS, MODES, ROOT, RULE, digest
from udp_affinity_trial import FIELDS
from verify_udp_batch import SENT, integer, validate_sample
from verify_udp_replies import pair

FOLDER = ROOT/'evidence/s03/udp-queue-evaluation'
HASHES = ('a22da4cfd4a247e8c1f4c766ab87fa1b95e377ec1346fe35ac4328194154a471', 'b89b6f4f1e901856049f829fdcc955722d25309f11eadc26948e6b44acfea6ca')
BINARY = 'ce37122a91f000200f6dd9ee44de099e2f417a68fe333cb48366742fc0b37df4'
MAIN = '1b65687ad940d0d908cae6c6e52d9a2f3db99e9ecb3e62df97b23406a36db266'


def validate_row(row, name, mode, sequence):
    correct = validate_sample(row)
    require(row['queue'] == name and row['variant'] == mode and integer(row['sequence'])
            and row['sequence'] == sequence and row['effective_receive_buffer'] == 425984
            and row['clock_ticks_per_s'] == 100 and row['cpu_ticks'] > 0
            and integer(row['some_us']) and integer(row['elapsed_us'], 1), 'schedule or sampling differs')
    counts = row['counters']
    require(set(counts) == {'queue', 'calls', 'received', 'replied', 'rejected', 'max_batch',
                            'send_attempts', 'max_send', 'copied_bytes'}
            and all(integer(n) for n in counts.values()) and counts['queue'] == capture.QUEUES[name],
            'listener queue or counters differ')
    width = 1 if mode[0] == 'recvmsg' else 16
    require(counts['rejected'] == 3 and counts['received'] == counts['replied']+2
            and 1 <= counts['max_batch'] <= width and counts['calls']*counts['max_batch'] >= counts['received']+2
            and 1 <= counts['max_send'] <= counts['max_batch']
            and (counts['max_send'] > 1) == (mode[1] == 'grouped')
            and counts['send_attempts']*counts['max_send'] >= counts['replied']
            and (mode[1] in ('grouped', 'single') or counts['send_attempts'] == counts['replied']),
            'receive or send bounds differ')
    total = sum(SENT.values())
    if mode[1] in ('copy', 'reuse'):
        small, large = (len(wire(i)[0]) for i in (2, 1))
        big, residual = divmod(counts['copied_bytes'] - counts['replied']*small, large-small)
        require(not residual and 0 <= big <= total//2 and 0 <= counts['replied']-big <= total//2,
                'payload copy volume differs')
    else:
        require(counts['copied_bytes'] == 0, 'in-place copy reported')
    require(set(row['drops']) == set(SENT), 'missing socket phases')
    for phase, drops in row['drops'].items():
        observed = row['warm'] if phase == 'warm' else row['profiles'][phase]
        require(len(drops) == 10 and all(integer(n) for n in drops) and sum(drops) == observed['loss'],
                'loss by socket differs')
    delta = row['deltas']
    require(set(delta) == set(FIELDS) and all(integer(n) for n in delta.values())
            and delta['InErrors'] == delta['RcvbufErrors'] == total-correct and not any(delta[k] for k in FIELDS[2:])
            and sum(d[0] for d in row['drops'].values()) == total-counts['replied'], 'kernel loss differs')


def provenance(record, repetition, case, commit, sources, binary, main):
    require(set(record) == {'case', 'repetition', 'rule', 'commit', 'sources', 'binary', 'adapter_main',
                            'compiler', 'flags', 'kernel', 'machine', 'python', 'cpus', 'namespace',
                            'parent_namespace', 'load', 'samples'}
            and record['case'] == case and integer(record['repetition'])
            and record['repetition'] == repetition and record['rule'] == RULE
            and record['commit'] == commit
            and record['sources'] == sources and record['binary'] == binary and record['adapter_main'] == main
            and record['flags'] == FLAGS and record['compiler'].startswith('rustc 1.99.1 ')
            and record['namespace'] != record['parent_namespace'] and record['cpus'] == [0, 1, 2]
            and record['kernel'] == '6.12.121+deb13-cloud-amd64' and record['machine'] == 'x86_64'
            and record['python'] == '3.13.5',
            'trial provenance or scope differs')


def validate(record, repetition):
    provenance(record, repetition, 'S03-UDP-BATCH-003', '9ccb37ea1b7ce616ce6bcdde1a228bb487e8c5cd',
               capture.sources(), BINARY, MAIN)
    for index, (row, (name, mode)) in enumerate(zip(record['samples'], capture.schedule(repetition), strict=True)):
        validate_row(row, name, mode, index)


def compare(bases, candidates):
    pairs = [pair(a, b) for a, b in zip(bases, candidates, strict=True)]
    throughput = [p['throughput'] for p in pairs]
    latency = median(p['low_p99'] for p in pairs)
    cpu = median(p['cpu'] for p in pairs)
    worst = max(max(p['loss_delta'].values()) for p in pairs)
    # Descriptive sensitivity check only. Never filter the gate distribution.
    clean = [p['throughput'] for p, a, b in zip(pairs, bases, candidates, strict=True)
             if not a['profiles']['saturation']['loss'] and not b['profiles']['saturation']['loss']]
    return dict(loss_free_saturation_pairs=len(clean), loss_free_median=median(clean) if clean else None,
                throughput=median(throughput), span=[min(throughput), max(throughput)], low_p99=latency,
                cpu=cpu, worst_extra_loss=worst,
                extra_loss_pairs=sum(max(p['loss_delta'].values()) > 0 for p in pairs),
                passed=median(throughput) >= RULE['paired_median_saturation_min']
                and latency <= RULE['paired_median_low_p99_max'] and cpu <= RULE['paired_median_cpu_max']
                and worst <= RULE['worst_paired_loss_increase_max'])


def summarize(record, repetition):
    validate(record, repetition)
    rows = record['samples']
    groups = {(q, m): [r for r in rows if r['queue'] == q and r['variant'][1] == m]
              for q in capture.QUEUES for _, m in MODES}
    result = {}
    for (q, m), group in groups.items():
        stats = dict(median_replies_s=median(r['profiles']['saturation']['correct_per_s'] for r in group),
                     listener_drops={p: sum(r['drops'][p][0] for r in group) for p in ('saturation', 'overload')},
                     client_drops=sum(sum(d[1:]) for r in group for d in r['drops'].values()))
        if m != 'copy':
            stats['same_queue'] = compare(groups[q, 'copy'], group)
        if q == 'double':
            stats['vs_default_copy'] = compare(groups['default', 'copy'], group)
            stats['queue_only'] = compare(groups['default', m], group)
        result[f'{q}/{m}'] = stats
    return result


def controls(record, repetition):
    for change in (lambda r: r['samples'].pop(), lambda r: r.update(production_approved=True),
                   lambda r: r['samples'].reverse(), lambda r: r.update(binary='0'*64),
                   lambda r: r['rule'].update(paired_median_saturation_min=1.03),
                   lambda r: r['samples'][0]['counters'].update(queue=0),
                   lambda r: r['samples'][0]['drops']['overload'].pop(),
                   lambda r: r['samples'][0]['profiles']['saturation'].update(correct_per_s=1),
                   lambda r: r['samples'][0]['deltas'].update(InErrors=False),
                   lambda r: r['samples'][0]['counters'].update(rejected=4)):
        altered = copy.deepcopy(record)
        change(altered)
        try:
            validate(altered, repetition)
        except ValueError:
            continue
        raise ValueError('invalid queue evidence was credited')


if __name__ == '__main__':
    summaries = []
    for i, expected in enumerate(HASHES):
        path = FOLDER/f'run-{i}.json'
        require(digest(path) == expected, 'queue capture changed')
        report = json.loads(path.read_bytes())
        summaries.append(summarize(report, i))
        controls(report, i)
    require(summaries == json.loads((FOLDER/'summary.json').read_bytes()), 'queue summary differs')
    print('S03-UDP-BATCH-003 verified 240 processes, two queue sizes and 20 rejection controls.')
