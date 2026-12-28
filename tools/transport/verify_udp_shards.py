"""Replay the S03-UDP-BATCH-008 multi-queue follow-up, including every loss."""

import json
from statistics import median

import udp_shards_trial as capture
import udp_shards_observer as observer
from evaluate_udp_replies import FLAGS, MODES, ROOT, RULE, digest
from verify_udp_batch import SENT, integer, require
from verify_udp_queue import compare, validate_row

FOLDER = ROOT/'evidence/s03/udp-shards-evaluation'
COMMITS = ('9be7a870e9c59671ab127d3bd899b8fa1211af64', '9134b28b74afb8e9dc3d8fccfc9963bf02b1c948')
HASHES = (
    '7b946cf59a8db170f2d629813a6549378b8b92b89dbfddce3b020d08bdd0e14c',
    'e469ef8c42006c010b7f3f06c2d8a74a139ba32817b77273714b523bde15c0a2',
    '7836a5b5e30323ea3876e23d5dc02ede721ea41ceff2e5744faa4fc482490a33',
    '5e4fca418f58ccf2b245f1ee909d266359964acb6a944c462e3912167e0f124b',
)


def validate(row, policy, index, expanded):
    counts = row['counters'].copy()
    require(row['policy'] == policy and all(integer(n) for n in counts.values()), 'policy or counters differ')
    polls, hits = counts.pop('polls'), counts.pop('hits')
    singles, timeouts = counts.pop('singletons'), counts.pop('timeouts')
    listeners = row['listeners']
    queues = capture.COUNT if policy == 'shards' else 1
    require(set(listeners) == set(SENT), 'listener phases differ')
    for phase, values in listeners.items():
        require(len(values) == queues and all(integer(n) for n in values)
                and sum(values) == row['drops'][phase][0], 'listener loss differs')
    if expanded:
        ports = row.get('overload_ports', [])
        require(len(ports) == 9*observer.PORTS and all(integer(n) for n in ports)
                and [sum(ports[i::9]) for i in range(9)] == row['drops']['overload'][1:],
                'observer port losses differ')
    else:
        require('overload_ports' not in row, 'unexpected additional client sockets')
    if policy == 'shards':
        received = [counts.pop(f'rx{i}') for i in range(queues)]
        # The truncated probe and stop marker are outside the received count.
        require(min(received) > 0 and sum(received) == counts['received']+2,
                'per-queue receipt differs')
    mode = MODES[int(policy != 'double-copy')]
    validate_row(dict(row, counters=counts), 'double', mode, index)
    if policy == 'double-copy':
        require(polls == hits == singles == timeouts == 0, 'copy reported dedicated counters')
    else:
        # Only the single-socket adapter calls recvmmsg on idle or speculative misses.
        calls = counts['calls'] - (timeouts+polls-hits if policy == 'poll' else 0)
        require(0 < hits <= singles < calls and hits <= polls and 1 < counts['max_batch'] <= 16
                and counts['received']+2-singles <= (calls-singles)*counts['max_batch'],
                'batch, polling or timeout counts differ')


def summarize(record, run):
    expanded, repetition = divmod(run, 2)
    sources = observer.sources if expanded else capture.sources
    require(set(record) == {'case', 'repetition', 'rule', 'commit', 'sources', 'artifacts', 'compiler',
                            'flags', 'kernel', 'machine', 'python', 'cpus', 'namespace', 'parent_namespace',
                            'load', 'samples'} and record['case'] == 'S03-UDP-BATCH-008'
            and record['commit'] == COMMITS[expanded] and record['sources'] == sources()
            and record['rule'] == RULE and record['flags'] == FLAGS and record['compiler'].startswith('rustc 1.99.1 ')
            and record['cpus'] == [0, 1, 2] and record['namespace'] != record['parent_namespace']
            and integer(record['repetition']) and record['repetition'] == repetition, 'trial provenance differs')
    rows = record['samples']
    require(len(rows) == 72, 'incomplete schedule')
    groups = {'double-copy': [], 'poll': [], 'shards': []}
    for index, (row, policy) in enumerate(zip(rows, capture.schedule(repetition), strict=True)):
        validate(row, policy, index, expanded)
        groups[policy].append(row)
    result = {}
    for policy, samples in groups.items():
        result[policy] = dict(
            median_saturation_replies_s=median(r['profiles']['saturation']['correct_per_s'] for r in samples),
            median_low_p99_us=median(r['profiles']['low']['p99_us'] for r in samples),
            median_cpu_ticks=median(r['cpu_ticks'] for r in samples),
            listener_loss={p: sum(r['drops'][p][0] for r in samples) for p in SENT},
            client_loss={p: sum(sum(r['drops'][p][1:]) for r in samples) for p in SENT})
        if policy != 'shards':
            result['shards_vs_'+policy] = compare(samples, groups['shards'])
    result['cpu_pressure_percent'] = 100*sum(r['some_us'] for r in rows)/sum(r['elapsed_us'] for r in rows)
    return result


def reports():
    for index, expected in enumerate(HASHES):
        path = FOLDER/f'run-{index}.json'
        require(digest(path) == expected, 'UDP capture changed')
        yield json.loads(path.read_bytes())


if __name__ == '__main__':
    runs = list(reports())
    require(all(r['artifacts'] == runs[0]['artifacts'] for r in runs), 'adapter changed between schedules')
    results = [summarize(record, i) for i, record in enumerate(runs)]
    require(results == json.loads((FOLDER/'summary.json').read_bytes()), 'UDP comparison differs')
    print('S03-UDP-BATCH-008 verified 288 multi-queue trial processes. No target credit.')
