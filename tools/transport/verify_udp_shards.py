"""Replay the S03-UDP-BATCH-008 multi-queue follow-up, including every loss."""

import json
from statistics import median

import udp_compact_trial as compact
import udp_grouped64_trial as grouped64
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

COMPACT_COMMIT = '7c56848bb18385a9267a3a16738b87f9c6c609f0'
COMPACT_FOLDER = ROOT/'evidence/s03/udp-compact-evaluation'
COMPACT_HASHES = (
    'cd80da4cd71c6a5e5244853a5d44b57d8d1c0d096778ada5477c1ea7e06a0aac',
    '64ecc555da2d93f9dcaf64ca0c60611adabdcc9b49d6418ae51822cc77df5818',
)


GROUPED64_COMMIT = 'c0a17c2f5ad8bc8fae11dbcd27e5875b6cbc99a6'
GROUPED64_FOLDER = ROOT/'evidence/s03/udp-grouped64-evaluation'
GROUPED64_HASHES = (
    'f1ad709b09aaac6eca80692265136a8d5aa8a56264cd09c5da508279dc6f21c2',
    'd573b4ebdf3fa4f6c74f418f6512be358a63b12b2b12d1ec5c2cdd0af9fa9dc3',
)


def stalled_summary(rows, repetition):
    """Keep the two stalled workloads separate from the timed performance gate."""
    order = list(grouped64.schedule(repetition))[:18]
    require(len(rows) == 2*len(order), 'incomplete stalled bursts')
    result = {}
    for padded, name in enumerate(('mixed', 'padded')):
        groups = {policy: [] for policy in grouped64.VARIANTS}
        start = padded*len(order)
        for row, policy in zip(rows[start:start+len(order)], order, strict=True):
            require(set(row) == {'policy', 'padded', 'listener', 'client'} and row['policy'] == policy
                    and row['padded'] is bool(padded) and integer(row['listener']) and integer(row['client'])
                    and row['listener']+row['client'] <= 8192, 'invalid stalled burst')
            groups[policy].append(row)
        result[name] = {policy: dict(listener_loss=sum(r['listener'] for r in bursts),
                                     client_loss=sum(r['client'] for r in bursts),
                                     bursts_with_loss=sum(r['listener']+r['client'] > 0 for r in bursts))
                        for policy, bursts in groups.items()}
    return result


def validate(row, policy, index, expanded):
    counts = row['counters'].copy()
    require(row['policy'] == policy and all(integer(n) for n in counts.values()), 'policy or counters differ')
    polls, hits = counts.pop('polls'), counts.pop('hits')
    singles, timeouts = counts.pop('singletons'), counts.pop('timeouts')
    listeners = row['listeners']
    queues = grouped64.VARIANTS[policy][1] if policy in grouped64.VARIANTS else 1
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
    if queues > 1:
        received = [counts.pop(f'rx{i}') for i in range(queues)]
        # The truncated probe and stop marker are outside the received count.
        require(min(received) > 0 and sum(received) == counts['received']+2,
                'per-queue receipt differs')
    if policy in ('compact', 'grouped64'):
        rounds = counts.pop('rounds')
        width = counts.pop('max_read')
        packets = counts['received'] + 2
        # A round can read several queues but must finish before the next epoll wait.
        require(0 < singles < rounds <= counts['calls'] and 0 < width <= counts['max_batch']
                and packets <= counts['calls']*width and counts['send_attempts'] <= counts['replied']
                and 2*(rounds-singles) <= packets-singles <= (rounds-singles)*counts['max_batch'],
                'grouped receive or send bounds differ')
        mode = MODES[4]
    else:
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


def summarize(record, run, *, candidate='shards'):
    expanded, repetition = divmod(run, 2)
    require(candidate in grouped64.VARIANTS, 'unknown receiver')
    if candidate == 'shards':
        sources = observer.sources if expanded else capture.sources
        commit, schedule = COMMITS[expanded], capture.schedule
        controls = ('double-copy', 'poll')
    else:
        require(run in (0, 1), 'unexpected grouped schedule')
        expanded = True
        if candidate == 'compact':
            sources, commit, schedule = compact.sources, COMPACT_COMMIT, compact.schedule
            controls = ('double-copy', 'shards')
        else:
            sources, commit, schedule = grouped64.sources, GROUPED64_COMMIT, grouped64.schedule
            controls = ('shards', 'compact')
    extra = {'stalled'} if candidate == 'grouped64' else set()
    require(set(record) == extra | {'case', 'repetition', 'rule', 'commit', 'sources', 'artifacts', 'compiler',
                            'flags', 'kernel', 'machine', 'python', 'cpus', 'namespace', 'parent_namespace',
                            'load', 'samples'} and record['case'] == 'S03-UDP-BATCH-008'
            and record['commit'] == commit and record['sources'] == sources()
            and record['rule'] == RULE and record['flags'] == FLAGS and record['compiler'].startswith('rustc 1.99.1 ')
            and record['cpus'] == [0, 1, 2] and record['namespace'] != record['parent_namespace']
            and integer(record['repetition']) and record['repetition'] == repetition, 'trial provenance differs')
    rows = record['samples']
    require(len(rows) == 72, 'incomplete schedule')
    groups = {policy: [] for policy in (*controls, candidate)}
    for index, (row, policy) in enumerate(zip(rows, schedule(repetition), strict=True)):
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
        if candidate != 'shards':
            for field in ('calls', 'send_attempts', 'copied_bytes'):
                result[policy]['median_'+field] = median(r['counters'][field] for r in samples)
        if policy != candidate:
            result[candidate+'_vs_'+policy] = compare(samples, groups[candidate])
    if candidate == 'grouped64':
        result['stalled'] = stalled_summary(record['stalled'], repetition)
    result['cpu_pressure_percent'] = 100*sum(r['some_us'] for r in rows)/sum(r['elapsed_us'] for r in rows)
    return result


def reports(folder=FOLDER, hashes=HASHES):
    for index, expected in enumerate(hashes):
        path = folder/f'run-{index}.json'
        require(digest(path) == expected, 'UDP capture changed')
        yield json.loads(path.read_bytes())


def replay(folder, hashes, *, candidate='shards'):
    runs = list(reports(folder, hashes))
    artifacts = runs[0]['artifacts']
    require(all(r['artifacts'] == artifacts for r in runs), 'adapter changed between schedules')
    results = [summarize(record, i, candidate=candidate) for i, record in enumerate(runs)]
    require(results == json.loads((folder/'summary.json').read_bytes()), 'UDP comparison differs')
    return artifacts


if __name__ == '__main__':
    controls = replay(FOLDER, HASHES)
    tuned = replay(COMPACT_FOLDER, COMPACT_HASHES, candidate='compact')
    require(all(tuned[name] == files for name, files in controls.items()), 'historical controls changed')
    capacity = replay(GROUPED64_FOLDER, GROUPED64_HASHES, candidate='grouped64')
    for folder in (capture.WORK, compact.WORK):
        require(tuned[folder.name] == capacity[folder.name], 'capacity control changed')
    print('S03-UDP-BATCH-008 verified 576 timed processes and 72 stalled bursts. No target credit.')
