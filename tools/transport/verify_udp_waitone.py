"""Verify the dedicated UDP receiver experiments and recompute every paired decision."""

from copy import deepcopy
import hashlib
import json
import subprocess
from statistics import median

import udp_buffered_trial as buffered
import udp_waitone_trial as original
import udp_poll_trial as polling
import udp_poll_queue_trial as combined
import udp_poll_tuned_trial as tuned
from evaluate_udp_replies import FLAGS, MODES, ROOT, RULE, digest
from verify_udp_batch import integer, require
from verify_udp_queue import compare, validate_row

TRIALS = {
    original: (
        'S03-UDP-BATCH-005', 'ac022d638730e7224806f935f873ec371c9bfc29',
        'b13bf8fc0feb9c6366cf0752db4a687a120979d3419b2efba6a43da06581b911',
        'c0236f6ed72d2f054b7b652502566f2f2e014d240ec83a5e403001964fba04b5',
        ('29edddf901beae20eea3cf4d72cfa01234c3975e2a0485778e24736247908797',
         '2bd9d362251a7b0448f2a53e79c8cbda299bc607dee70a51a4009c596afd2fba',
         'b3609811365ce015b810ad527b0f07982fd78f64c113e853e700a2b858fb2f36',
         'af249f564b9c6f2ea51b120e915b132ddfcda2829dd90c5527ef1860611b624c')),
    buffered: (
        'S03-UDP-BATCH-006', '36a013bbc309f6db17df8dd4cece7312b5788102',
        '620e3c9179c7d57dbab326fb4d9da622494c34b07add331d4ddf8a12f6dfe1f3',
        '247ce1f065a5eeb2486dd671b806c3bd200db42e105115c91c6b4e091592a992',
        ('7cae7b4a4eca87b2d0b92d676666d756a51705e3554ed623ea2a3836772abbfa',
         'b153455bcae52d73636d3b194d4f5c47aeee433d38da384aef6d8bb821da6152')),
    polling: (
        'S03-UDP-BATCH-007', 'e23a87089c59a338486cd44884c47b8cf833bb44',
        '37168f7b9326be97d2d62184e108e0ab7974af7e777afc4aa153106a0bc280f9',
        '0f85b7613805bf409c168df6f4d4313678e7f85b7eff93fd30ee8ced6f893727',
        ('88c9e4707eb5553f0a789d0a152ed478938cad0bda301cd1d7bfc99107409809',
         '120c76faf740d1ea357801f56ce6cc3740f59bdc64d78a52863e7ca536520922')),
    combined: (
        'S03-UDP-BATCH-008', 'fa19afac65d431fa21ce1a0a0e348551d5b9925f',
        '5f9939700137fcb1dbe539a4ba316f2b4019532ed4fdf8f99c295b3ae5daad55',
        'f53ddb19e76a8147451cfd52ce4ba9910f77c87d4b44721c606f7ad27d89878c',
        ('9992237827fdd85a185dd907c7d0cbf2f94b959cd671e3d562275d9228a5633c',
         '68c6effc07e6bf1b8c7292801bda691bf07dd5c53a83ef0d58e0812a3f76f315')),
    tuned: (
        'S03-UDP-BATCH-012', '71cde74ea886a553100a7c6d35db253648577598',
        'af64041681bcb034139eee76cb14f76b7ad3d2ca11f79d3f95dd7db0e048fcc1',
        'f53ddb19e76a8147451cfd52ce4ba9910f77c87d4b44721c606f7ad27d89878c',
        ('f062a6a892e256d0291682692876250108cd27f0b5d8a3c7ee0eab6f67cc4429',
         'bcf670c9c1a733d01e3e8a72eff7061cbc87fdab4bc7b51285a7853f3b003a7c')),
}
POLL_TRIALS = (polling, combined, tuned)
SOURCE_MAP_HASHES = {
    original: ('d65cff2772da3474bc68d3374513c4894b9d27eaf667cd65047bd4cc9148a79f',
               'd65cff2772da3474bc68d3374513c4894b9d27eaf667cd65047bd4cc9148a79f'),
    buffered: ('74df9c6404b09aad9d674a0dcdcf36f52e05df5800352517823dea44c223d611',
               '74df9c6404b09aad9d674a0dcdcf36f52e05df5800352517823dea44c223d611'),
    polling: ('b71ea8adf355c8498f949b734ca4cc64871fdba1eba58168583c27517623d302',
              'b71ea8adf355c8498f949b734ca4cc64871fdba1eba58168583c27517623d302'),
    combined: ('5aadad340a8691b17412d36f9b7413b2b4214595c3eb1f86ecabc7a03ce7f889',
               '5aadad340a8691b17412d36f9b7413b2b4214595c3eb1f86ecabc7a03ce7f889'),
    tuned: ('e115d938b973091fd0ef4a1261c08e5ac4c7fb10f348ca1d8943df145d99355d',
            'e115d938b973091fd0ef4a1261c08e5ac4c7fb10f348ca1d8943df145d99355d'),
}


def source_hashes_at(commit, paths):
    """Hash the declared inputs at their recorded commit, not the live checkout."""
    exists = subprocess.run(['git', 'cat-file', '-e', f'{commit}^{{commit}}'], cwd=ROOT,
                            capture_output=True, check=False)
    if exists.returncode != 0:
        return None
    result = {}
    for path in sorted(paths):
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0, f'source missing at recorded commit: {path}')
        result[path] = hashlib.sha256(blob.stdout).hexdigest()
    return result


def provenance(record, repetition, case, commit, sources, binary, main, kernel):
    require(set(record) == {'case', 'repetition', 'rule', 'commit', 'sources', 'binary', 'adapter_main',
                            'compiler', 'flags', 'kernel', 'machine', 'python', 'cpus', 'namespace',
                            'parent_namespace', 'load', 'samples'}
            and record['case'] == case and integer(record['repetition'])
            and record['repetition'] == repetition and record['rule'] == RULE
            and record['commit'] == commit and record['sources'] == sources
            and record['binary'] == binary and record['adapter_main'] == main
            and record['flags'] == FLAGS and record['compiler'].startswith('rustc 1.99.1 ')
            and record['namespace'] != record['parent_namespace'] and record['cpus'] == [0, 1, 2]
            and record['kernel'] == kernel and record['machine'] == 'x86_64'
            and record['python'] == '3.13.5', 'trial provenance or scope differs')


def validate(record, repetition, trial):
    case, commit, binary, main, _ = TRIALS[trial]
    # The repeat kept the original executable and inputs. Its checkout also
    # contained the separate larger-queue harness.
    if trial is original and repetition >= 2:
        commit = TRIALS[buffered][1]
    repetition %= 2
    kernel = '6.12.122+deb13-cloud-amd64' if trial is tuned else '6.12.121+deb13-cloud-amd64'
    source_map_hash = hashlib.sha256(json.dumps(record['sources'], sort_keys=True,
                                                separators=(',', ':')).encode()).hexdigest()
    require(source_map_hash == SOURCE_MAP_HASHES[trial][repetition], 'recorded source map differs')
    sources = source_hashes_at(commit, trial.sources().keys())
    if sources is None:
        sources = record['sources']
    provenance(record, repetition, case, commit, sources, binary, main, kernel)
    rows = record['samples']
    require(len(rows) == 72, 'incomplete schedule')
    for index, (row, policy) in enumerate(zip(rows, trial.schedule(repetition), strict=True)):
        counts = row['counters'].copy()
        singles = counts.pop('singletons', None)
        timeouts = counts.pop('timeouts', None)
        misses = 0
        if trial in POLL_TRIALS:
            polls = counts.pop('polls', None)
            hits = counts.pop('hits', None)
            require(integer(polls) and integer(hits) and integer(singles) and
                    ((policy == 'poll' and 0 < hits <= singles and hits < polls < counts['calls']) or
                     (policy != 'poll' and polls == hits == 0)), 'speculative receive counters differ')
            misses = polls - hits
        queue = 'double' if trial in (buffered, combined, tuned) and policy != 'copy' else 'default'
        mode = MODES[0 if policy in ('copy', 'double-copy') else 1]
        validate_row(dict(row, counters=counts), queue, mode, index)
        require(row['policy'] == policy and integer(singles) and integer(timeouts),
                'receipt policy or counters differ')
        if policy in ('waitone', 'poll'):
            # Successful receives include the truncated control and stop marker.
            # Interrupted and timed-out calls do not carry a datagram.
            packets = counts['received'] + 2
            width = counts['max_batch']
            batches = counts['calls'] - timeouts - singles - misses
            require(1 < width <= 16 and 0 < singles <= packets - width and batches > 0
                    and packets - singles <= batches * width, 'batch and singleton counts disagree')
        else:
            require(singles == timeouts == 0, 'dedicated counters reported by control')


def summarize(record, repetition, trial):
    validate(record, repetition, trial)
    second = {original: 'reuse', buffered: 'double-copy', polling: 'waitone',
              combined: 'double-copy', tuned: 'double-copy'}[trial]
    candidate = 'poll' if trial in POLL_TRIALS else 'waitone'
    groups = {p: [r for r in record['samples'] if r['policy'] == p]
              for p in ('copy', second, candidate)}
    result = {}
    for policy, rows in groups.items():
        stats = dict(median_replies_s=median(r['profiles']['saturation']['correct_per_s'] for r in rows),
                     median_low_p99_us=median(r['profiles']['low']['p99_us'] for r in rows),
                     median_receive_calls=median(r['counters']['calls'] for r in rows),
                     median_singletons=median(r['counters']['singletons'] for r in rows),
                     timeouts=sum(r['counters']['timeouts'] for r in rows),
                     listener_drops={p: sum(r['drops'][p][0] for r in rows) for p in ('saturation', 'overload')},
                     client_drops=sum(sum(d[1:]) for r in rows for d in r['drops'].values()))
        if policy != 'copy':
            stats['vs_copy'] = compare(groups['copy'], rows)
        if trial in POLL_TRIALS:
            stats['polls'] = sum(r['counters']['polls'] for r in rows)
            stats['hits'] = sum(r['counters']['hits'] for r in rows)
        if policy == candidate:
            stats[f'vs_{second}'] = compare(groups[second], rows)
        result[policy] = stats
    return result


def controls(record, repetition, trial):
    changes = (lambda r, c, b: r['samples'].pop(),
               lambda r, c, b: r.update(production_approved=True),
               lambda r, c, b: r['rule'].update(paired_median_low_p99_max=1.1),
               lambda r, c, b: r.update(binary='0'*64),
               lambda r, c, b: r['sources'].__setitem__(next(iter(r['sources'])), '0'*64),
               lambda r, c, b: c.update(policy='reuse'),
               lambda r, c, b: c['counters'].update(singletons=0),
               lambda r, c, b: c['counters'].update(timeouts=True),
               lambda r, c, b: c['counters'].update(timeouts=c['counters']['calls']),
               lambda r, c, b: c['counters'].update(max_batch=1),
               lambda r, c, b: c['counters'].update(queue=0),
               lambda r, c, b: b['counters'].update(singletons=1),
               lambda r, c, b: c['profiles']['saturation'].update(correct_per_s=1),
               lambda r, c, b: c['drops']['overload'].pop())
    if trial in POLL_TRIALS:
        changes += (lambda r, c, b: c['counters'].update(polls=True),
                    lambda r, c, b: c['counters'].update(hits=0),
                    lambda r, c, b: c['counters'].update(hits=c['counters']['polls']),
                    lambda r, c, b: b['counters'].update(polls=1))
    candidate = 'poll' if trial in POLL_TRIALS else 'waitone'
    for change in changes:
        altered = deepcopy(record)
        rows = altered['samples'][:3]
        change(altered, next(r for r in rows if r['policy'] == candidate),
               next(r for r in rows if r['policy'] == 'copy'))
        try:
            validate(altered, repetition, trial)
        except ValueError:
            continue
        raise ValueError('invalid dedicated UDP evidence credited')


def verify(trial):
    folder = ROOT/'evidence/s03'/f'{trial.WORK.name}-evaluation'
    summaries = []
    for i, expected in enumerate(TRIALS[trial][-1]):
        path = folder/f'run-{i}.json'
        require(digest(path) == expected, 'dedicated UDP capture changed')
        report = json.loads(path.read_bytes())
        summaries.append(summarize(report, i, trial))
        controls(report, i, trial)
    require(summaries == json.loads((folder/'summary.json').read_bytes()), 'dedicated UDP summary differs')


if __name__ == '__main__':
    for experiment in TRIALS:
        verify(experiment)
    print('S03-UDP-BATCH-005–008 and 012 verified with pinned captures and mutation controls.')
