"""Verify the frozen S03/S05 branch observations and S15 peer-work trials."""
import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from runtime_source import validate_runtime_source


DECISION_FILES = {'default': 'doq-cache-default-b83dc4c.json', 'dnscrypt': 'doq-cache-dnscrypt-e7c102b.json'}


def check_perf(shaped, mixed, previous, candidate):
    for report, scenario in ((shaped, 'doq'), (mixed, 'cache')):
        require(report['case'] == 'S15-IO-001' and report['scenario'] == scenario
                and report['baseline_sha256'] == previous and report['candidate_sha256'] == candidate
                and len(report['runs']) == 4, 'unexpected S15 binary or run set')
    for index, active in enumerate((False, True, True, False)):
        run = shaped['runs'][index]
        require(run['reuse'] is active and run['seed'] == 712 + index // 2
                and (run['matched'], run['recovery']) == (512, 8)
                and run['qdisc']['packets'] > run['qdisc']['drops'] > 0
                and 0 < run['p50_us'] <= run['p99_us'] <= run['max_us'],
                'missing DoQ impairment, recovery or timing observations')
        run = mixed['runs'][index]
        require(run['binary_sha256'] == (candidate if active else previous)
                and len(run['cycles']) == 64 and run['matched'] == 64 * 544
                and all(row['replies'] == 544 and row['hot_peer_calls'] == int(not active)
                        and row['peer_queries'] == 543 + row['hot_peer_calls']
                        and 0 < row['rss_kib'] <= run['peak_kib'] for row in run['cycles']),
                'mixed-TTL cache pressure or upstream attribution differs')


def check_allocations(report, previous, candidate):
    require(report['case'] == 'S15-IO-001' and report['baseline_sha256'] == previous
            and report['candidate_sha256'] == candidate and report['observer'] == 'libmemusage.so',
            'unrecognized allocation trial')
    workloads = [('primed', 0, 0), ('warm', 32, 0), ('cold', 32, 32)]
    expected = [(scenario, *work) for order in (workloads, workloads[::-1])
                for scenario in ('fifo', 'expiry', 'doq-default', 'doq-reuse') for work in order]
    observed = [(row['scenario'], row['work'], row['replies'], row['upstream']) for row in report['runs']]
    require(observed == expected and all(row['allocated_bytes'] > row['allocation_calls'] > 0
            for row in report['runs']), 'allocation phase order, peer attribution or totals differ')


def check_socket(report, candidate):
    require(report['binary_sha256'] == candidate and len(report['runs']) == 2, 'wrong socket trial set')
    traffic = {'authority': 0, 'policy': 0, 'warm': 0, 'cold': 8, 'negative': 0, 'mixed': 2}
    for run in report['runs']:
        for name, sends in traffic.items():
            require(run[name] == [dict(offered=8, replies=8, upstream=sends, unanswered_ids=[])] * 16,
                    f'{name}: incorrect socket replies or peer attribution')
        for name, limit in [('single', 16), ('distributed', 128)]:
            observed = [(r['offered'], r['replies'], r['upstream'], len(r['unanswered_ids'])) for r in run[name]]
            require(observed == [(n, min(n, limit), min(n, limit), int(n > limit))
                                 for n in (limit - 1, limit, limit + 1)], f'{name}: wrong admission boundary')
        require(run['recovery'] == [dict(offered=1, replies=1, upstream=1, unanswered_ids=[])],
                'admission failed to recover')


def check_decisions(report, feature):
    observed = report['observations']['cases']
    require(report['features'] == feature and len(observed) == 24
            and set(observed) == set(report['raw_sha256'])
            and all(len(hashes) == 2 and all(len(bytes.fromhex(value)) == 32 for value in hashes)
                    for hashes in report['raw_sha256'].values()), 'incorrect release case or profile set')
    require(observed['stream-prewrite'] == dict(exit=0, ready=True, accepted=2,
                peer_queries=[[1, 1]], rcodes=[2, 0])
            and observed['stream-postwrite'] == dict(exit=0, ready=True, accepted=1,
                peer_queries=[[0, 0]], rcodes=[2])
            and observed['doq-peer-cap']['matched_reply_and_peer_counts'] == [[1, 1], [1, 0], [1, 1], [1, 1]],
            'stream retry or peer admission evidence changed')

    def check(file, line, column, expected):
        owners = [s for s in report['occurrences'] if Path(s['file']).name == file
                  and s['span'][:2] == [line, column] and s['counts']]
        require(len(owners) == 1, f'{file}:{line}:{column}: ambiguous active symbol')
        site, = owners
        require(0 <= site['symbol'] < len(report['symbols']) and all(
            site['counts'].get(case, [0, 0]) == counts for case, counts in expected.items()),
            f'{file}:{line}:{column}: branch observation differs')
    check('main.rs', 292, 8, {'bare': [0, 1], 'missing-config': [1, 0]})
    check('main.rs', 292, 21, {'bare': [0, 0], 'doq-single': [0, 1], 'missing-config': [1, 0]})
    check('lib.rs', 1939, 31, {'doq-default': [0, 2], 'doq-pooled': [2, 0]})
    check('doq_client.rs', 164, 28, {'doq-pooled': [1, 1], 'doq-expiry': [0, 2]})
    check('doq_client.rs', 167, 16, {'doq-capacity': [1, 16]})
    check('doq_client.rs', 200, 27, {'stream-prewrite': [1, 1], 'stream-postwrite': [0, 0]})
    check('doq_client.rs', 217, 12, {'doq-pooled': [1, 0], 'doq-restart': [0, 1]})
    check('doq_client.rs', 243, 9, {'stream-valid': [1, 0], 'stream-short-prefix': [0, 1]})
    for line, col, case in ((246, 8, 'stream-length'), (247, 12, 'stream-short-dns'),
                            (248, 12, 'stream-wrong-id')):
        check('doq_client.rs', line, col, {'stream-valid': [0, 1], case: [1, 0]})
    check('pool.rs', 281, 15, {'native-fill': [0, 2], 'native-entry': [1, 2], 'native-byte': [0, 3]})
    check('pool.rs', 281, 53, {'native-fill': [0, 2], 'native-entry': [0, 2], 'native-byte': [1, 2]})
    check('pool.rs', 283, 16, {'native-ordered': [0, 1], 'native-short': [1, 0]})
    check('pool.rs', 283, 41, {'native-short': [1, 0], 'native-multivictim': [1, 1]})
    check('pool.rs', 286, 24, {'native-short': [0, 1], 'native-aged': [1, 0]})
    check('pool.rs', 296, 16, {'native-short': [1, 0], 'native-aged': [0, 1]})


def check_query_bounds(report, feature, instrumented, daemon):
    require(report['case'] == 'S05-FORWARD-005' and report['features'] == feature
            and report['artifacts']['daemon'] == daemon and report['artifacts']['probe'] != daemon
            and report['toolchain'] == ('nightly-2026-11-09' if instrumented else '1.99.1')
            and report['repetitions'] == 2 and set(report['trials']) == {'pooled', 'one-shot'},
            'unexpected DoQ API capture configuration')
    groups = {
        ('InvalidData silent', 'T---'): {'empty', 'short'},
        ('contacted', 'FFFF'): {'minimum', 'maximum'},
        ('InvalidData silent', 'FT--'): {'oversized'},
        ('InvalidData silent', 'FFT-'): {'id-low', 'id-high', 'expired-id'},
        ('TimedOut silent', 'FFFT'): {'expired'},
    }
    for trials in report['trials'].values():
        require(set(trials) == set.union(*groups.values()), 'missing DoQ API boundary')
        for (result, vector), cases in groups.items():
            for case in cases:
                row = trials[case]
                require(row['result'] == result, f'{case}: DoQ guard outcome differs')
                if instrumented:
                    require(report['symbol'].endswith('11check_query') and row['vector'] == vector
                            and len(row['profiles']) == 2
                            and all(len(bytes.fromhex(digest)) == 32 for digest in row['profiles']),
                            f'{case}: DoQ guard profile differs')
                else:
                    require(set(row) == {'result'}, 'unexpected MSRV coverage attribution')


def verify(root):
    folder = root / 'evidence'
    perf = folder / 's15/doq-cache-qualification'
    old_profile = json.loads((folder / 's15/doq-cache-profile-68700e9.json').read_bytes())['samples']
    binary = {s['scenario']: s['binary_sha256'] for s in old_profile}
    check_perf(json.loads((perf / 'netem.json').read_bytes()), json.loads((perf / 'mixed-ttl.json').read_bytes()),
               binary['cache-before'], binary['doq-reuse'])
    check_allocations(json.loads((perf / 'allocations.json').read_bytes()), binary['cache-before'], binary['doq-reuse'])
    check_socket(json.loads((perf / 'socket-recovery.json').read_bytes()), binary['doq-reuse'])
    msrv = json.loads((perf / 'msrv-replays.json').read_bytes())
    require(set(msrv) == set(DECISION_FILES) and msrv['default']['binary_sha256'] == binary['doq-reuse']
            and msrv['dnscrypt']['binary_sha256'] != binary['doq-reuse'], 'wrong MSRV binary set')
    profiles = []
    for feature, name in DECISION_FILES.items():
        revision = Path(name).stem.split('-')[-1]
        report = json.loads((folder / 's03' / name).read_bytes())
        require(report['source_commit'].startswith(revision), 'wrong instrumented build revision')
        for commit, records in ((report['source_commit'], report['source_sha256']),
                                ('2481c9a537e140f1b27e8cb713b8013872d51df1', report['driver_sha256'])):
            for path, digest in records.items():
                data = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root)
                require(hashlib.sha256(data).hexdigest() == digest, f'{path}: wrong capture source')
        validate_runtime_source(report['runtime_source'], root, report['source_commit'])
        require(report['observations']['peer_sha256'] == binary['doq-reuse'], 'wrong peer build')
        check_decisions(report, feature)
        replay = msrv[feature]
        require(replay['repetitions'] == 2 and replay['peer_sha256'] == binary['doq-reuse']
                and replay['cases'] == report['observations']['cases'], 'MSRV replay differs from release cases')
        for label, digest in [('msrv', replay['binary_sha256']), ('llvm', report['observations']['binary_sha256'])]:
            data = json.loads((folder / 's03/doq-query-bounds' / f'{label}-{feature}.json').read_bytes())
            commit = data['source_commit']
            validate_runtime_source(data['runtime_source'], root, commit)
            for path, checksum in data['source_sha256'].items():
                contents = subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=root)
                require(hashlib.sha256(contents).hexdigest() == checksum, f'{path}: wrong DoQ boundary source')
            check_query_bounds(data, feature, label == 'llvm', digest)
        profiles.append(report)
    require(profiles[0]['observations']['binary_sha256'] != profiles[1]['observations']['binary_sha256']
            and profiles[0]['observations']['cases'] == profiles[1]['observations']['cases'],
            'feature configurations or their outcomes differ')
