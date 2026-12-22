"""Compare independent Q045 repetitions, then compare the Rust daemon with the pinned original."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from runtime_source import validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / 'evidence/s03/q045'
DESTINATIONS = {
    'wildcard4': ['127.0.0.2', '127.0.0.3'],
    'concrete4': ['127.0.0.2', '127.0.0.2'],
    'wildcard6': ['::1', 'fe80::53%1'],
}


def frozen_reference():
    data = (EVIDENCE / 'wildcard-udp-reference.json').read_bytes()
    require(hashlib.sha256(data).hexdigest() == '5960122e09ad7046bcbe00cbb37d73371a8cd3833ff7968ce1acaec316ecf27c',
            'pinned-original record changed')
    return json.loads(data)


def summarize(directory, actor):
    runs = []
    pids = []
    ephemeral_ports = []
    for repeat in ('a', 'b'):
        report = json.loads((directory / f'{actor}-{repeat}/report.json').read_text())
        require(report['actor'] == actor, 'wrong actor')
        pids.append([case.pop('pid') for case in report['cases']])
        for case in report['cases']:
            for row in case['replies']:
                if actor == 'reference' and case['case'] == 'wildcard6' and row['id'] == 101:
                    ephemeral_ports.append(row['port'])
                    row['port'] = 'ephemeral'
                row['wire_sha256'] = hashlib.sha256(bytes.fromhex(row.pop('wire'))).hexdigest()
            if actor == 'reference':
                for key in ('assemblies', 'runtime'):
                    value = case.pop(key)
                    require(report.setdefault(key, value) == value, 'inconsistent reference build')
        runs.append(report)
    require(runs[0] == runs[1], f'{actor} repetitions differ')
    result = dict(runs[0], process_ids=pids)
    if actor == 'reference':
        result['link_local_source_ports'] = ephemeral_ports
    return result


def compare(original, candidate):
    for actor, report in [('reference', original), ('rust', candidate)]:
        require(report['case'] == 'S03-UDP-DEST-001' and report['actor'] == actor, 'case identity')
        require([c['case'] for c in report['cases']] == list(DESTINATIONS), 'missing bind case')
        require(len(report['process_ids']) == 2 and all(len(p) == 3 for p in report['process_ids']),
                'missing independent process')
        pids = [pid for run in report['process_ids'] for pid in run]
        require(len(set(pids)) == 6, 'reused process')
        require(report['collision_exit'] == (2 if actor == 'reference' else 1), 'startup collision')
    validate_runtime_source(candidate['runtime_source'], ROOT, candidate['commit'], require_current=False)
    require(original['server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and original['library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db',
            'pinned source revision')
    low, high = original['ephemeral_port_range']
    ports = original['link_local_source_ports']
    require(len(ports) == 2 and all(low <= p <= high and p != 54053 for p in ports),
            'link-local reference source ports')
    manifest = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    require(original['assemblies'] == {k: v for k, v in manifest['build_sha256'].items() if k != 'Runner'},
            'reference assemblies')
    for ref, rust in zip(original['cases'], candidate['cases'], strict=True):
        case = ref['case']
        destinations = DESTINATIONS[case]
        for record in (ref, rust):
            require(record['destinations'] == destinations and record['peer_queries'] == 2
                    and record['shutdown_rebind'] is True, 'schedule, peer count or shutdown')
            require([r['id'] for r in record['replies']] == [101, 100], 'completion order')
        require(ref['context'] == [dict(id=100 + i, ip=dst.split('%')[0], port=54053)
                                   for i, dst in enumerate(destinations)], 'reference request context')
        if 'destination_counts' in ref:
            observed = {(row['ip'], row['port']): row['count'] for row in ref['destination_counts']}
            expected = Counter((row['ip'], row['port']) for row in ref['context'])
            require(len(observed) == len(ref['destination_counts']) and observed == expected,
                    'reference internal destination counts')
        require(ref['failed_source_binds'] == (['[fe80::53]:54053'] if case == 'wildcard6' else []),
                'reference source socket bind')
        require(rust['context_control'] is (case != 'concrete4'), 'Rust policy control')
        for original_reply, candidate_reply in zip(ref['replies'], rust['replies'], strict=True):
            i = original_reply['id'] - 100
            dst = destinations[i]
            scoped = '%' in dst
            require(original_reply['source'] == ('::1' if scoped else dst) and original_reply['scope'] == 0,
                    'original reply source')
            require(candidate_reply['source'] == dst.split('%')[0] and candidate_reply['scope'] == int(scoped),
                    'candidate reply source')
            require(original_reply['port'] == ('ephemeral' if scoped else 54053) and candidate_reply['port'] == 54053 and original_reply['flags'] == '8180'
                    and original_reply['address'] == f'192.0.2.{40 + i}' and original_reply['ttl'] == 60,
                    'original DNS result')
            # Both implementations must send identical DNS bytes.
            require({**candidate_reply, 'source': original_reply['source'], 'scope': original_reply['scope'],
                     'port': original_reply['port']}
                    == original_reply, 'DNS wire or source port differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    args = parser.parse_args()
    original, candidate = [summarize(args.run, actor) for actor in ('reference', 'rust')]
    compare(original, candidate)
    # A new capture cannot overwrite the version-controlled original.
    for actor, report in [('reference', original), ('rust', candidate)]:
        (args.run / f'wildcard-udp-{actor}.json').write_text(json.dumps(report, indent=2) + '\n')
    frozen = frozen_reference()
    for key in ('assemblies', 'server_commit', 'library_commit', 'collision_exit'):
        require(original[key] == frozen[key], f'pinned-original {key} differs')
    require([{k: v for k, v in case.items() if k != 'destination_counts'} for case in original['cases']]
            == frozen['cases'], 'pinned-original cases differ')
    print('Q045: two repetitions agree on each server. DNS bytes match. IPv6 link-local sources differ.')


if __name__ == '__main__':
    main()
