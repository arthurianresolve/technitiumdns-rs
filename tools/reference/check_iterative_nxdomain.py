"""Validate the minimized-NS NXDOMAIN regression without granting slice acceptance."""

import copy
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from replay_iterative_nxdomain import ROOT, WORKLOADS, expected
from runtime_source import validate_runtime_source


PHASES = ('cold', 'warm', 'cd', 'checked-after-cd', 'no-do')


def verify_cases(cases):
    require([(row['workload'], row['validate']) for row in cases]
            == [(workload, validate) for workload in WORKLOADS for validate in (False, True)],
            'iterative negative workload matrix differs')
    for row in cases:
        require(type(row['validate']) is bool
                and [item['phase'] for item in row['phases']] == list(PHASES),
                'iterative negative phase or validation state differs')
        previous = 0
        for item, phase in zip(row['phases'], PHASES, strict=True):
            cd, do = phase == 'cd', phase != 'no-do'
            rcode, ad, answers = expected(row['workload'], row['validate'], cd, do)
            require(type(item['rcode']) is int and item['rcode'] == rcode
                    and item['ad'] is ad and item['cd'] is cd
                    and item['answers'] == answers and type(item['tcp']) is bool,
                    'iterative negative client outcome differs')
            if not answers and rcode != 2:
                require(6 in item['authority'], 'iterative negative covering SOA missing')
            require(type(item['peer_queries']) is int and item['peer_queries'] > 0,
                    'iterative negative peer observation missing')
            if phase in ('warm', 'checked-after-cd', 'no-do'):
                require(item['peer_queries'] == previous, 'iterative negative warm peer work differs')
            previous = item['peer_queries']


def verify(record, *, require_current=True):
    commit = record.get('source_commit', '')
    require(record.get('schema') == 1 and record.get('case') == 'S05-NEG-MINIMIZED-001'
            and re.fullmatch('[a-f0-9]{40}', commit), 'iterative negative identity differs')
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT,
                           capture_output=True, check=False).returncode == 0,
            'iterative negative source is not an ancestor')
    validate_runtime_source(record.get('runtime_source'), ROOT, commit, require_current=require_current)
    tools = record.get('tools_trees', {})
    require(set(tools) == {'tools/reference', 'tools/resolver-spike'}, 'iterative replay tools missing')
    for path, oid in tools.items():
        require(oid == subprocess.check_output(['git', 'rev-parse', f'{commit}:{path}'],
                                               cwd=ROOT, text=True).strip(),
                'iterative replay tools differ from recorded source')
    require(all(re.fullmatch('[a-f0-9]{64}', record.get(key, ''))
                for key in ('daemon_sha256', 'peer_sha256')),
            'iterative negative executable identity differs')
    require(record['namespace'] != record['parent_namespace']
            and all(re.fullmatch(r'net:\[\d+\]', record[key])
                    for key in ('namespace', 'parent_namespace')),
            'iterative negative namespace identity differs')
    verify_cases(record['cases'])
    pids = [record['runner_pid'], *[row[key] for row in record['cases']
                                  for key in ('daemon_pid', 'peer_pid')]]
    require(all(type(pid) is int and pid > 0 for pid in pids)
            and len(set(pids)) == len(pids), 'iterative negative process reused')


def projection(record):
    return [{key: value for key, value in row.items() if key not in ('daemon_pid', 'peer_pid')}
            for row in record['cases']]


def verify_pair(first, second, *, require_current=True):
    for record in (first, second):
        verify(record, require_current=require_current)
    require(first['namespace'] != second['namespace'], 'iterative negative namespace reused')
    ids = lambda r: {r['runner_pid'], *[row[key] for row in r['cases'] for key in ('daemon_pid', 'peer_pid')]}
    require(ids(first).isdisjoint(ids(second)), 'iterative negative process reused across runs')
    require(all(first[key] == second[key] for key in (
                'source_commit', 'runtime_source', 'tools_trees', 'daemon_sha256', 'peer_sha256'))
            and projection(first) == projection(second), 'iterative negative independent outcomes differ')


def controls(first, second):
    def case(rows, workload, validate):
        return next(row for row in rows if row['workload'] == workload and row['validate'] is validate)

    for change in (
        lambda rows: rows.pop(),
        lambda rows: case(rows, 'nxdomain', False)['phases'][0].update(rcode=2),
        lambda rows: case(rows, 'bad_nxdomain', True)['phases'][0].update(rcode=3),
        lambda rows: rows[0]['phases'][1].update(peer_queries=rows[0]['phases'][1]['peer_queries'] + 1),
        lambda rows: rows[0]['phases'][0].update(ad=not rows[0]['phases'][0]['ad']),
        lambda rows: case(rows, 'nxdomain', False)['phases'][0].update(authority=[]),
    ):
        changed = copy.deepcopy(first['cases'])
        change(changed)
        try:
            verify_cases(changed)
        except ValueError:
            continue
        raise ValueError('iterative negative outcome control accepted')
    for change in (
        lambda r: r.update(runner_pid=first['runner_pid']),
        lambda r: r.update(namespace=first['namespace']),
        lambda r: r.update(daemon_sha256='0' * 64),
    ):
        changed = copy.deepcopy(second)
        change(changed)
        try:
            verify_pair(first, changed, require_current=False)
        except ValueError:
            continue
        raise ValueError('iterative negative independence control accepted')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    args = parser.parse_args()
    first, second = [json.loads(path.read_bytes()) for path in (args.first, args.second)]
    verify_pair(first, second)
    controls(first, second)
    print('Two source-bound iterative negative runs verified; nine controls rejected.')
