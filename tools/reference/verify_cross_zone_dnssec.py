"""Verify paired PowerDNS and Rust cross-zone DNSSEC observations offline."""

import argparse
import copy
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from replay_cross_zone_dnssec import (
    LINKS, OUTCOMES, PROJECT, REC_SHA, REC_VERSION, auth, check_reply,
)
from runtime_source import validate_runtime_source


ACTOR_PHASES = (
    ('recursor', 'cold'), ('ordinary', 'cold'), ('ordinary', 'warm'),
    ('strict', 'cold'), ('strict', 'warm'),
)
PEER_SOURCE = {'recursor': '127.0.0.23', 'ordinary': '127.0.0.22', 'strict': '127.0.0.22'}


def verify_trial(trial, *, require_refresh=False):
    refresh = ['udp', '127.0.0.23', '.', 'NS']
    if require_refresh or 'recursor_root_refreshes' in trial:
        require(trial.get('recursor_root_refreshes') == [refresh],
                'cross-zone root refresh missing or duplicated')
    rows = iter(trial['rows'])
    for start, end in LINKS:
        for label, terminal, rcode in OUTCOMES:
            name = f'{label}-{end}.{start}.test.'
            target = f'{terminal}.{end}.test.'
            reference = None
            for actor, phase in ACTOR_PHASES:
                row = next(rows, None)
                require(row is not None and (row['name'], row['actor'], row['phase']) == (name, actor, phase),
                        'cross-zone case order differs')
                reply = row['reply']
                check_reply(reply, start, end, label, name, target, rcode)
                require(not reply['ede'], 'cross-zone unexpected EDE')
                # The Recursor and Rust returned the same typed proof fields
                # for this schedule. Peer work differs by implementation.
                if actor == 'recursor':
                    reference = reply
                else:
                    require(reply == reference, 'cross-zone typed reply differs from Recursor')
                queries = row['peer_query_delta']
                if 'recursor_root_refreshes' in trial:
                    require(refresh not in queries, 'cross-zone root refresh counted twice')
                require(all(len(q) == 4 and q[0] in ('tcp', 'udp') and q[1] == PEER_SOURCE[actor]
                            for q in queries), 'cross-zone peer attribution differs')
                require(row['rust_peer_queries'] == ([] if actor == 'recursor' else queries),
                        'cross-zone Rust peer trace differs')
                if phase == 'warm':
                    require(not queries, 'cross-zone warm read made a peer request')
                else:
                    require(any(q[2:] == [name[:-1], 'A'] for q in queries),
                            'cross-zone cold read did not reach the authority')
    require(next(rows, None) is None, 'cross-zone report has extra rows')


def verify_pair(first, second, *, require_refresh=False):
    pids = []
    namespaces = set()
    for trial in (first, second):
        require(trial['case'] == 'S05-PQ-DNSSEC-002' and trial['before'] is False
                and trial['recursor_version'] == REC_VERSION and trial['recursor_sha256'] == REC_SHA
                and trial['authority_files_sha256'] == auth.FILES,
                'cross-zone peer or scenario identity differs')
        require(re.fullmatch(r'net:\[\d+\]', trial['namespace'])
                and re.fullmatch(r'net:\[\d+\]', trial['outer_namespace'])
                and trial['namespace'] != trial['outer_namespace']
                and trial['namespace'] not in namespaces, 'cross-zone namespaces differ')
        namespaces.add(trial['namespace'])
        commit = trial['source_commit']
        require(re.fullmatch('[a-f0-9]{40}', commit) and trial['runtime_source'] is not None
                and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                                   cwd=PROJECT, check=False, capture_output=True).returncode == 0,
                'cross-zone source identity differs')
        validate_runtime_source(trial['runtime_source'], PROJECT, commit, require_current=False)
        require(re.fullmatch('[a-f0-9]{64}', trial['daemon_sha256'])
                and trial['pdns_library_sha256']
                and all(re.fullmatch('[a-f0-9]{64}', digest) for digest in trial['pdns_library_sha256'].values()),
                'cross-zone daemon or libraries differ')
        require(len(trial['pids']) == 3, 'cross-zone process count differs')
        pids.extend(trial['pids'])
        verify_trial(trial, require_refresh=require_refresh)
    require(len(set(pids)) == 6 and all(type(pid) is int and pid > 0 for pid in pids),
            'cross-zone process reused')
    excluded = {'namespace', 'outer_namespace', 'pids'}
    require({k: v for k, v in first.items() if k not in excluded}
            == {k: v for k, v in second.items() if k not in excluded},
            'cross-zone repetitions differ')


def verify(first, second, *, require_refresh=False):
    verify_pair(first, second, require_refresh=require_refresh)

    def reject(expected, mutate):
        changed = copy.deepcopy(second)
        mutate(changed)
        try:
            verify_pair(first, changed, require_refresh=require_refresh)
        except ValueError as error:
            require(expected in str(error), f'cross-zone control rejected for wrong reason: {error}')
        else:
            raise ValueError(f'cross-zone control unexpectedly passed: {expected}')

    reject('cross-zone process reused', lambda bad: bad['pids'].__setitem__(0, first['pids'][0]))
    reject('cross-zone peer attribution differs',
           lambda bad: bad['rows'][0]['peer_query_delta'][0].__setitem__(1, PEER_SOURCE['strict']))
    reject('cross-zone warm read made a peer request',
           lambda bad: add_warm_query(bad['rows']))
    reject('cross-zone typed reply differs from Recursor',
           lambda bad: bad['rows'][1]['reply'].update(size=12))
    if require_refresh:
        reject('cross-zone root refresh missing', lambda bad: bad.pop('recursor_root_refreshes'))
        reject('cross-zone root refresh counted twice',
               lambda bad: bad['rows'][0]['peer_query_delta'].extend(bad['recursor_root_refreshes']))


def add_warm_query(rows):
    row = next(row for row in rows if row['phase'] == 'warm')
    query = ['udp', PEER_SOURCE[row['actor']], row['name'][:-1], 'A']
    row['peer_query_delta'].append(query)
    row['rust_peer_queries'].append(query)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    args = parser.parse_args()
    verify(json.loads(args.first.read_bytes()), json.loads(args.second.read_bytes()))
