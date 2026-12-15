#!/usr/bin/env python3
"""Reconcile two isolated Q022 refresh and restart runs against the peer schedule."""

import argparse
import copy
from email.utils import parsedate_to_datetime
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from policy_list_peer import FIRST_MODIFIED


def digest(content):
    return hashlib.sha256(content.encode()).hexdigest()


def state_key(row):
    return row['backend'], row['variant'], row['stage']


def request_key(row):
    return row['backend'], row['variant'], row['feed'], row['request']


def restored_check_time(previous, current):
    # The original write rounds 100 ns ticks to milliseconds through a double.
    return current is not None and current % 10000 == 0 and abs(previous - current) <= 5001


def read_run(run_path, inputs):
    refresh, refresh_rows = read_capture(run_path / 'refresh.jsonl')
    restart, restart_rows = read_capture(run_path / 'restart.jsonl')
    processes = [row.pop('process') for row in (refresh, restart)]
    require(refresh == restart, 'reference provenance drift after restart')
    require(len(refresh['assemblies']) == 4 and refresh['culture'] == 'en-US', 'incomplete process provenance')
    require(len(refresh_rows) == 4 * len(inputs['variants']), 'wrong refresh state count')
    require(len(restart_rows) == 2 * len(inputs['variants']), 'wrong restart state count')
    states = {state_key(row): row for row in refresh_rows + restart_rows}
    requests = [json.loads(row) for row in (run_path / 'peer.jsonl').read_text().splitlines()]
    peer = {request_key(row): row for row in requests}
    require(len(states) == len(refresh_rows) + len(restart_rows), 'duplicate refresh state')
    require(len(peer) == len(requests), 'duplicate HTTP request record')
    verified = set()
    for backend in ('core', 'advanced'):
        for variant, responses in inputs['variants'].items():
            previous_check = None
            persisted_files = [None, None]
            for index, stage in enumerate(('initial', 'updated', 'restart'), start=1):
                row = states[(backend, variant, stage)]
                require([rule['name'] for rule in row['matched']] == inputs['names'], 'incomplete membership')
                for rule in row['matched']:
                    sources = rule['sources']
                    require(sources in ([], ['A'], ['B'], ['A', 'B']) and rule['blocked'] == bool(sources), 'invalid attribution')
                require([item['feed'] for item in row['files']] == ['A', 'B'], 'missing per-feed cache state')
                if backend == 'core':
                    last_check = row['last_check_ticks']
                    if stage == 'restart':
                        require(restored_check_time(previous_check, last_check), 'core check time drifted beyond legacy persistence precision')
                    else:
                        require(row['checked_now'] is True and last_check is not None, 'core check time was unobserved')
                        require(previous_check is None or previous_check < last_check, 'core check time failed to advance')
                    previous_check = last_check
                for feed_index, current in enumerate(row['files']):
                    feed = current['feed']
                    previous = persisted_files[feed_index]
                    key = (backend, variant, feed, index)
                    should_request = stage != 'restart' or (backend == 'advanced' and feed == 'B' and previous['digest'] is None)
                    if should_request:
                        observed = peer[key]
                        verified.add(key)
                        status = 200 if feed == 'A' else responses['initial' if stage == 'initial' else 'update']
                        require(observed['status'] == status, 'peer did not serve the scheduled status')
                        header = FIRST_MODIFIED if stage == 'updated' and previous['digest'] is not None else None
                        require(observed['conditional'] == header, 'conditional request disagrees with prior cache state')
                        if status == 200:
                            if feed == 'A':
                                content = inputs['a_initial' if stage == 'initial' else 'a_update']
                            else:
                                content = inputs['b_initial'] if stage == 'initial' or responses['body'] == 'initial' else responses['body']
                            require(current['digest'] == digest(content), 'downloaded bytes disagree with the feed')
                            modified = parsedate_to_datetime(observed['last_modified']).strftime('%Y-%m-%dT%H:%M:%S.0000000Z')
                            require(current['modified'] == modified, 'file time disagrees with the served Last-Modified')
                        elif previous is None:
                            require(current['digest'] is None and current['modified'] is None, 'file appeared despite initial HTTP error')
                        else:
                            require(current == previous, 'unchanged or failed feed altered the cache')
                    else:
                        require(current == previous, 'restart altered the prior cache')
                    persisted_files[feed_index] = current
    require(verified == peer.keys(), 'unexpected HTTP activity')
    for row in states.values():
        if row.pop('last_check_ticks') is not None:
            row['check_time_observed'] = True
    return {
        'provenance': refresh,
        'states': [states[key] for key in sorted(states)],
        'http': [peer[key] for key in sorted(peer)],
    }, processes


def compare(first, second):
    left, first_processes = first
    right, second_processes = second
    require(len(set(first_processes + second_processes)) == 4, 'expected four distinct processes')
    require(left == right, 'observed refresh or restart state differs')
    return left


def write_report(path, result):
    # Keep one line per stable state or exchange so individual changes are reviewable.
    sections = {key: result.pop(key) for key in ('states', 'http')}
    metadata = json.dumps(result, indent=2).removesuffix('\n}')
    tables = [f'  "{key}": [\n' + ',\n'.join('    ' + json.dumps(row) for row in rows) + '\n  ]'
              for key, rows in sections.items()]
    path.write_text(metadata + ',\n' + ',\n'.join(tables) + '\n}\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [read_run(args.run / f'config-{capture}', inputs) for capture in ('a', 'b')]
    result = compare(first, second)
    changed = copy.deepcopy(second)
    target = next(row for row in changed[0]['states'] if state_key(row) == ('core', 'error-with-cache', 'updated'))
    marker = next(rule for rule in target['matched'] if rule['name'] == 'shared.lab.example.com')
    marker['sources'].remove('B')
    require(not restored_check_time(10_000, 20_000), 'timestamp drift control escaped the persistence bound')
    for control, expected in ((changed, 'state differs'), (first, 'four distinct processes')):
        try:
            compare(first, control)
        except ValueError as error:
            require(expected in str(error), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'negative control accepted: {expected}')
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['case'] = inputs['case']
    result['controls_rejected'] = ['removed retained B attribution with aggregate answer unchanged', 'reused original processes', 'one millisecond check-time drift']
    print(f"{len(result['states'])} matching states and {len(result['http'])} matched HTTP exchanges per capture")
    print(f"Processes {first[1]} and {second[1]}")
    write_report(args.run / 'refresh-comparison.json', result)


if __name__ == '__main__':
    main()
