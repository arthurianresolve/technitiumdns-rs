#!/usr/bin/env python3
"""Bound per-feed HTTP check activity inside original refresh and restart windows."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare import ROOT
from compare_policy_lists import read_capture, require
from compare_policy_refresh import (
    compare as compare_refresh, read_run, request_key, state_key, validate_reviewed_refresh,
)


UNIX_EPOCH_TICKS = 621355968000000000
QUIET_MS = 150
CONTROLS = (
    'shifted a feed request before its check window',
    'removed a feed timing observation',
    'reported a response before its request',
    'reused an original process',
)
SOURCE_FILES = (
    'tools/reference/capture_policy_lists.sh',
    'tools/reference/policy_list_peer.py',
    'tools/reference/PolicyLists/Program.cs',
    'tools/reference/PolicyLists/RefreshCases.cs',
    'tools/reference/PolicyLists/PolicyLists.csproj',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/compare_policy_refresh.py',
    'tools/reference/compare_policy_check_time.py',
)
SCOPE = 'Per-feed HTTP check windows; no original per-feed internal check clock was observed.'


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_digests():
    return {name: sha(ROOT / name) for name in SOURCE_FILES}


def check_capture(run, inputs, processes, windows=None, timing=None):
    windows = windows if windows is not None else rows(run / 'timing-refresh.jsonl') + rows(run / 'timing-restart.jsonl')
    timing = timing if timing is not None else rows(run / 'peer-timing.jsonl')
    windows_by_key = {(row['backend'], row['variant'], row['stage']): row for row in windows}
    timing_by_key = {request_key(row): row for row in timing}
    _, refresh = read_capture(run / 'refresh.jsonl')
    _, restart = read_capture(run / 'restart.jsonl')
    states = {state_key(row): row for row in refresh + restart}
    requests = {request_key(row): row for row in rows(run / 'peer.jsonl')}
    require(len(windows_by_key) == len(windows) == len(states), 'missing or duplicated check window')
    require(len(timing_by_key) == len(timing) == len(requests), 'missing or duplicated feed timing observation')
    require(timing_by_key.keys() == requests.keys(), 'feed timing does not identify every HTTP request')
    stage_events = {key: [] for key in states}
    events = {}
    for key, event in timing_by_key.items():
        backend, variant, feed, number = key
        stage = ('initial', 'updated', 'restart')[number - 1] if number in (1, 2, 3) else None
        stage_key = backend, variant, stage
        require(stage_key in windows_by_key, 'feed timing belongs to no check window')
        window = windows_by_key[stage_key]
        received = event['received_unix_ns']
        responded = event['responded_unix_ns']
        require(type(received) is type(responded) is int and received > 0 and responded >= received,
                'feed response precedes its request')
        start = window['started_ticks']
        action_end = window['action_ended_ticks']
        receive_ticks = UNIX_EPOCH_TICKS + received // 100
        response_ticks = UNIX_EPOCH_TICKS + responded // 100
        require(start <= receive_ticks <= response_ticks <= action_end,
                'feed request lies outside its check window')
        stage_events[stage_key].append(key)
        events[key] = {
            'received_after_start_100ns': receive_ticks - start,
            'response_after_request_100ns': response_ticks - receive_ticks,
            'action_end_after_response_100ns': action_end - response_ticks,
        }
    stages = {}
    for key, state in states.items():
        window = windows_by_key[key]
        backend, _, stage = key
        process = processes[1 if stage == 'restart' else 0]
        start, action_end, end = (window[field] for field in
                                  ('started_ticks', 'action_ended_ticks', 'ended_ticks'))
        require(window['process'] == process and window['backend'] == backend
                and window['variant'] == key[1] and window['stage'] == stage
                and window['quiet_ms'] == QUIET_MS
                and all(type(value) is int for value in (start, action_end, end))
                and start <= action_end < end and end - action_end >= 140 * 10_000,
                'check window provenance or quiet interval differs')
        clock = state['last_check_ticks']
        if backend == 'core' and stage != 'restart':
            require(type(clock) is int and start <= clock <= action_end,
                    'aggregate Core clock lies outside its check window')
        else:
            require(clock is None if backend == 'advanced' else type(clock) is int,
                    'unexpected original check clock observation')
        stages[key] = {
            'http_requests': len(stage_events[key]),
            'aggregate_core_clock_in_window': backend == 'core' and stage != 'restart',
            'quiet_ms': QUIET_MS,
            'action_duration_100ns': action_end - start,
            'aggregate_clock_after_start_100ns': clock - start if backend == 'core' and stage != 'restart' else None,
            'observed_quiet_100ns': end - action_end,
        }
    return stages, events


def compare(first, second, inputs):
    baseline = compare_refresh(first[:2], second[:2])
    baseline['case'] = inputs['case']
    validate_reviewed_refresh(baseline, inputs)
    stages = [first[2], second[2]]
    events = [first[3], second[3]]
    variable = {'action_duration_100ns', 'aggregate_clock_after_start_100ns', 'observed_quiet_100ns'}
    invariant = lambda rows: {key: {field: value for field, value in row.items()
                                    if field not in variable} for key, row in rows.items()}
    require(invariant(stages[0]) == invariant(stages[1]),
            'check activity differs between reference processes')
    require(events[0].keys() == events[1].keys(), 'feed timing keys differ between captures')
    return baseline, stages, events


def capture(run, inputs):
    baseline, processes = read_run(run, inputs)
    stages, events = check_capture(run, inputs, processes)
    return baseline, processes, stages, events


def negative_controls(run, inputs, first):
    baseline, processes, stages, events = first
    windows = rows(run / 'timing-refresh.jsonl') + rows(run / 'timing-restart.jsonl')
    timing = rows(run / 'peer-timing.jsonl')
    shifted = copy.deepcopy(timing)
    affected = shifted[0]
    window = next(row for row in windows if (row['backend'], row['variant'], row['stage']) ==
                  (affected['backend'], affected['variant'], 'initial'))
    affected['received_unix_ns'] = (window['started_ticks'] - UNIX_EPOCH_TICKS - 1_000_000) * 100
    removed = timing[:-1]
    reversed_response = copy.deepcopy(timing)
    reversed_response[0]['responded_unix_ns'] = reversed_response[0]['received_unix_ns'] - 1
    for changed, expected in ((shifted, 'outside its check window'),
                              (removed, 'missing or duplicated feed timing observation'),
                              (reversed_response, 'response precedes its request')):
        try:
            check_capture(run, inputs, processes, windows, changed)
        except ValueError as error:
            require(expected in str(error), f'check-time control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'check-time control accepted: {expected}')
    try:
        compare((baseline, processes, stages, events), (baseline, processes, stages, events), inputs)
    except ValueError as error:
        require('four distinct processes' in str(error), f'process control failed for the wrong reason: {error}')
    else:
        raise ValueError('check-time control accepted reused processes')


def validate_report(report, inputs, frozen):
    require(report['case'] == inputs['case'] and report['input_sha256'] ==
            sha(ROOT / 'evidence/s04/list-refresh-inputs.json')
            and report['baseline_sha256'] == sha(ROOT / 'evidence/s04/list-refresh-reference.json')
            and report['source_sha256'] == source_digests()
            and report['provenance'] == frozen['provenance']
            and report['scope'] == SCOPE
            and report['controls_rejected'] == list(CONTROLS),
            'submitted check-time provenance differs')
    processes = report['reference_processes']
    require(len(processes) == 2 and all(len(pair) == 2 for pair in processes)
            and all(type(pid) is int and pid > 0 for pair in processes for pid in pair)
            and len({pid for pair in processes for pid in pair}) == 4,
            'submitted check-time processes are not independent')
    expected_stages = {state_key(row) for row in frozen['states']}
    expected_http = {request_key(row): row for row in frozen['http']}
    stages = {(row['backend'], row['variant'], row['stage']): row for row in report['stages']}
    events = {request_key(row): row for row in report['http']}
    require(len(stages) == len(report['stages']) and stages.keys() == expected_stages
            and len(events) == len(report['http']) and events.keys() == expected_http.keys(),
            'submitted check-time stage or feed event set differs')
    expected_counts = dict.fromkeys(expected_stages, 0)
    for backend, variant, _, number in expected_http:
        expected_counts[(backend, variant, ('initial', 'updated', 'restart')[number - 1])] += 1
    for key, row in stages.items():
        backend, _, stage = key
        has_clock = backend == 'core' and stage != 'restart'
        require(row['http_requests'] == expected_counts[key]
                and row['aggregate_core_clock_in_window'] is has_clock
                and row['quiet_ms'] == QUIET_MS,
                'submitted check-time activity or clock category differs')
        for duration, clock, quiet in zip(row['action_duration_100ns_by_capture'],
                                          row['aggregate_clock_after_start_100ns_by_capture'],
                                          row['observed_quiet_100ns_by_capture'], strict=True):
            require(type(duration) is int and 0 <= duration <= 100_000_000
                    and type(quiet) is int and 1_400_000 <= quiet <= 50_000_000
                    and ((type(clock) is int and 0 <= clock <= duration) if has_clock else clock is None),
                    'submitted check-time bound or clock position differs')
        require(len(row['action_duration_100ns_by_capture']) == 2,
                'submitted check-time needs two capture windows')
    for key, row in events.items():
        expected = expected_http[key]
        require(all(row[field] == expected[field] for field in ('status', 'conditional', 'last_modified')),
                'submitted feed HTTP response differs from the frozen reference')
        backend, variant, _, number = key
        stage = ('initial', 'updated', 'restart')[number - 1]
        durations = stages[(backend, variant, stage)]['action_duration_100ns_by_capture']
        require(len(row['timing_by_capture']) == 2, 'submitted feed needs two timing observations')
        for timing, duration in zip(row['timing_by_capture'], durations, strict=True):
            require(set(timing) == {'received_after_start_100ns', 'response_after_request_100ns',
                                   'action_end_after_response_100ns'}
                    and all(type(value) is int and value >= 0 for value in timing.values())
                    and timing['response_after_request_100ns'] > 0
                    and sum(timing.values()) == duration,
                    'submitted feed timing disagrees with its action window')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [capture(args.run / f'config-{label}', inputs) for label in ('a', 'b')]
    baseline, stages, events = compare(first, second, inputs)
    negative_controls(args.run / 'config-a', inputs, first)
    report = {
        'case': inputs['case'],
        'input_sha256': hashlib.sha256(input_bytes).hexdigest(),
        'baseline_sha256': sha(ROOT / 'evidence/s04/list-refresh-reference.json'),
        'source_sha256': source_digests(),
        'provenance': baseline['provenance'],
        'reference_processes': [first[1], second[1]],
        'scope': SCOPE,
        'stages': [dict(zip(('backend', 'variant', 'stage'), key),
                        **{field: item for field, item in value.items() if field not in
                           ('action_duration_100ns', 'aggregate_clock_after_start_100ns', 'observed_quiet_100ns')},
                        action_duration_100ns_by_capture=[stages[0][key]['action_duration_100ns'],
                                                          stages[1][key]['action_duration_100ns']],
                        aggregate_clock_after_start_100ns_by_capture=[
                            stages[0][key]['aggregate_clock_after_start_100ns'],
                            stages[1][key]['aggregate_clock_after_start_100ns']],
                        observed_quiet_100ns_by_capture=[stages[0][key]['observed_quiet_100ns'],
                                                        stages[1][key]['observed_quiet_100ns']])
                   for key, value in sorted(stages[0].items())],
        'http': [dict(zip(('backend', 'variant', 'feed', 'request'), key),
                      **{field: baseline['http'][index][field] for field in ('status', 'conditional', 'last_modified')},
                      timing_by_capture=[events[0][key], events[1][key]])
                 for index, key in enumerate(sorted(events[0]))],
        'controls_rejected': list(CONTROLS),
    }
    validate_report(report, inputs, json.loads((ROOT / 'evidence/s04/list-refresh-reference.json').read_text()))
    (args.run / 'check-time-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"{len(report['stages'])} check windows and {len(report['http'])} feed exchanges per capture; "
          f'{len(CONTROLS)} controls rejected')


if __name__ == '__main__':
    main()
