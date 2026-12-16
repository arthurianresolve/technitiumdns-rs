#!/usr/bin/env python3
"""Compare pinned bad-cache expiry packets and controlled peer work."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_validation import (
    expected_reply, packet, peer_matches, read_trials, same_record,
)


CONTROLS = (
    'post-expiry wire EDE changed',
    'post-expiry peer observation removed',
    'post-expiry peer question changed',
    'loaded assembly digest changed',
    'reused process',
)


def compare(first, second, inputs):
    require(inputs['case'] == 'S05-FORWARD-002'
            and inputs['variant'] == 'default-bad-cache-expiry'
            and [(row['scenario'], row['validation']) for row in inputs['trials']] == [
                ('altered_signature', True), ('wrong_delegation_key', True)]
            and [(row['phase'], row['cd']) for row in inputs['queries']] == [
                ('cold', False), ('warm', False), ('after_expiry', False)]
            and inputs['queries'][2]['delay_before_ms'] == 11250,
            'bad-cache expiry input matrix changed')
    observed_runs = []
    processes = set()
    provenance = None
    for captures in (first, second):
        require(len(captures) == 2, 'missing bad-cache expiry trial')
        trials = []
        for ((header, rows), peer), spec in zip(captures, inputs['trials'], strict=True):
            process = header['process']
            require(type(process) is int and process > 0 and process not in processes,
                    'bad-cache expiry capture reused a process')
            processes.add(process)
            actual_provenance = {field: header[field] for field in ('culture', 'observation_ms', 'assemblies')}
            if provenance is None:
                provenance = actual_provenance
            require(actual_provenance == provenance and provenance['culture'] == 'en-US'
                    and provenance['observation_ms'] == inputs['observation_ms'],
                    'bad-cache expiry provenance changed')
            require((header['scenario'], header['validation']) == (spec['scenario'], True)
                    and len(rows) == 3, 'bad-cache expiry trial identity changed')
            require(len(peer) >= 8, 'bad-cache expiry positive peer control missing')
            peer_matches(peer[:8], spec, inputs)
            expected_extra = [(inputs['name'] + '.', 1)]
            if spec['scenario'] == 'wrong_delegation_key':
                expected_extra.append((inputs['name'] + '.', 48))
            require(len(peer) == 8 + len(expected_extra),
                    'bad-cache expiry peer observation differs from phases')
            require([(row['name'], row['type']) for row in peer[8:]] == expected_extra,
                    'bad-cache expiry later peer question sequence changed')
            require(all(row['source'] == '127.0.0.1' and row['rd'] is True
                        and row['do'] is row['cd'] is True for row in peer[8:]),
                    'bad-cache expiry later peer metadata changed')
            require([row['peer_queries'] for row in rows[:2]] == [8, 8]
                    and rows[2]['peer_queries'] == len(peer),
                    'bad-cache expiry peer observation differs from phases')
            replies = []
            for offset, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True)):
                observed = packet(row, query, offset, inputs)
                expected = expected_reply(spec, query, offset, inputs, row['peer_queries'])
                require(same_record(observed, expected),
                        f"bad-cache expiry reply differs: {spec['scenario']} {query['phase']}")
                replies.append(observed)
            trials.append({'scenario': spec['scenario'], 'replies': replies, 'peer': peer})
        observed_runs.append(trials)
    require(observed_runs[0] == observed_runs[1], 'bad-cache expiry independent runs differ')
    return {'provenance': provenance, 'trials': observed_runs[0]}


def negative_controls(first, second, inputs):
    changed_ede = copy.deepcopy(second)
    changed_ede[0][0][1][2]['ede'][-1]['code'] ^= 1
    removed_peer = copy.deepcopy(second)
    del removed_peer[0][1][-1]
    changed_question = copy.deepcopy(second)
    changed_question[1][1][-1]['type'] = 1
    changed_digest = copy.deepcopy(second)
    changed_digest[0][0][0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (changed_ede, 'EDE observation differs from the wire'),
        (removed_peer, 'peer observation differs from phases'),
        (changed_question, 'later peer question sequence changed'),
        (changed_digest, 'provenance changed'),
        (first, 'reused a process'),
    )
    for label, (bad, expected) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, bad, inputs)
        except ValueError as error:
            require(expected in str(error), f'wrong rejection for {label}: {error}')
        else:
            raise ValueError(f'bad-cache expiry negative control accepted: {label}')


def validate_report(report, inputs):
    require(len(report['trials']) == len(inputs['trials']) == 2,
            'bad-cache expiry normalized trial count changed')
    for trial, spec in zip(report['trials'], inputs['trials'], strict=True):
        require(trial['scenario'] == spec['scenario'],
                'bad-cache expiry normalized scenario changed')
        peer = trial['peer']
        peer_matches(peer[:8], spec, inputs)
        extra = [(inputs['name'] + '.', 1)]
        if spec['scenario'] == 'wrong_delegation_key':
            extra.append((inputs['name'] + '.', 48))
        require([(row['name'], row['type']) for row in peer[8:]] == extra,
                'bad-cache expiry normalized peer questions changed')
        require([row['peer_queries'] for row in trial['replies']] == [8, 8, len(peer)]
                and len(peer) == 8 + len(extra),
                'bad-cache expiry normalized peer count changed')
        for offset, (reply, query) in enumerate(zip(trial['replies'], inputs['queries'], strict=True)):
            require(same_record(reply, expected_reply(spec, query, offset, inputs, reply['peer_queries'])),
                    'bad-cache expiry normalized reply changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = read_trials(args.run, inputs)
    result = compare(first, second, inputs)
    negative_controls(first, second, inputs)
    validate_report(result, inputs)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-validation-failure-expiry-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print('Bad-cache expiry capture processes:',
          ', '.join(str(capture[0][0]['process']) for run in (first, second) for capture in run))
    print('Post-expiry peer counts:',
          ', '.join(str(trial['replies'][2]['peer_queries']) for trial in result['trials']))
    print(f'{len(CONTROLS)} negative controls rejected')


if __name__ == '__main__':
    main()
