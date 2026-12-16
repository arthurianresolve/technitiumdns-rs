"""Check fresh original iterative captures independently of the Rust client."""
import hashlib
import json
from pathlib import Path
import sys

from compare_policy_lists import require
from compare_resolver_validation import (
    CONTROLS, compare, expected_reply, negative_controls, read_trials, same_record,
)


def expected_peer(trial, inputs):
    enabled = trial['validation']
    leaf = inputs['name'] + '.'
    rows = []

    def ask(address, name, kind):
        recursion = kind in (2, 48)
        rows.append(dict(listener=f'192.0.2.{address}:53', source=f'192.0.2.{address}',
                         rd=recursion, cd=enabled and recursion, ecs=False,
                         name=name, type=kind, **{'do': enabled}))

    ask(12, '.', 2)
    if enabled:
        ask(12, '.', 48)
    ask(12, 'com.', 1)
    for address, name, zone in [(13, 'example.com.', 'com.'), (14, leaf, 'example.com.'), (15, leaf, leaf)]:
        ask(address, name, 1)
        if enabled and (address != 15 or trial['scenario'] != 'insecure_delegation'):
            ask(address, zone, 48)
    return rows


def validate_trials(trials, inputs):
    scenarios = ('signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation')
    matrix = [dict(scenario=s, validation=v) for s in scenarios for v in (True, False)]
    queries = [dict(phase=p, cd=p == 'checking_disabled') for p in ('cold', 'warm', 'checking_disabled')]
    require(inputs['case'] == 'S05-ITERATIVE-ORIGINAL-001' and inputs['iterative'] is True
            and inputs['root'] == '192.0.2.12' and same_record(inputs['trials'], matrix)
            and same_record(inputs['queries'], queries) and len(trials) == len(matrix),
            'unexpected iterative matrix')
    for row, trial in zip(trials, matrix, strict=True):
        peer = expected_peer(trial, inputs)
        require(same_record(row['peer'], peer), f"unexpected iterative peer question sequence for {trial}")
        replies = []
        for offset, query in enumerate(queries):
            reply = expected_reply(trial, query, offset, inputs, len(peer))
            # Global validation off is distinct from a bypass on a conditional forwarder.
            if not trial['validation']:
                reply['ede'] = [item for item in reply['ede'] if item['code'] != 33]
            replies.append(reply)
        require(same_record(row, dict(**trial, peer=peer, replies=replies)), f'iterative result differs for {trial}')


def verify_report(report, inputs, provenance):
    require(hashlib.sha256(inputs).hexdigest() == report['input_sha256']
            and same_record(report['provenance'], provenance)
            and report['controls_rejected'] == list(CONTROLS), 'iterative provenance or controls differ')
    validate_trials(report['trials'], json.loads(inputs))


def main(directory, path):
    raw = path.read_bytes()
    inputs = json.loads(raw)
    runs = read_trials(directory, inputs)
    result = compare(*runs, inputs, validator=validate_trials)
    negative_controls(*runs, inputs, validator=validate_trials)
    result.update(input_sha256=hashlib.sha256(raw).hexdigest(), controls_rejected=list(CONTROLS))
    provenance = json.loads((path.parent / 'resolver-validation-reference.json').read_bytes())['provenance']
    verify_report(result, raw, provenance)
    (directory / 'resolver-iterative-comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print('Two independent captures agreed on 24 original replies and all four authorities.')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
