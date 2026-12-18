#!/usr/bin/env python3
"""Compare independent original TCP-forwarder replies to unsolicited ECS."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs_unsolicited import compare, negative_controls, CONTROLS

DOT_CONTROLS = ('removed TLS handshake', 'changed TLS name')
DOQ_CONTROLS = ('removed QUIC connection', 'changed QUIC ALPN')


def require_dot(trial):
    require(trial['tls_handshakes'] == 1 and trial['tls_names'] == ['localhost'],
            'unsolicited ECS DoT handshake differs')


def require_doq(trial):
    require(trial['quic_connections'] == 1 and trial['alpn'] == 'doq',
            'unsolicited ECS DoQ connection differs')


def main(transport='tcp'):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    path = {'tcp': 'DnsServer UDP/TCP Forwarder',
            'dot': 'DnsServer UDP/DoT Forwarder',
            'doq': 'DnsServer UDP/DoQ Forwarder'}[transport]
    if transport == 'dot':
        for capture in (first, second):
            require_dot(capture[1][0])
    if transport == 'doq':
        for capture in (first, second):
            require_doq(capture[1][0])
    result = compare(first, second, inputs, path)
    negative_controls(first, second, inputs, path)
    controls = list(CONTROLS)
    if transport == 'dot':
        for field, value in (('tls_handshakes', 0), ('tls_names', ['wrong.example'])):
            bad = copy.deepcopy(second[1][0])
            bad[field] = value
            try:
                require_dot(bad)
            except ValueError as error:
                require('DoT handshake differs' in str(error),
                        'unsolicited ECS DoT control failed for wrong reason')
            else:
                raise ValueError(f'unsolicited ECS DoT control accepted: {field}')
        controls.extend(DOT_CONTROLS)
    if transport == 'doq':
        for field, value in (('quic_connections', 0), ('alpn', 'h3')):
            bad = copy.deepcopy(second[1][0])
            bad[field] = value
            try:
                require_doq(bad)
            except ValueError as error:
                require('DoQ connection differs' in str(error),
                        'unsolicited ECS DoQ control failed for wrong reason')
            else:
                raise ValueError(f'unsolicited ECS DoQ control accepted: {field}')
        controls.extend(DOQ_CONTROLS)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = controls
    (args.run / f'resolver-ecs-unsolicited-{transport}-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One {transport.upper()} unsolicited ECS trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(controls)} negative controls rejected')


if __name__ == '__main__':
    main()
