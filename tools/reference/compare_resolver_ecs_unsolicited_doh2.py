#!/usr/bin/env python3
"""Compare independent original DoH/2 replies to unsolicited ECS."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import read_capture, require
from compare_resolver_ecs_unsolicited import CONTROLS, compare, negative_controls


DOH_CONTROLS = ('changed HTTP version', 'changed HTTP path')


def require_doh(trial):
    require(len(trial['http']) == 1, 'unsolicited ECS DoH request count differs')
    request, = trial['http']
    require(request['version'] == 'HTTP/2' and request['method'] == 'POST'
            and request['path'] == '/dns-query' and request['host'] == 'localhost'
            and request['content_type'] == 'application/dns-message'
            and request['accept'] == 'application/dns-message',
            'unsolicited ECS DoH request differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    first, second = [read_capture(args.run / f'reference-{capture}.jsonl')
                     for capture in ('a', 'b')]
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    path = 'DnsServer UDP/DoH Forwarder'
    for capture in (first, second):
        require_doh(capture[1][0])
    result = compare(first, second, inputs, path)
    negative_controls(first, second, inputs, path)
    controls = list(CONTROLS)
    for field, value in (('version', 'HTTP/1.1'), ('path', '/wrong')):
        bad = copy.deepcopy(second[1][0])
        bad['http'][0][field] = value
        try:
            require_doh(bad)
        except ValueError as error:
            require('DoH request differs' in str(error),
                    'unsolicited ECS DoH control failed for wrong reason')
        else:
            raise ValueError(f'unsolicited ECS DoH control accepted: {field}')
    controls.extend(DOH_CONTROLS)
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = controls
    (args.run / 'resolver-ecs-unsolicited-doh2-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"One DoH/2 unsolicited ECS trial matched in processes {first[0]['process']} and {second[0]['process']}")
    print(f'{len(controls)} negative controls rejected')


if __name__ == '__main__':
    main()
