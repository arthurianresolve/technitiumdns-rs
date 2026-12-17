#!/usr/bin/env python3
"""Check the reviewed signed-negative reference projection without .NET."""

import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_negative_proof import (
    CONTROLS, canonical_key, check_canonical_oracle, expected_reply,
)
from compare_resolver_validation_dual_signature import expected_assemblies


ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'evidence/s05/resolver-negative-proof-inputs.json'
REFERENCE = ROOT / 'evidence/s05/resolver-negative-proof-reference.json'


def main():
    check_canonical_oracle()
    inputs = json.loads(INPUT.read_bytes())
    report = json.loads(REFERENCE.read_bytes())
    require(report['input_sha256'] == hashlib.sha256(INPUT.read_bytes()).hexdigest()
            and report['controls_rejected'] == list(CONTROLS),
            'signed-negative reference inputs or controls changed')
    provenance = report['provenance']
    loaded = {row['identity'].split(', ', 1)[0]: row['sha256']
              for row in provenance['assemblies']}
    require(len(provenance['assemblies']) == 4
            and loaded == expected_assemblies(inputs)
            and provenance['culture'] == 'en-US'
            and provenance['observation_ms'] == inputs['observation_ms'],
            'signed-negative reference provenance changed')
    require(len(report['trials']) == len(inputs['trials']) == 4,
            'signed-negative reference trial count changed')
    for actual, trial in zip(report['trials'], inputs['trials'], strict=True):
        name = trial.get('name', inputs['name'])
        require(actual['scenario'] == trial['scenario'] and actual['name'] == name
                and len(actual['replies']) == len(inputs['queries']) == 4,
                'signed-negative reference trial identity changed')
        for index, (reply, query) in enumerate(zip(actual['replies'], inputs['queries'], strict=True)):
            require(reply['id'] == inputs['first_id'] + index
                    and reply['phase'] == query['phase'],
                    'signed-negative reference reply identity changed')
            expected_reply(trial['scenario'], query['phase'], reply)
            proof = reply['nsec']
            require(proof == ([{
                'owner': 'lab.example.com',
                'next': ('ns' if trial['scenario'] in ('nodata', 'bad_denial') else 'z')
                        + '.lab.example.com',
                'types': [2, 6, 46, 47, 48],
            }] if reply['authority'] else []),
                    'signed-negative reference NSEC proof changed')
            if trial['scenario'] in ('nxdomain', 'bad_nxdomain') and proof:
                require(canonical_key(proof[0]['owner']) < canonical_key(name)
                        < canonical_key(proof[0]['next'])
                        and canonical_key(proof[0]['owner'])
                        < canonical_key('*.lab.example.com')
                        < canonical_key(proof[0]['next']),
                        'signed-negative reference canonical interval changed')
        require(len(actual['peer']) == 8
                and all(row['source'] == '127.0.0.1' for row in actual['peer'])
                and actual['peer'][0]['name'] == name + '.'
                and actual['peer'][0]['type'] == 1,
                'signed-negative reference peer trace changed')
    print('Reviewed signed-negative reference: 4 trials, 16 replies, 7 controls')


if __name__ == '__main__':
    main()
