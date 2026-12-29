#!/usr/bin/env python3
"""Verify frozen original automatic feed observations without reference binaries."""

import json
from pathlib import Path

from compare_feed_automatic import controls, validate
from compare_policy_lists import require
from replay_interrupted_feed import sha

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s04/feed-status/original-automatic-915023c8.json'
REPORT_SHA256 = 'ff1a8b6a49e1f44537baf1cbe2406bd67bd6a48f9440447a9c8e444df4a31f0f'
SOURCE = '915023c8b3f03a7225579d25c4b577a1c44fb685'


def verify(report_path=REPORT):
    raw = report_path.read_bytes()
    require(sha(raw) == REPORT_SHA256, 'automatic publication digest differs')
    report = json.loads(raw)
    provenance = report['provenance']
    require(provenance['source_commit'] == SOURCE and provenance['sdk'] == '10.0.405'
            and provenance['runtime'] == '10.0.16', 'automatic producer differs')
    for name, digest in provenance['source_sha256'].items():
        require(sha((ROOT / name).read_bytes()) == digest, f'automatic source differs: {name}')
    control = provenance['assembly_control']
    require(control['assembly_control_rejected'] is True and control['exit_code'] == -6
            and control['stdout_sha256'] == sha(b'')
            and control['expected_message'] == 'Reference assembly digest mismatch: DnsServerCore',
            'automatic assembly control differs')
    frozen = provenance['frozen']
    require(frozen['source_commit'] == SOURCE and frozen['reference_processes'] == 20,
            'automatic frozen identity differs')
    require(len(provenance['executions']) == len(frozen['observation_sha256']) == 10,
            'automatic execution set differs')
    for run, execution in zip(report['runs'], provenance['executions'], strict=True):
        observation = {key: value for key, value in run.items() if key != 'repeat'}
        digest = sha((json.dumps(observation, indent=2) + '\n').encode())
        name = f"{run['mode']}-{run['repeat']}.json"
        require(execution['mode'] == run['mode'] and execution['repeat'] == run['repeat']
                and execution['output'] == name and execution['exit_code'] == 0
                and execution['sha256'] == frozen['observation_sha256'][name] == digest,
                'automatic frozen observation differs')
    return dict(**validate(report), controls_rejected=controls(report),
                source_commit=SOURCE, publication_sha256=REPORT_SHA256,
                review='Pending; preserves the earlier manual-URL-only approval.')


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
