#!/usr/bin/env python3
"""Verify the frozen original Q047 role/enable observations, without running .NET."""

import json
from pathlib import Path

from compare_feed_transitions import controls, validate
from compare_policy_lists import require
from replay_interrupted_feed import sha

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s04/feed-status/original-transitions-02105809.json'
REPORT_SHA256 = '66bd427520d01ae702a5d7c4eb4ad1f4aa7d623306a3fa12b5e00dd7451d0686'
SOURCE = '021058094d9ada8aa2f9fc56bfa298da5554d9fa'


def verify(report_path=REPORT):
    raw = report_path.read_bytes()
    require(sha(raw) == REPORT_SHA256, 'original transition publication digest differs')
    report = json.loads(raw)
    provenance = report['provenance']
    require(provenance['source_commit'] == SOURCE and provenance['sdk'] == '10.0.405'
            and provenance['runtime'] == '10.0.16', 'original transition producer differs')
    for name, digest in provenance['source_sha256'].items():
        require(sha((ROOT / name).read_bytes()) == digest,
                f'original transition source differs: {name}')
    require(provenance['assembly_control']['assembly_control_rejected'] is True
            and provenance['assembly_control']['exit_code'] == -6
            and provenance['assembly_control']['stdout_sha256'] == sha(b'')
            and provenance['assembly_control']['expected_message']
            == 'Reference assembly digest mismatch: DnsServerCore',
            'original transition assembly control differs')
    frozen = provenance['frozen']
    require(frozen['source_commit'] == SOURCE and frozen['reference_processes'] == 20,
            'original transition frozen identity differs')
    require(len(provenance['executions']) == len(frozen['observation_sha256']) == 10,
            'original transition execution set differs')
    for run, execution in zip(report['runs'], provenance['executions'], strict=True):
        observation = {key: value for key, value in run.items() if key != 'repeat'}
        digest = sha((json.dumps(observation, indent=2) + '\n').encode())
        name = f"{run['mode']}-{run['repeat']}.json"
        require(execution['mode'] == run['mode'] and execution['repeat'] == run['repeat']
                and execution['output'] == name and execution['exit_code'] == 0
                and execution['sha256'] == frozen['observation_sha256'][name] == digest,
                'original transition frozen observation differs')
    return dict(**validate(report), controls_rejected=controls(report),
                source_commit=SOURCE, publication_sha256=REPORT_SHA256,
                review='Pending; preserves the earlier manual-URL-only approval.')


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
