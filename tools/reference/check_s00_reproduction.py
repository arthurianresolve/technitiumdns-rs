#!/usr/bin/env python3
"""Check a fresh S00 capture against the reviewed frozen reference."""

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / '.reference/evidence'
REVIEW = ROOT / 'evidence/s00/review-2026-12-15'
RUNNER_SHA256 = '81917d07cbba091ca0f0f5f8497008d9bdb1e32378aa9395a3e170a48178e115'


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify():
    accepted = json.loads((REVIEW / 'reproduction.json').read_text())
    build = json.loads((CAPTURE / 'build.json').read_text())
    require(sha256(ROOT / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl') == accepted['seed_sha256'],
            'TTL seed bytes changed')
    require(build['source'] == accepted['source'], 'pinned source or ledger differs')
    require(build['sdk'] == '10.0.405', 'reference SDK differs')
    require(build['runner_sha256'] == RUNNER_SHA256, 'runner binary differs')
    require(sha256(ROOT / 'tools/reference/Runner/bin/Release/net10.0/Runner.dll') == RUNNER_SHA256,
            'runner file differs from build manifest')
    hashes = {row['name']: row['sha256'] for row in build['assemblies']}
    require(hashes == {name: digest for name, digest in accepted['build_sha256'].items()
                       if name not in ('DnsServerCore', 'Runner')}, 'reference libraries differ')
    require(build['server']['sha256'] == accepted['build_sha256']['DnsServerCore'],
            'reference server binary differs')
    for row in build['assemblies']:
        require(sha256(ROOT / '.reference' / row['path']) == row['sha256'] and
                sha256(ROOT / '.reference' / row['server_copy']) == row['sha256'],
                f"reference library file differs: {row['name']}")
    require(sha256(ROOT / '.reference' / build['server']['path']) == build['server']['sha256'],
            'reference server file differs from build manifest')
    rebuilt = json.loads((CAPTURE / 'rebuild.json').read_text())
    binaries = {str(ROOT / '.reference' / row['path']): row['sha256']
                for row in [*build['assemblies'], build['server']]}
    require(rebuilt['matched'] == len(binaries) == 6 and rebuilt['before'] == rebuilt['after'] == binaries,
            'reference rebuild differs')
    expected = REVIEW / 'ttl-expected.jsonl'
    expected_bytes = expected.read_bytes()
    require(sha256(expected) == accepted['comparison']['reference_sha256'],
            'frozen TTL expectation differs')
    processes = []
    for label in ('a', 'b'):
        require((CAPTURE / f'capture-{label}.jsonl').read_bytes() == expected_bytes,
                f'reference TTL capture {label} differs')
        process = json.loads((CAPTURE / f'process-{label}.json').read_text())
        require({row['name']: row['sha256'] for row in process['loaded']} == hashes,
                f'reference process {label} loaded another assembly')
        require(process['ttl_binding']['sha256'] == hashes['TechnitiumLibrary.Net'],
                f'reference TTL process {label} loaded another library')
        processes.append(process['process_id'])
    require(all(type(pid) is int and pid > 0 for pid in processes) and
            processes[0] != processes[1], 'reference capture reused a process')
    comparison = json.loads((CAPTURE / 'comparison.json').read_text())
    require(comparison['matches'] == 24 and
            comparison['reference_sha256'] == accepted['comparison']['reference_sha256'] and
            len(comparison['controls']) == 4 and
            {row['control'] for row in comparison['controls'] if row['rejected']} ==
            {'one-second', 'missing-id', 'duplicate-id', 'error-to-value'},
            'reference comparison or controls differ')
    control = json.loads((CAPTURE / 'assembly-control.json').read_text())
    require(control['rejected'] and control['before_capture'] and control['exit'] != 0
            and control['stdout_bytes'] == 0 and not (CAPTURE / 'rejected-process.json').exists(),
            'assembly identity control differs')
    return {'matches': 24, 'controls_rejected': 5,
            'reference_sha256': sha256(expected), 'runner_sha256': RUNNER_SHA256,
            'server_sha256': build['server']['sha256']}


if __name__ == '__main__':
    print(json.dumps(verify(), sort_keys=True))
