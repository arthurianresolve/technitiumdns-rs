"""Check the two same-binary FIFO/SIEVE and question-backoff replays."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from capture_forwarder_trials import validate_pair
from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_source import validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
S05 = ROOT / 'evidence/s05'
FOLDER = S05 / 'forwarder-trials-056dcffc'
GROUP_SHA = 'b421fc6125a93d9cf8b6c2114117c0fe4c43d09ba3e9776aac10e46e9bc675ef'


def outcomes(report):
    """Keep ordered functional observations, excluding build and host measurements."""
    result = deepcopy(report)
    for run in result['cache']:
        del run['binary_sha256'], run['peak_rss_kib']
        for phase in run['phases'].values():
            del phase['p99_us']
    for schedule in result['backoff']:
        for row in schedule['rows']:
            del row['elapsed_us']
    return result


def compare(report, expected, binary):
    require(all(run['binary_sha256'] == binary for run in report['cache']),
            'forwarder release binary differs')
    require(same_record(outcomes(report), expected), 'cache or retry observations differ')


def verify():
    verify_group(ROOT, sorted(FOLDER.glob('*.json')), GROUP_SHA, 'forwarder trial refresh')
    build = json.loads((FOLDER / 'build.json').read_bytes())
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    for path, digest in build['inputs_sha256'].items():
        require(sha256((ROOT / path).read_bytes()).hexdigest() == digest,
                f'forwarder trial input changed: {path}')
    validate_pair(*(json.loads((S05 / f'forwarder-trials-reference-{part}.json').read_bytes())
                    for part in ('a', 'b')))
    prior = outcomes(json.loads((S05 / 'forwarder-trials-f81a7e3-same-binary.json').read_bytes()))
    for part in ('a', 'b'):
        compare(json.loads((FOLDER / f'run-{part}.json').read_bytes()), prior,
                build['stock']['binary_sha256'])


if __name__ == '__main__':
    verify()
    print('Both forwarder replays match the prior Rust schedule. Independent review remains open.')
