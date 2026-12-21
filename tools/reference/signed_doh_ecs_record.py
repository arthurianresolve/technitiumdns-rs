"""Offline comparison of authenticated HTTP/2 captures to the reviewed IPv4 ECS fixtures."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

from compare_policy_lists import require
from runtime_source import validate_runtime_source


BASE = Path(__file__).resolve().parents[2] / 'evidence/s05'
ROOT = BASE.parents[1]
INPUT = BASE / 'resolver-validation-ecs-inputs.json'
ORIGINAL = BASE / 'resolver-validation-ecs-reference.json'
RUST = BASE / 'resolver-validation-ecs-native-candidate-a.json'
HOST = 'peer.lab.example.com'
CLIENT_FIELDS = ('id', 'phase', 'cd', 'ad', 'rcode', 'answers', 'reply_ecs', 'addresses',
                 'signatures', 'ede', 'peer_queries')
PEER_FIELDS = ('type', 'source', 'cd', 'do', 'ecs_request', 'ecs_response')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def observation_digest(replies, peer):
    data = json.dumps([replies, peer], sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(data).hexdigest()


def verify(record):
    spec, original, candidate = [json.loads(p.read_bytes()) for p in (INPUT, ORIGINAL, RUST)]
    commit = record['source_commit']
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit)
    for path, oid in record['source_trees'].items():
        require(oid == subprocess.check_output(['git', 'rev-parse', f'{commit}:{path}'],
                                               cwd=ROOT, text=True).strip(), 'capture source differs')
    require(set(record['source_trees']) == {'tools/reference', 'tools/resolver-spike'}
            and record['case'] == spec['case'] and record['crypto_version'] == '43.0.0'
            and record['fixture_sha256'] == {p.name: sha(p) for p in (INPUT, ORIGINAL, RUST)}
            and set(record['binary_sha256']) == {'daemon', 'peer', 'runner'}
            and all(len(bytes.fromhex(d)) == 32 for d in record['binary_sha256'].values()),
            'capture provenance differs')
    pairs = record['captures']
    require(len(pairs) == 2 and pairs[0]['namespace'] != pairs[1]['namespace'],
            'expected two isolated namespaces')
    pids, anchors = set(), set()
    for capture in pairs:
        require(len(capture['runs']) == 4, 'expected four trials per capture')
        for index, row in enumerate(capture['runs']):
            impl, baseline = ('original', original) if index < 2 else ('rust', candidate)
            expected = baseline['trials'][index % 2]
            fields = (*CLIENT_FIELDS, 'cache_lookup') if impl == 'original' else CLIENT_FIELDS
            replies = [{k: reply[k] for k in fields} for reply in expected['replies']]
            peer = [dict({k: event[k] for k in PEER_FIELDS}, transport='doh2', alpn='h2',
                         sni=HOST, listener=spec['peer']) for event in expected['peer']]
            require(row['implementation'] == impl and row['scenario'] == expected['scenario']
                    and row['observation_sha256'] == observation_digest(replies, peer),
                    'signed DoH client or peer observations differ')
            require(len(bytes.fromhex(row['anchor_sha256'])) == 32, 'invalid anchor digest')
            anchors.add(row['anchor_sha256'])
            pids.update([row['pid'], row['peer_pid']])
    require(len(anchors) == 8 and len(pids) == 16 and all(type(p) is int and p > 0 for p in pids),
            'process or anchor reused')


def combine(paths):
    captures = [json.loads(Path(path).read_bytes()) for path in paths]
    runs = []
    for capture in captures:
        trials = capture.pop('runs')
        for row in trials:
            row['observation_sha256'] = observation_digest(row.pop('replies'), row.pop('peer'))
        runs.append(dict(namespace=capture.pop('namespace'), runs=trials))
    require(captures[0] == captures[1], 'capture sources or binaries differ between runs')
    result = dict(captures[0], captures=runs)
    verify(result)
    return result


if __name__ == '__main__':
    print(json.dumps(combine(sys.argv[1:]), indent=2))
