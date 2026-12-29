"""Compare hash-pinned MI-003 reference observations with both Rust modes."""

import argparse
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from runtime_source import validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]

SCHEDULE = [('127.0.0.1', 'one-a.reuse.example.'), ('127.0.0.1', 'one-b.reuse.example.'),
            ('127.0.0.2', 'two-a.reuse.example.'), ('127.0.0.2', 'two-b.reuse.example.')]
CONNECTIONS = {'original': [1, 1, 1, 1], 'rust-default': [1, 2, 3, 4], 'rust-reuse': [1, 1, 2, 2]}


def expected_reference_files():
    manifest = json.loads((ROOT / 'evidence/s00/review-2026-12-15/reproduction.json').read_text())
    libraries = {name: digest for name, digest in manifest['build_sha256'].items()
                 if name.startswith('TechnitiumLibrary')}
    return libraries | expected_assemblies()


def load_original(path, expected_sha256):
    raw = Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_sha256, 'original observation digest differs')
    return json.loads(raw)


def validate_run(run, mode):
    require(run['schema'] == 1 and run['case'] == 'S05-FORWARD-003' and run['mode'] == mode,
            'capture identity differs')
    require(run['namespace'] != run['outer_namespace'], 'capture did not isolate the network')
    require(type(run['process']) is int and run['process'] > 0, 'missing process identity')
    require(run['quiet_ms'] == 150 and run['peer_errors'] == [], 'quiet window or peer error differs')
    mapping = CONNECTIONS[mode]
    require(run['tls_connections'] == max(mapping), 'successful TLS connection count differs')
    require(run['live_tls_before_shutdown'] == {'original': 1, 'rust-default': 0, 'rust-reuse': 2}[mode]
            and run['live_tls_after_shutdown'] == 0, 'TLS ownership differs')
    require(len(run['handshakes']) == max(mapping), 'missing handshake observations')
    for ordinal, handshake in enumerate(run['handshakes'], 1):
        require(handshake['connection'] == ordinal and handshake['version'] in ('TLSv1.2', 'TLSv1.3')
                and type(handshake['resumed']) is bool, 'handshake identity differs')
    if mode == 'original':
        require(run['assemblies'] == expected_assemblies() and run['runtime'] == '10.0.16',
                'pinned reference assemblies or runtime differ')
        require(run['reference_files_sha256'] == expected_reference_files(),
                'available reference assembly files differ')
    else:
        require(len(run['daemon_sha256']) == 64, 'missing Rust executable identity')
    require(len(run['queries']) == 8 and len(run['peer_requests']) == 4, 'missing or extra query observation')
    for index, row in enumerate(run['queries']):
        source, name = SCHEDULE[index % 4]
        cold = index < 4
        require((row['phase'], row['source'], row['name'], row['id']) ==
                ('cold' if cold else 'warm', source, name, 8001 + index), 'client query order differs')
        require(row['flags'] == 0x8180 and row['rcode'] == 0 and row['answers'] == ['192.0.2.45']
                and row['answer_types'] == [1] and row['answer_classes'] == [1]
                and row['answer_owners'] == [name], 'client answer differs')
        require(len(row['ttl']) == 1 and (59 if cold else 55) <= row['ttl'][0] <= 60,
                'client TTL outside independently bounded schedule')
        require(row['authority_count'] == row['additional_count'] == 0 and row['edns'] == 0
                and row['edns_payload'] == 1232 and row['edns_flags'] == 0
                and row['edns_options'] == row['ede'] == [], 'client EDNS or sections differ')
        require(row['peer_delta'] == int(cold), 'cold miss or warm peer work differs')
    for index, row in enumerate(run['peer_requests']):
        require(row['connection'] == mapping[index] and row['name'] == SCHEDULE[index][1],
                'POST connection or question differs')
        require(row['remote'] == '127.0.0.1' and row['method'] == 'POST'
                and row['path'] == '/dns-query' and row['alpn'] == 'h2'
                and row['authority'] == 'peer.lab.example.com:8854'
                and row['content_type'] == row['accept'] == 'application/dns-message',
                'authenticated HTTP endpoint differs')
        require(row['flags'] == 0x100 and row['dnssec_ok'] is False
                and row['udp_payload'] == 1232 and row['question_type'] == row['question_class'] == 1
                and row['body_bytes'] == row['declared_length'] == 48, 'POST DNS body differs')


def compare(originals, defaults, reuse):
    processes = set()
    for mode, runs in [('original', originals), ('rust-default', defaults), ('rust-reuse', reuse)]:
        require(len(runs) == 2, 'two independent processes per mode are required')
        for run in runs:
            validate_run(run, mode)
            require(run['process'] not in processes, 'capture process identity reused')
            processes.add(run['process'])
    require(len({run['daemon_sha256'] for run in defaults + reuse}) == 1,
            'Rust modes used different daemon artifacts')
    require(len({run['runner_sha256'] for run in originals}) == 1,
            'reference runner changed across captures')
    return dict(client_replies=48, cold_posts=24, warm_posts=0,
                successful_tls_connections_per_run=dict(original=1, rust_default=4, rust_reuse=2),
                verdict='Client fields match within TTL bounds; connection counts intentionally differ. Review pending.')


def verify(directory, *, current=True):
    metadata = json.loads((directory / 'execution.json').read_text())
    expected_files = {f'{mode}-{repeat}.json' for mode in CONNECTIONS for repeat in (1, 2)}
    require(set(metadata['observation_sha256']) == expected_files, 'capture inventory differs')
    for name, digest in metadata['observation_sha256'].items():
        require(hashlib.sha256((directory / name).read_bytes()).hexdigest() == digest,
                f'observation digest differs: {name}')
    if current:
        validate_runtime_source(metadata['runtime_source'], ROOT, metadata['source_commit'])
        for path, digest in metadata['source_sha256'].items():
            require(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest,
                    f'capture source differs: {path}')
    originals = [load_original(directory / f'original-{repeat}.json',
                              metadata['observation_sha256'][f'original-{repeat}.json']) for repeat in (1, 2)]
    defaults = [json.loads((directory / f'rust-default-{repeat}.json').read_text()) for repeat in (1, 2)]
    reuse = [json.loads((directory / f'rust-reuse-{repeat}.json').read_text()) for repeat in (1, 2)]
    require({run['daemon_sha256'] for run in defaults + reuse} == {metadata['daemon_sha256']},
            'daemon artifact differs from build identity')
    require({run['runner_sha256'] for run in originals} == {metadata['runner_sha256']},
            'reference runner differs from build identity')
    return compare(originals, defaults, reuse)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--archived', action='store_true', help='check retained observations without current-source credit')
    args = parser.parse_args()
    print(json.dumps(verify(args.directory, current=not args.archived), indent=2))


if __name__ == '__main__':
    main()
