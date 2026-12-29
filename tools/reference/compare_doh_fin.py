"""Verify paired active-FIN observations; report diagnostic differences separately."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

from compare_doh_reuse import expected_reference_files
from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from runtime_source import validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
MODES = ('original', 'rust-default', 'rust-reuse')
PROTOCOLS = {'tls12': ('TLSv1_2', 'TLSv1.2'), 'tls13': ('TLSv1_3', 'TLSv1.3')}
PHASES = [('prime', 'prime.fin.example.', True), ('fin', 'held.fin.example.', True),
          ('recovery', 'recovery.fin.example.', True), ('recovery-warm', 'recovery.fin.example.', False),
          ('failed-key-refetch', 'held.fin.example.', True), ('failed-key-warm', 'held.fin.example.', False)]
MAPPINGS = {'original': [1, 1, 2, 2], 'rust-default': [1, 2, 3, 4], 'rust-reuse': [1, 1, 2, 2]}


def validate_run(run, mode, protocol):
    require(type(run['schema']) is int and run['schema'] == 1 and run['case'] == 'S05-FORWARD-003' and run['mode'] == mode
            and run['protocol'] == PROTOCOLS[protocol][0], 'capture identity differs')
    require(run['namespace'] != run['outer_namespace'], 'network isolation missing')
    require(type(run['process']) is int and run['process'] > 0, 'process identity missing')
    require(run['quiet_ms'] == 150 and run['failure_expiry_wait_ms'] == 10200,
            'observation windows differ')
    require(run['fin_failure_bound_ms'] == 2000 and run['fin_result_before_deadline'] is True,
            'FIN result did not precede the request deadline')
    require(type(run['live_tls_after_shutdown']) is int and type(run['live_tls_before_shutdown']) is int,
            'TLS ownership samples must be measured integers')
    require(run['peer_errors'] == [] and run['live_tls_after_shutdown'] == 0, 'peer did not quiesce')
    mapping = MAPPINGS[mode]
    require(run['tls_connections'] == max(mapping)
            and run['live_tls_before_shutdown'] == (0 if mode == 'rust-default' else 1),
            'TLS ownership or count differs')
    require(len(run['handshakes']) == max(mapping), 'missing handshake')
    for ordinal, handshake in enumerate(run['handshakes'], 1):
        require(handshake['connection'] == ordinal and handshake['version'] == PROTOCOLS[protocol][1]
                and type(handshake['resumed']) is bool, 'negotiated TLS protocol differs')
    fin_connection = mapping[1]
    fin_stream = 1 if mode == 'rust-default' else 3
    require(run['fin_commands'] == [dict(connection=fin_connection, operation='shutdown-write',
                                         tls_close_notify=False)], 'FIN operation differs')
    require(all(row['tls_close_notify'] is False for row in run['fin_commands']), 'TLS close type differs')
    require(all(row['end_stream'] is False and row['ping_ack'] is True for row in run['data_witnesses']),
            'DATA witness markers must be observed booleans')
    require(all(row['end_stream'] is False and row['ping_ack'] is True for row in run['incomplete_windows']),
            'negative observation markers must be observed booleans')
    require(run['data_witnesses'] == [dict(connection=fin_connection, stream=fin_stream,
                                           data_bytes=50, end_stream=False, ping_ack=True)],
            'incomplete DATA/PING witness differs')
    require(run['incomplete_windows'] == [dict(connection=fin_connection, stream=fin_stream,
                                                ping_ack=True, no_reply_ms=50, end_stream=False,
                                                answer='192.0.2.46')], 'negative reply window differs')
    require(len(run['queries']) == 6 and len(run['peer_requests']) == 4, 'missing or extra DNS work')
    for index, (row, (phase, name, cold)) in enumerate(zip(run['queries'], PHASES, strict=True)):
        failed = phase == 'fin'
        require((row['phase'], row['name'], row['id']) == (phase, name, 8101 + index),
                'client question or phase differs')
        require(row['flags'] == (0x8182 if failed else 0x8180) and row['rcode'] == (2 if failed else 0),
                'client response flags or RCODE differ')
        require(row['answers'] == ([] if failed else ['192.0.2.45'])
                and row['answer_types'] == ([] if failed else [1])
                and row['answer_classes'] == ([] if failed else [1])
                and row['answer_owners'] == ([] if failed else [name]), 'partial or wrong answer admitted')
        if failed:
            require(row['ttl'] == [], 'failure retained an answer TTL')
        else:
            require(len(row['ttl']) == 1 and 59 <= row['ttl'][0] <= 60,
                    'reply TTL outside the declared immediate-read window')
        require(row['peer_delta'] == int(cold), 'warm read sent work or cold work differs')
        require(all(type(row[key]) is int for key in ('peer_delta', 'authority_count', 'additional_count',
                                                       'edns', 'edns_payload', 'edns_flags')),
                'client counts and EDNS fields must be measured integers')
        require(row['authority_count'] == row['additional_count'] == 0
                and row['edns'] == 0 and row['edns_payload'] == 1232 and row['edns_flags'] == 0,
                'reply sections or EDNS fields differ')
        require(type(row['ede']) is list, 'EDE list missing')
        for ede in row['ede']:
            require(set(ede) == {'code', 'text'} and type(ede['code']) is int
                    and 0 <= ede['code'] <= 65535 and type(ede['text']) is str
                    and len(ede['text'].encode()) <= 512, 'invalid or unbounded EDE observation')
        options = [dict(code=15, data=(ede['code'].to_bytes(2, 'big') + ede['text'].encode()).hex())
                   for ede in row['ede']]
        require(row['edns_options'] == options, 'EDE decoding differs from raw EDNS options')
        if not failed:
            require(row['ede'] == [], 'unexpected diagnostic on a positive reply')
    for index, row in enumerate(run['peer_requests']):
        name = ['prime.fin.example.', 'held.fin.example.', 'recovery.fin.example.', 'held.fin.example.'][index]
        size = 12 + sum(1 + len(label) for label in name.rstrip('.').split('.')) + 1 + 4 + 11
        require(row['connection'] == mapping[index] and row['name'] == name, 'POST mapping differs')
        require(row['remote'] == '127.0.0.1' and row['method'] == 'POST'
                and row['path'] == '/dns-query' and row['authority'] == 'peer.lab.example.com:8854'
                and row['alpn'] == 'h2', 'POST endpoint differs')
        require(row['body_bytes'] == row['declared_length'] == size
                and row['flags'] == 0x100 and row['dnssec_ok'] is False
                and row['udp_payload'] == 1232 and row['edns'] == 0
                and row['question_type'] == row['question_class'] == 1
                and type(row['id']) is int and 0 <= row['id'] <= 65535, 'POST DNS fields differ')
    if mode == 'original':
        require(run['assemblies'] == expected_assemblies() and run['runtime'] == '10.0.16'
                and run['reference_files_sha256'] == expected_reference_files(), 'reference identity differs')
        require(run['retained_entries'] == 3 and len(run['runner_sha256']) == 64, 'reference state missing')
        diagnostics = run['queries'][1]['ede']
        require([row['code'] for row in diagnostics] == [0, 13]
                and diagnostics[0]['text'].startswith('Resolver exception for held.fin.example. A IN: ')
                and diagnostics[1]['text'] == 'held.fin.example. A IN', 'pinned original diagnostic differs')
    else:
        require(len(run['daemon_sha256']) == 64, 'daemon identity missing')
        require(all(type(value) is int for value in run['shutdown_resources'].values()),
                'resource samples must be measured integers')
        require(run['shutdown_resources'] == dict(active_in_use=0, queued_in_use=0, waiters_in_use=0,
                                                   single_flights=0, cache_entries=3,
                                                   managed_connections_claimed=0),
                'Rust cache state or shutdown ownership differs')


def compare(observations):
    processes = set()
    diagnostics = []
    resumptions = {}
    for protocol in PROTOCOLS:
        resumptions[protocol] = {}
        for mode in MODES:
            runs = observations[protocol][mode]
            require(len(runs) == 2, 'two independent processes per protocol and mode required')
            resumptions[protocol][mode] = []
            for run in runs:
                validate_run(run, mode, protocol)
                require(run['process'] not in processes, 'process identity reused')
                processes.add(run['process'])
                resumptions[protocol][mode].append([row['resumed'] for row in run['handshakes']])
        originals = observations[protocol]['original']
        require(originals[0]['queries'][1]['ede'] == originals[1]['queries'][1]['ede'],
                'original diagnostic did not repeat')
        for mode in ('rust-default', 'rust-reuse'):
            for index, run in enumerate(observations[protocol][mode]):
                reference = originals[index]['queries'][1]['ede']
                candidate = run['queries'][1]['ede']
                if reference != candidate:
                    diagnostics.append(dict(protocol=protocol, mode=mode, repetition=index + 1,
                                            field='fin.ede', original=reference, rust=candidate,
                                            disposition='open compatibility finding'))
    all_runs = [run for modes in observations.values() for runs in modes.values() for run in runs]
    require(len({r['daemon_sha256'] for r in all_runs if r['mode'] != 'original'}) == 1,
            'Rust artifact changed between runs')
    require(len({r['runner_sha256'] for r in all_runs if r['mode'] == 'original'}) == 1,
            'reference runner changed between runs')
    return dict(case='S05-FORWARD-003', processes=12, client_replies=72, complete_posts=48,
                fin_commands=12, silent_warm_reads=24, diagnostic_differences=diagnostics,
                handshake_resumption_observations=resumptions,
                verdict='Functional answer, work and ownership assertions verified; diagnostic differences require disposition.')


def frozen_originals(metadata, root=ROOT):
    """Read the original expectation manifest from its separately frozen Git commit."""
    reference = metadata['original_reference']
    require(re.fullmatch(r'[0-9a-f]{40}', reference['commit']) is not None, 'invalid reference commit')
    require(re.fullmatch(r'evidence/s05/doh-fin-original-[0-9a-f]{8}/reference.json',
                         reference['manifest_path']) is not None, 'invalid original manifest path')
    ancestor = subprocess.run(['git', 'merge-base', '--is-ancestor', reference['commit'],
                               metadata.get('source_commit', 'HEAD')], cwd=root, capture_output=True)
    require(ancestor.returncode == 0, 'original expectations were not frozen before the candidate')
    raw = subprocess.check_output(['git', 'show', reference['commit'] + ':' + reference['manifest_path']],
                                  cwd=root)
    require(hashlib.sha256(raw).hexdigest() == reference['manifest_sha256'], 'original manifest digest differs')
    manifest = json.loads(raw)
    require(manifest['schema'] == 1 and manifest['case'] == 'S05-FORWARD-003', 'original manifest identity differs')
    expected = {f'original-{protocol}-{repeat}.json' for protocol in PROTOCOLS for repeat in (1, 2)}
    require(set(manifest['observation_sha256']) == expected, 'frozen original inventory differs')
    return manifest['observation_sha256']


def verify(directory, *, current=True):
    directory = Path(directory)
    metadata = json.loads((directory / 'execution.json').read_text())
    names = {f'{mode}-{protocol}-{repeat}.json' for mode in MODES for protocol in PROTOCOLS for repeat in (1, 2)}
    require(set(metadata['observation_sha256']) == names, 'capture inventory differs')
    if current:
        validate_runtime_source(metadata['runtime_source'], ROOT, metadata['source_commit'])
        for name, digest in metadata['source_sha256'].items():
            require(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest,
                    f'capture source differs: {name}')
    frozen = frozen_originals(metadata)
    require(metadata['original_observation_sha256'] == frozen, 'frozen original digest differs')
    observations = {protocol: {mode: [] for mode in MODES} for protocol in PROTOCOLS}
    for protocol in PROTOCOLS:
        for mode in MODES:
            for repeat in (1, 2):
                name = f'{mode}-{protocol}-{repeat}.json'
                raw = (directory / name).read_bytes()
                require(hashlib.sha256(raw).hexdigest() == metadata['observation_sha256'][name],
                        f'observation digest differs: {name}')
                if mode == 'original':
                    require(metadata['original_observation_sha256'][name] == metadata['observation_sha256'][name],
                            'frozen original digest differs')
                run = json.loads(raw)
                key = 'runner_sha256' if mode == 'original' else 'daemon_sha256'
                require(run[key] == metadata[key], f'artifact identity differs: {name}')
                observations[protocol][mode].append(run)
    return compare(observations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--archived', action='store_true')
    args = parser.parse_args()
    print(json.dumps(verify(args.directory, current=not args.archived), indent=2))


if __name__ == '__main__':
    main()
