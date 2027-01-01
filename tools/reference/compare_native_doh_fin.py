"""Compare native FIN replies with frozen original runs, retaining upstream differences."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from compare_doh_reuse import expected_reference_files
from compare_policy_lists import require
from compare_resolver_multi_target import expected_assemblies
from runtime_source import validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
# The offline comparison owns the expected roles independently of the live HTTP/2 peer.
MODES = ('original', 'rust-managed', 'rust-hickory')
PHASES = ('prime', 'fin', 'failure-warm', 'recovery', 'recovery-warm',
          'failed-key-refetch', 'failed-key-warm')
NAMES = ('prime', 'held', 'held', 'recovery', 'recovery', 'held', 'held')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def uint(value):
    return type(value) is int and value >= 0


def validate_run(run, mode, protocol, *, current=False):
    require(type(run['schema']) is int and run['schema'] == 1 and run['case'] == 'S05-FORWARD-003/native-fin'
            and run['mode'] == mode and run['protocol'] == protocol, 'native FIN identity differs')
    require(uint(run['process']) and run['process'] > 0 and run['namespace'] != run['outer_namespace']
            and all(isinstance(value, str) and re.fullmatch(r'net:\[\d+\]', value)
                    for value in (run['namespace'], run['outer_namespace'])),
            'native FIN process or isolation differs')
    require(run['quiet_ms'] == 150 and run['failure_expiry_wait_ms'] == 10200
            and run['fin_failure_bound_ms'] == 2000 and run['fin_result_before_deadline'] is True,
            'native FIN observation windows differ')
    queries = run['queries']
    require([row['phase'] for row in queries] == list(PHASES), 'native FIN phase set differs')
    for index, (row, label) in enumerate(zip(queries, NAMES)):
        failed = row['phase'] in ('fin', 'failure-warm')
        require(row['name'] == label + '.fin.example.' and row['id'] == 8201 + index,
                'native FIN client correlation differs')
        require(row['rcode'] == (2 if failed else 0) and row['flags'] == (33154 if failed else 33152)
                and row['answers'] == ([] if failed else ['192.0.2.45'])
                and row['answer_types'] == ([] if failed else [1])
                and row['answer_owners'] == ([] if failed else [row['name']])
                and row['answer_classes'] == ([] if failed else [1]),
                'native FIN incomplete admission or recovery differs')
        ttl_ok = row['ttl'] == [] if failed else (len(row['ttl']) == 1
                 and uint(row['ttl'][0]) and 58 <= row['ttl'][0] <= 60)
        require(ttl_ok, 'native FIN TTL differs')
        require(row['authority_count'] == row['additional_count'] == 0
                and row['edns'] == 0 and row['edns_payload'] == 1232 and row['edns_flags'] == 0,
                'native FIN DNS envelope differs')
        options = [dict(code=15, data=(int(option['code']).to_bytes(2, 'big')
                                      + option['text'].encode()).hex()) for option in row['ede']]
        require(row['edns_options'] == options and (failed or options == []),
                'native FIN diagnostic encoding differs')
        require(uint(row['peer_delta']), 'native FIN peer count is unmeasured')
    windows, closes, witnesses = run['incomplete_windows'], run['fin_commands'], run['data_witnesses']
    require(1 <= len(windows) <= 3 and len(closes) == len(witnesses) == len(windows),
            'native FIN close or DATA witness set differs')
    for window, close, witness in zip(windows, closes, witnesses):
        require(window['ping_ack'] is witness['ping_ack'] is True
                and window['end_stream'] is witness['end_stream'] is False
                and window['no_reply_ms'] == 50 and window['answer'] == '192.0.2.46'
                and window['connection'] == close['connection'] == witness['connection']
                and window['stream'] == witness['stream']
                and close['operation'] == 'shutdown-write' and close['tls_close_notify'] is False
                and uint(witness['data_bytes']) and witness['data_bytes'] > 12,
                'native FIN incomplete DATA or TCP-only close differs')
    require([row['peer_delta'] for row in queries] == [1, len(windows), 0, 1, 0, 1, 0],
            'native FIN cold, failed or warm upstream work differs')
    posts = run['peer_requests']
    require([row['name'] for row in posts] == ['prime.fin.example.']
            + ['held.fin.example.'] * len(windows) + ['recovery.fin.example.', 'held.fin.example.'],
            'native FIN POST sequence differs')
    for post in posts:
        require(post['method'] == 'POST' and post['path'] == '/dns-query' and post['alpn'] == 'h2'
                and post['authority'] in ('peer.lab.example.com:8854', 'peer.lab.example.com')
                and post['remote'] == '127.0.0.1'
                and post['flags'] == 256 and type(post['dnssec_ok']) is bool
                and post['question_type'] == post['question_class'] == 1
                and uint(post['body_bytes']) and post['body_bytes'] == post['declared_length']
                and uint(post['id']) and post['id'] <= 65535, 'native FIN peer request differs')
    require(run['tls_connections'] == len(windows) + 1
            and [row['connection'] for row in run['handshakes']] == list(range(1, run['tls_connections'] + 1))
            and all(row['version'] == protocol.replace('_', '.') and type(row['resumed']) is bool
                    for row in run['handshakes'])
            and run['live_tls_before_shutdown'] == 1 and run['live_tls_after_shutdown'] == 0
            and run['peer_errors'] == [], 'native FIN TLS lifecycle differs')
    if mode == 'original':
        require(run['runtime'] == '10.0.16' and run['assemblies'] == expected_assemblies()
                and run['reference_files_sha256'] == expected_reference_files(),
                'native FIN original assembly identity differs')
    else:
        fields = run['shutdown_resources']
        require(fields['version'] in (('7',) if current else ('6', '7'))
                and fields['quiescent'] == 'true'
                and all(fields[key] == '0' for key in ('workers_in_use', 'waiters_in_use', 'flights',
                                                       'managed_connections_claimed')),
                'native FIN shutdown ownership differs')
        if fields['version'] == '7':
            require(fields.get('failure_byte_limit') == str(min(int(fields['cache_byte_limit']), 1024 * 1024))
                    and fields.get('failure_reserved_bytes') == '0'
                    and fields.get('failure_expiry_records') == '0'
                    and fields.get('failure_fifo_evictions') == '0',
                    'native FIN failure-cache ownership differs')
    return run


def compare(runs):
    differences, upstream = [], []
    for protocol in ('TLSv1_2', 'TLSv1_3'):
        original = runs[protocol]['original'][0]
        for mode in MODES:
            first, second = runs[protocol][mode]
            require(first['queries'] == second['queries']
                    and first['peer_requests'] == second['peer_requests']
                    and first['fin_commands'] == second['fin_commands'], 'native FIN repeats disagree')
            if mode == 'original':
                continue
            for expected, observed in zip(original['queries'], first['queries']):
                for field in expected:
                    if field == 'peer_delta':
                        continue
                    if field == 'ttl' and expected[field] and observed[field]:
                        equal = abs(expected[field][0] - observed[field][0]) <= 1
                    else:
                        equal = expected[field] == observed[field]
                    if not equal:
                        differences.append(dict(protocol=protocol, mode=mode, phase=expected['phase'],
                                                field=field, original=expected[field], rust=observed[field],
                                                disposition='open compatibility finding'))
            upstream.append(dict(protocol=protocol, mode=mode,
                                 original_posts=len(original['peer_requests']), rust_posts=len(first['peer_requests']),
                                 original_fin_commands=len(original['fin_commands']), rust_fin_commands=len(first['fin_commands']),
                                 original_dnssec_ok=[r['dnssec_ok'] for r in original['peer_requests']],
                                 rust_dnssec_ok=[r['dnssec_ok'] for r in first['peer_requests']],
                                 original_authorities=[r['authority'] for r in original['peer_requests']],
                                 rust_authorities=[r['authority'] for r in first['peer_requests']],
                                 disposition='pending independent review of upstream differences'))
    return dict(case='S05-FORWARD-003/native-fin', original_processes=4, rust_processes=8,
                client_replies=84, reply_differences=differences, upstream_comparisons=upstream,
                independent_review='pending')


def verify(directory, *, current=True):
    directory = Path(directory)
    metadata = json.loads((directory / 'execution.json').read_bytes())
    require(type(metadata['schema']) is int and metadata['schema'] == 1
            and metadata['case'] == 'S05-FORWARD-003/native-fin', 'native FIN execution identity differs')
    frozen_path = directory / 'reference.json'
    require(sha(frozen_path) == metadata['reference_sha256'], 'native FIN reference manifest differs')
    frozen = json.loads(frozen_path.read_bytes())
    require(type(frozen['schema']) is int and frozen['schema'] == 1
            and frozen['case'] == metadata['case'], 'native FIN reference identity differs')
    reference_commit = metadata.get('reference_source_commit', metadata['source_commit'])
    require(reference_commit == frozen['source_commit'], 'native FIN capture revisions differ')
    if reference_commit != metadata['source_commit']:
        prior = metadata['reference_capture_record']
        prior_path = ROOT / prior['path']
        require(sha(prior_path) == prior['sha256'], 'native FIN reused reference record differs')
        original_capture = json.loads(prior_path.read_bytes())
        require(original_capture['source_commit'] == reference_commit
                and original_capture['reference_sha256'] == metadata['reference_sha256']
                and original_capture['runner_sha256'] == metadata['runner_sha256']
                and original_capture['source_sha256'] == metadata['source_sha256'],
                'native FIN reused reference producer or input inventory differs')
    qualification = metadata['rust_qualification']
    require(sha(ROOT / qualification['record']) == qualification['record_sha256'],
            'native FIN Rust qualification differs')
    validate_runtime_source(metadata['runtime_source'], ROOT, metadata['source_commit'], require_current=current)
    required_sources = {'tools/reference/capture_native_doh_fin.py', 'tools/reference/doh_fin_peer.py',
                        'tools/reference/NativeDohFin/Program.cs', 'tools/reference/NativeDohFin/NativeDohFin.csproj'}
    require(required_sources <= set(metadata['source_sha256']), 'native FIN source inventory is incomplete')
    for name, digest in metadata['source_sha256'].items():
        committed = subprocess.check_output(['git', 'show', metadata['source_commit'] + ':' + name], cwd=ROOT)
        require(hashlib.sha256(committed).hexdigest() == digest, 'native FIN committed capture source differs')
        require(not current or sha(ROOT / name) == digest, 'native FIN capture source differs from current')
        if reference_commit != metadata['source_commit']:
            reference = subprocess.check_output(['git', 'show', reference_commit + ':' + name], cwd=ROOT)
            require(hashlib.sha256(reference).hexdigest() == digest,
                    'native FIN reused reference capture source differs')
    runs = {protocol: {mode: [] for mode in MODES} for protocol in ('TLSv1_2', 'TLSv1_3')}
    seen = set()
    for protocol, tag in [('TLSv1_2', 'tls12'), ('TLSv1_3', 'tls13')]:
        for mode in MODES:
            for repeat in (1, 2):
                name = f'{mode}-{tag}-{repeat}.json'
                path = directory / name
                require(sha(path) == metadata['observation_sha256'][name], 'native FIN observation digest differs')
                if mode == 'original':
                    require(sha(path) == frozen['observation_sha256'][name], 'native FIN original was replaced')
                run = validate_run(json.loads(path.read_bytes()), mode, protocol, current=current)
                key = 'runner_sha256' if mode == 'original' else 'daemon_sha256'
                require(run[key] == metadata[key], 'native FIN executable differs')
                require(run['process'] not in seen, 'native FIN process was reused')
                seen.add(run['process'])
                runs[protocol][mode].append(run)
    require(len(metadata['observation_sha256']) == 12 and len(frozen['observation_sha256']) == 4,
            'native FIN observation set differs')
    return compare(runs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--archived', action='store_true')
    args = parser.parse_args()
    print(json.dumps(verify(args.directory, current=not args.archived), indent=2))
