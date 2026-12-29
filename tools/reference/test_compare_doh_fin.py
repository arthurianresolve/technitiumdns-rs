"""Synthetic controls for FIN evidence completeness, ownership and diagnostics."""

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

from compare_doh_fin import MAPPINGS, MODES, PHASES, PROTOCOLS, compare, frozen_originals, verify
from compare_doh_reuse import expected_reference_files
from compare_resolver_multi_target import expected_assemblies


def diagnostics():
    return [dict(code=0, text='Resolver exception for held.fin.example. A IN: Error while copying content to a stream.'),
            dict(code=13, text='held.fin.example. A IN')]


def options(ede):
    return [dict(code=15, data=(row['code'].to_bytes(2, 'big') + row['text'].encode()).hex()) for row in ede]


def observation(mode, protocol, process):
    mapping = MAPPINGS[mode]
    fin_stream = 1 if mode == 'rust-default' else 3
    run = dict(schema=1, case='S05-FORWARD-003', mode=mode, protocol=PROTOCOLS[protocol][0],
               namespace='net:[synthetic-private]', outer_namespace='net:[synthetic-outer]',
               process=process, quiet_ms=150, failure_expiry_wait_ms=10200, fin_failure_bound_ms=2000,
               fin_result_before_deadline=True, peer_errors=[], live_tls_after_shutdown=0,
               tls_connections=max(mapping), live_tls_before_shutdown=0 if mode == 'rust-default' else 1,
               handshakes=[dict(connection=n, version=PROTOCOLS[protocol][1], resumed=False)
                           for n in range(1, max(mapping) + 1)],
               fin_commands=[dict(connection=mapping[1], operation='shutdown-write', tls_close_notify=False)],
               data_witnesses=[dict(connection=mapping[1], stream=fin_stream, data_bytes=50,
                                    end_stream=False, ping_ack=True)],
               incomplete_windows=[dict(connection=mapping[1], stream=fin_stream, ping_ack=True,
                                         no_reply_ms=50, end_stream=False, answer='192.0.2.46')],
               queries=[], peer_requests=[])
    for index, (phase, name, cold) in enumerate(PHASES):
        failed = phase == 'fin'
        ede = diagnostics() if failed and mode == 'original' else []
        run['queries'].append(dict(phase=phase, name=name, id=8101 + index, flags=0x8182 if failed else 0x8180,
                                   rcode=2 if failed else 0, answers=[] if failed else ['192.0.2.45'],
                                   answer_types=[] if failed else [1], answer_classes=[] if failed else [1],
                                   answer_owners=[] if failed else [name], ttl=[] if failed else [60],
                                   peer_delta=int(cold), authority_count=0, additional_count=0, edns=0,
                                   edns_payload=1232, edns_flags=0, ede=ede, edns_options=options(ede)))
    for index, name in enumerate(['prime.fin.example.', 'held.fin.example.',
                                  'recovery.fin.example.', 'held.fin.example.']):
        size = 12 + sum(1 + len(label) for label in name.rstrip('.').split('.')) + 1 + 4 + 11
        run['peer_requests'].append(dict(connection=mapping[index], name=name, id=0, remote='127.0.0.1',
                                         method='POST', path='/dns-query', authority='peer.lab.example.com:8854',
                                         alpn='h2', body_bytes=size, declared_length=size, flags=0x100,
                                         dnssec_ok=False, udp_payload=1232, edns=0, question_type=1,
                                         question_class=1))
    if mode == 'original':
        run.update(assemblies=expected_assemblies(), runtime='10.0.16',
                   reference_files_sha256=expected_reference_files(), retained_entries=3,
                   runner_sha256='1' * 64)
    else:
        run.update(daemon_sha256='2' * 64, shutdown_resources=dict(active_in_use=0, queued_in_use=0,
                   waiters_in_use=0, single_flights=0, cache_entries=3, managed_connections_claimed=0))
    return run


def observations():
    process = 100
    result = {}
    for protocol in PROTOCOLS:
        result[protocol] = {}
        for mode in MODES:
            result[protocol][mode] = []
            for _ in range(2):
                process += 1
                result[protocol][mode].append(observation(mode, protocol, process))
    return result


CONTROLS = [
    ('host namespace', 'rust-reuse', ['namespace'], 'net:[synthetic-outer]'),
    ('missing process', 'rust-reuse', ['process'], 0),
    ('deadline result', 'rust-reuse', ['fin_result_before_deadline'], False),
    ('relaxed deadline', 'rust-reuse', ['fin_failure_bound_ms'], 3000),
    ('no quiet window', 'rust-reuse', ['quiet_ms'], 0),
    ('failure expiry skipped', 'original', ['failure_expiry_wait_ms'], 0),
    ('peer error', 'rust-reuse', ['peer_errors'], ['fixture error']),
    ('retained owner', 'original', ['live_tls_after_shutdown'], 1),
    ('false zero', 'rust-reuse', ['live_tls_after_shutdown'], False),
    ('wrong pool count', 'rust-reuse', ['tls_connections'], 3),
    ('missing handshake', 'original', ['handshakes'], []),
    ('wrong negotiated protocol', 'rust-reuse', ['handshakes', 0, 'version'], 'TLSv1.2'),
    ('missing FIN', 'rust-reuse', ['fin_commands'], []),
    ('unclassified drop', 'rust-reuse', ['fin_commands', 0, 'operation'], 'drop'),
    ('TLS shutdown', 'rust-reuse', ['fin_commands', 0, 'tls_close_notify'], True),
    ('HTTP body already complete', 'rust-reuse', ['data_witnesses', 0, 'end_stream'], True),
    ('unacknowledged PING', 'rust-reuse', ['data_witnesses', 0, 'ping_ack'], False),
    ('wrong DATA length', 'rust-reuse', ['data_witnesses', 0, 'data_bytes'], 49),
    ('missing receive window', 'rust-reuse', ['incomplete_windows', 0, 'no_reply_ms'], 0),
    ('wrong partial answer', 'rust-reuse', ['incomplete_windows', 0, 'answer'], '192.0.2.45'),
    ('missing POSTs', 'rust-reuse', ['peer_requests'], []),
    ('wrong POST connection', 'rust-reuse', ['peer_requests', 1, 'connection'], 2),
    ('wrong POST name', 'original', ['peer_requests', 1, 'name'], 'prime.fin.example.'),
    ('incomplete POST body', 'original', ['peer_requests', 1, 'body_bytes'], 1),
    ('changed source', 'rust-default', ['peer_requests', 0, 'remote'], '127.0.0.2'),
    ('wrong media route', 'rust-reuse', ['peer_requests', 0, 'path'], '/other'),
    ('unrelated reply', 'rust-reuse', ['queries', 1, 'id'], 9000),
    ('successful incomplete reply', 'original', ['queries', 1, 'rcode'], 0),
    ('partial DATA admitted', 'rust-reuse', ['queries', 1, 'answers'], ['192.0.2.46']),
    ('warm upstream work', 'rust-reuse', ['queries', 3, 'peer_delta'], 1),
    ('missing cold work', 'original', ['queries', 2, 'peer_delta'], 0),
    ('oversized TTL', 'rust-reuse', ['queries', 3, 'ttl'], [61]),
    ('expired immediate warm answer', 'rust-default', ['queries', 5, 'ttl'], [58]),
    ('unexpected section', 'original', ['queries', 1, 'additional_count'], 1),
    ('EDE/raw option disagreement', 'original', ['queries', 1, 'edns_options'], []),
    ('missing state', 'rust-reuse', ['shutdown_resources'], {}),
    ('false resource zero', 'rust-reuse', ['shutdown_resources', 'active_in_use'], False),
    ('cache mismatch', 'original', ['retained_entries'], 4),
    ('assembly substitution', 'original', ['assemblies'], {}),
    ('different Rust artifact', 'rust-default', ['daemon_sha256'], '3' * 64),
    ('different reference runner', 'original', ['runner_sha256'], '4' * 64),
]


class FinEvidenceTests(unittest.TestCase):
    def test_functional_fields_and_diagnostics_are_accounted_separately(self):
        result = compare(observations())
        self.assertEqual((result['processes'], result['client_replies'], result['complete_posts']), (12, 72, 48))
        self.assertEqual(len(result['diagnostic_differences']), 8)
        self.assertTrue(all(row['disposition'] == 'open compatibility finding'
                            for row in result['diagnostic_differences']))

    def test_semantic_rejection_controls(self):
        for label, mode, path, value in CONTROLS:
            with self.subTest(control=label):
                changed = observations()
                target = changed['tls13'][mode][0]
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(ValueError):
                    compare(changed)

    def test_extra_automatic_replay_is_rejected(self):
        changed = observations()
        posts = changed['tls13']['rust-reuse'][0]['peer_requests']
        posts.insert(2, copy.deepcopy(posts[1]))
        with self.assertRaisesRegex(ValueError, 'missing or extra DNS work'):
            compare(changed)

    def test_partial_capture_inventory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'execution.json').write_text(json.dumps(dict(observation_sha256={})))
            with self.assertRaisesRegex(ValueError, 'capture inventory differs'):
                verify(directory, current=False)

    def test_valid_diagnostic_change_is_reported_without_disposition(self):
        changed = observations()
        error = [dict(code=23, text='Network error')]
        row = changed['tls13']['rust-reuse'][0]['queries'][1]
        row['ede'], row['edns_options'] = error, options(error)
        result = compare(changed)
        difference = next(r for r in result['diagnostic_differences']
                          if r['protocol'] == 'tls13' and r['mode'] == 'rust-reuse' and r['repetition'] == 1)
        self.assertEqual(difference['rust'], error)
        self.assertEqual(difference['disposition'], 'open compatibility finding')

    def test_frozen_original_bytes_remain_independently_pinned(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            metadata = dict(observation_sha256={}, original_observation_sha256={},
                            daemon_sha256='2' * 64, runner_sha256='1' * 64)
            for protocol, modes in observations().items():
                for mode, runs in modes.items():
                    for repeat, run in enumerate(runs, 1):
                        name = f'{mode}-{protocol}-{repeat}.json'
                        raw = (json.dumps(run) + '\n').encode()
                        (directory / name).write_bytes(raw)
                        metadata['observation_sha256'][name] = hashlib.sha256(raw).hexdigest()
                        if mode == 'original':
                            metadata['original_observation_sha256'][name] = hashlib.sha256(raw).hexdigest()
            (directory / 'execution.json').write_text(json.dumps(metadata))
            frozen = copy.deepcopy(metadata['original_observation_sha256'])
            pin = patch('compare_doh_fin.frozen_originals', return_value=frozen)
            pin.start()
            self.addCleanup(pin.stop)
            verify(directory, current=False)
            original = directory / 'original-tls13-1.json'
            original.write_bytes(original.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'observation digest differs'):
                verify(directory, current=False)
            metadata['observation_sha256'][original.name] = hashlib.sha256(original.read_bytes()).hexdigest()
            (directory / 'execution.json').write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, 'frozen original digest differs'):
                verify(directory, current=False)
            metadata['original_observation_sha256'][original.name] = metadata['observation_sha256'][original.name]
            (directory / 'execution.json').write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, 'frozen original digest differs'):
                verify(directory, current=False)


    def test_original_manifest_is_read_from_the_frozen_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'evidence/s05/doh-fin-original-01234567/reference.json'
            path.parent.mkdir(parents=True)
            expected = {f'original-{protocol}-{repeat}.json': '1' * 64
                        for protocol in PROTOCOLS for repeat in (1, 2)}
            raw = json.dumps(dict(schema=1, case='S05-FORWARD-003', observation_sha256=expected)).encode()
            path.write_bytes(raw)
            subprocess.run(['git', 'init', '--quiet'], cwd=root, check=True)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                            'commit', '--quiet', '-m', 'Freeze fixture'], cwd=root, check=True)
            commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            metadata = dict(original_reference=dict(commit=commit,
                            manifest_path=path.relative_to(root).as_posix(),
                            manifest_sha256=hashlib.sha256(raw).hexdigest()))
            path.write_text('{}')
            self.assertEqual(frozen_originals(metadata, root), expected)
            metadata['original_reference']['manifest_sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'original manifest digest differs'):
                frozen_originals(metadata, root)
            metadata['original_reference']['manifest_sha256'] = hashlib.sha256(raw).hexdigest()
            metadata['source_commit'] = '0' * 40
            with self.assertRaisesRegex(ValueError, 'original expectations were not frozen before the candidate'):
                frozen_originals(metadata, root)


    def test_reused_process_is_rejected(self):
        changed = observations()
        changed['tls13']['rust-reuse'][0]['process'] = changed['tls12']['original'][0]['process']
        with self.assertRaisesRegex(ValueError, 'process identity reused'):
            compare(changed)


if __name__ == '__main__':
    unittest.main()
