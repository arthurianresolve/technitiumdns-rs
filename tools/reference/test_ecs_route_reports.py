"""Rejection controls for paired ECS reports, raw exports and lifecycle witnesses."""

import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ecs_route_reports import (POSITIONS, build_matches_capture_runtime, network, paired_comparison,
                               paired_witnesses, retained_network, validated_routes)
from export_ecs_route_replay import audit_records, export, validate_export_fields


class NetworkTests(unittest.TestCase):
    def test_projected_clients_do_not_relax_retained_scope_checks(self):
        self.assertEqual(network('192.0.2.7', 24), '192.0.2.0/24')
        self.assertEqual(retained_network('192.0.2.0/24'), '192.0.2.0/24')
        with self.assertRaises(ValueError):
            retained_network('192.0.2.7/24')

    def test_cached_prefix_requires_an_integer(self):
        self.assertEqual(network('2001:db8::1', 1), '::/1')
        for prefix in (True, 1.0, '1'):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, 'integer'):
                network('2001:db8::1', prefix)


class RouteReplayTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.path = self.folder / 'publication-order.json'
        self.rust_path = self.folder / 'witnesses-ee75756b.json.gz'
        self.rows = [dict(role=role, position='default', source_commit='archive', witness={'process': index})
                     for index, role in enumerate(('original', 'stock', 'observer'), 1)]
        self.path.write_text(json.dumps({'orders': self.rows}))
        self.new = [dict(row, source_commit='new') for row in self.rows[1:]]

    def write_pair(self, path, data):
        digests = {}
        for revision in ('608c18b5', 'd91aae8d', 'a7330b6f', '0ffdc971', 'b142287c'):
            archive = path.with_name(path.name.replace('ee75756b', revision))
            archive.write_bytes(b'{}' if path.suffix == '.json' else gzip.compress(b'{}', mtime=0))
            digests[revision] = hashlib.sha256(archive.read_bytes()).hexdigest()
        path.write_bytes(data)
        digests['ee75756b'] = hashlib.sha256(data).hexdigest()
        return digests

    def write(self, rows):
        return self.write_pair(self.rust_path, gzip.compress(json.dumps(rows).encode(), mtime=0))

    def test_build_from_another_revision_requires_matching_runtime_inputs(self):
        compatible = {
            'source_commit': '58463a7958621d7ae9fcf99a701f577da650caa3',
            'build': {'source_commit': 'b941cd4b49d803d7fb03f820bbb4bcc6eb4776d7'},
        }
        build_matches_capture_runtime(compatible)
        incompatible = dict(compatible, build={'source_commit': 'de162a205507e4ef7831d9bea08c4b2fa227363e'})
        with self.assertRaisesRegex(ValueError, 'producer differs'):
            build_matches_capture_runtime(incompatible)

    def test_only_rust_witnesses_are_replaced(self):
        self.assertEqual(paired_witnesses(self.path, 'orders', '', require_current=False)['orders'], self.rows)
        digest = self.write(self.new)
        self.assertEqual(paired_witnesses(self.path, 'orders', digest)['orders'], [self.rows[0], *self.new])
        self.rust_path.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'witness digest'):
            paired_witnesses(self.path, 'orders', digest)
        with self.assertRaisesRegex(ValueError, 'boolean'):
            paired_witnesses(self.path, 'orders', digest, require_current=0)

    def test_witness_coverage_and_roles_are_strict(self):
        for rows in (self.new[:1], self.new[::-1], [self.rows[0], self.new[1]],
                     [dict(self.new[0], position='native'), self.new[1]]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                paired_witnesses(self.path, 'orders', self.write(rows))

    def test_ttl_comparison_is_pinned_separately(self):
        (self.folder / 'comparison.json').write_text('{"ttl": 168}')
        path = self.folder / 'comparison-ee75756b.json'
        digest = self.write_pair(path, b'{"ttl": 192}')
        self.assertEqual(paired_comparison(self.folder, digest, require_current=False), {'ttl': 168})
        self.assertEqual(paired_comparison(self.folder, digest, require_current=True), {'ttl': 192})
        path.write_text('{"ttl": 168}')
        with self.assertRaisesRegex(ValueError, 'comparison digest'):
            paired_comparison(self.folder, digest, require_current=True)

    def test_rejected_producer_defers_originals_until_archive_replay(self):
        reports = {f'{role}-{pos}': {'build': {}} for role in ('stock', 'observer') for pos in POSITIONS}
        data = gzip.compress(json.dumps(reports).encode(), mtime=0)
        digests = self.write_pair(self.folder / 'rust-ee75756b.json.gz', data)
        for key in reports:
            (self.folder / f'{key}.json').write_text('{}')
        # No original files yet. A rejected candidate must not decode them,
        # and a subsequent archive check must still require them.
        def reject(record, role, position, *, require_current):
            self.assertEqual((role, position, require_current), ('stock', 'default', True))
            raise ValueError('producer rejected')

        with self.assertRaisesRegex(ValueError, 'producer rejected'):
            validated_routes(self.folder, digests, reject, require_current=True)
        with self.assertRaisesRegex(FileNotFoundError, 'original-legacy'):
            validated_routes(self.folder, digests, reject, require_current=False)

    def test_current_reports_cannot_reuse_parent_process_or_mix_producers(self):
        for index, position in enumerate(POSITIONS):
            (self.folder / f'original-{position}.json').write_text(json.dumps({'pid': index + 1}))
        capture_commit = 'a' * 40
        reports = {f'{role}-{pos}': dict(pid=start + index, daemon_sha256=role, source_commit=capture_commit,
                                         build={'source_commit': capture_commit})
                   for role, start in [('stock', 4), ('observer', 7)] for index, pos in enumerate(POSITIONS)}

        def load(controls=()):
            data = gzip.compress(json.dumps(reports).encode(), mtime=0)
            digests = self.write_pair(self.folder / 'rust-ee75756b.json.gz', data)
            return validated_routes(self.folder, digests,
                                    lambda record, *args, **kwargs: {record['pid']},
                                    legacy=False, require_current=True, controls=controls)

        records, ids = load()
        self.assertEqual(ids, set(range(1, 10)))
        self.assertEqual(list(records), [(role, pos) for role in ('original', 'stock', 'observer')
                                         for pos in POSITIONS])
        with self.assertRaisesRegex(ValueError, 'process reused.*PID 4 in control and stock-default'):
            load([4])
        reports['observer-native']['pid'] = 1
        with self.assertRaisesRegex(ValueError, 'process reused.*PID 1 in observer-native and original-default'):
            load()
        reports['observer-native'].update(pid=9, source_commit='b' * 40)
        with self.assertRaisesRegex(ValueError, 'producer differs'):
            load()

    def test_export_preserves_compact_json_order_and_escaping(self):
        for index, data in enumerate(({}, [], self.new, {'stock-"a': self.rows, 'observer': ['é', '\n']})):
            with self.subTest(index=index):
                path = self.folder / f'export-{index}.gz'
                export(path, data)
                expected = (json.dumps(data, separators=(',', ':')) + '\n').encode()
                self.assertEqual(gzip.decompress(path.read_bytes()), expected)
                self.assertEqual(path.read_bytes()[4:8], bytes(4))

    def test_late_private_marker_does_not_publish_a_partial_export(self):
        for key, value in (('observer', {'nested': ['/tmp/nightly']}), ('password', 'redacted')):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'private data'):
                export(self.rust_path, {'stock': self.rows, key: value})
            self.assertFalse(self.rust_path.exists())

    def test_export_fails_closed_before_writing(self):
        with patch.object(Path, 'home', return_value=self.folder), self.assertRaisesRegex(
                ValueError, 'stock and observer'):
            audit_records('short_source_views', self.folder, {})
        with self.assertRaisesRegex(ValueError, 'unexpected ECS capture fields'):
            validate_export_fields({'unreviewed': True}, 'short_source_views', 'stock')
        with self.assertRaisesRegex(ValueError, 'private data'):
            export(self.rust_path, {'file': '/tmp/ephemeral'})
        self.assertFalse(self.rust_path.exists())
        self.write(self.new)
        with self.assertRaises(FileExistsError):
            export(self.rust_path, self.new)
