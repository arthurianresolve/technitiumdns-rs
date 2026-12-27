"""Current UDP replays must retain role, schedule, source and selection identity."""

import gzip
import json
from pathlib import Path
import tempfile
import unittest

from export_default_cache import compress
from s05_cache_builds import ARCHIVE, S05, check_binding, package, reports
import verify_s05_gap_evidence as default
import verify_udp_checked_ecs_cache as udp


class CurrentCacheTests(unittest.TestCase):
    def test_pinned_signed_matrix(self):
        for folder, count in (('private-routes', 92), ('private-tcp-routes', 42),
                              ('private-additional-routes', 46), ('iterative-cache-boundary', 12),
                              ('udp-checked-ecs-cache', 2)):
            with self.subTest(folder=folder):
                for key, record in reports(S05 / folder, current=True).items():
                    if key == 'admission-build':
                        continue
                    check_binding(record, key.split('-')[0])
                    ids = record['processes'] if 'processes' in record else record['results']
                    self.assertEqual(len(ids), count)

    def test_previous_runtime_cannot_supply_current_udp_observations(self):
        old = json.loads(gzip.decompress((ARCHIVE / 'udp-checked-ecs-cache.json.gz').read_bytes()))
        for role in ('stock', 'observer'):
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'executable or overlay'):
                check_binding(old[f'{role}-a'], role)
        binaries = {
            role: json.loads((default.PRE_RESOURCE / f'udp-reuse-{role}-a.json').read_bytes())['binary_sha256']
            for role in ('stock', 'observer')
        }
        default.verify_reuse(default.PRE_RESOURCE, binaries, set(), require_current=False)
        with self.assertRaisesRegex(ValueError, 'runtime source differs from current'):
            default.verify_reuse(default.PRE_RESOURCE, binaries, set(), require_current=True)

    def test_signed_role_substitution(self):
        rows = reports(udp.FOLDER, current=True)
        for key in ('daemon_sha256', 'peer_sha256', 'overlay_sha256'):
            with self.subTest(key=key):
                altered = dict(rows['observer-a'])
                altered[key] = rows['stock-a']['daemon_sha256']
                with self.assertRaisesRegex(ValueError, 'executable or overlay'):
                    check_binding(altered, 'observer')

    def test_no_nullable_qualification(self):
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            reports(udp.FOLDER, current=None)
        with self.assertRaisesRegex(ValueError, 'mode must be boolean'):
            default.verify(require_current=0)

    def test_no_packet_or_checkout_in_exports(self):
        for value in ({'response_hex': '1234'}, {'binary': '/tmp/stock'}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'raw packet or private path'):
                compress([value])
            with tempfile.TemporaryDirectory() as temporary:
                folder = Path(temporary) / udp.FOLDER.name
                folder.mkdir()
                for key in ('stock-a', 'stock-b', 'observer-a', 'observer-b'):
                    (folder / f'{key}.json').write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, 'raw packet or private path'):
                    package(folder)

    def test_late_udp_requires_the_new_question_on_the_warm_read(self):
        record = json.loads((default.CURRENT / 'udp-reuse-observer-a.json').read_bytes())
        trial = record['trials'][0]
        rows = [row for row in record['snapshots'] if row['pid'] == trial['pid']]
        default.validate_warm_selection(trial, rows)
        with self.assertRaisesRegex(ValueError, 'publication order'):
            default.validate_warm_selection(trial, rows[::-1])
        for entry in rows[-1]['entries']:
            entry['selected'] = entry['name'] == 'q0.port-reuse.lab.example.com.'
        with self.assertRaisesRegex(ValueError, 'different warm answer'):
            default.validate_warm_selection(trial, rows)

    def test_stock_cannot_stand_in_for_udp_observer(self):
        stock = json.loads((default.CURRENT / 'udp-reuse-stock-a.json').read_bytes())
        binaries = dict.fromkeys(('stock', 'observer'), stock['binary_sha256'])
        with self.assertRaisesRegex(ValueError, 'UDP reuse source or binary'):
            default.verify_reuse(default.CURRENT, binaries, set(), require_current=False)


if __name__ == '__main__':
    unittest.main()
