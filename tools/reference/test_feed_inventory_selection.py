import gzip
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import s03_cohort
import verify_feed_decisions as feed


class FeedInventorySelectionTests(unittest.TestCase):
    def test_committed_feed_report_resolves_its_exact_instrumented_daemon(self):
        root = Path(__file__).resolve().parents[2]
        report = json.loads((root/'evidence/s04/feed-status/decisions-7f24811a.json').read_bytes())
        selected, inventory = feed.inventory_for_binary(root, report['binary_sha256'])
        self.assertEqual(selected, root/'evidence/s03/current-refresh-281598fe/inventory.json.gz')
        self.assertEqual(inventory['build']['binary_sha256'], report['binary_sha256'])

    def test_selects_current_and_digest_pinned_historical_inventory(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / 'repository'
            current_path = root / 'evidence/s03/current-refresh/inventory.json.gz'
            historical_path = root / 'evidence/s03/archive/inventory.json.gz'
            current_path.parent.mkdir(parents=True)
            historical_path.parent.mkdir(parents=True)

            def inventory(binary):
                value = {'build': {'binary_sha256': binary}}
                return gzip.compress(json.dumps(value).encode())

            current_path.write_bytes(inventory('current-daemon'))
            historical_bytes = inventory('historical-daemon')
            historical_path.write_bytes(historical_bytes)
            digest = hashlib.sha256(historical_bytes).hexdigest()

            with patch.object(s03_cohort, 'ROOT', root), \
                    patch.object(s03_cohort, 'INVENTORY', current_path), \
                    patch.object(feed, 'HISTORICAL_INVENTORIES', {'archive': digest}):
                current, current_report = feed.inventory_for_binary(root, 'current-daemon')
                historic, historic_report = feed.inventory_for_binary(root, 'historical-daemon')
                self.assertEqual(current, current_path)
                self.assertEqual(current_report['build']['binary_sha256'], 'current-daemon')
                self.assertEqual(historic, historical_path)
                self.assertEqual(historic_report['build']['binary_sha256'], 'historical-daemon')
                with self.assertRaisesRegex(ValueError, 'no pinned S03 inventory'):
                    feed.inventory_for_binary(root, 'unknown-daemon')

                historical_path.write_bytes(inventory('tampered-daemon'))
                with self.assertRaisesRegex(ValueError, 'inventory digest differs'):
                    feed.inventory_for_binary(root, 'tampered-daemon')


if __name__ == '__main__':
    unittest.main()
