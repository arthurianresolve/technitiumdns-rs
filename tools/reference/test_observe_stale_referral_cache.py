"""The historical observer was committed after the daemon it measured."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from observe_stale_referral_cache import CAPTURE, ROOT, verify_record, verify_rows


class ObserverProvenanceTests(unittest.TestCase):
    def test_archived_observer_rejects_later_capture_script(self):
        evidence = ROOT / 'evidence/s05'
        archived = json.loads((evidence / 'resolver-stale-referral-cache-e61150d.json').read_bytes())
        newer = json.loads((evidence / 'resolver-stale-referral-cache-356b477.json').read_bytes())
        archived['observer_sources_sha256'][str(CAPTURE)] = newer['observer_sources_sha256'][str(CAPTURE)]
        with self.assertRaisesRegex(ValueError, 'committed observer source changed: ' + str(CAPTURE)):
            verify_record(archived, require_current=False,
                          observer_commit='0438c84d67497afbd896f894a9d33f807e7d791d')

    def test_referral_cannot_change_retained_entry_while_total_bytes_match(self):
        path = ROOT / 'evidence/s05/resolver-stale-referral-cache-356b477.json'
        snapshots = json.loads(path.read_bytes())['runs'][0]['snapshots']
        snapshots[1]['entries'][0]['charge'] += 1
        with self.assertRaisesRegex(ValueError, 'retained stale entry or charge changed'):
            verify_rows(snapshots)

    def test_stock_executable_cannot_supply_instrumented_reports(self):
        evidence = ROOT / 'evidence/s05'
        record = json.loads((evidence / 'resolver-stale-referral-cache-baad7c8.json').read_bytes())
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            stock = json.loads((evidence / record['reports'][2]['path']).read_bytes())
            stock_sha = stock['provenance']['daemon_executable_sha256']
            record['instrumented_daemon_sha256'] = stock_sha
            for index, metadata in enumerate(record['reports']):
                data = (evidence / metadata['path']).read_bytes()
                if index < 2:
                    report = json.loads(data)
                    report['provenance']['daemon_executable_sha256'] = stock_sha
                    data = json.dumps(report).encode()
                    metadata['sha256'] = hashlib.sha256(data).hexdigest()
                (directory / metadata['path']).write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'stock executable identified as observer'):
                verify_record(record, require_current=False, report_dir=directory)
