import json
from pathlib import Path
import tempfile
import unittest
from compare import compare, ttl, ROOT

SEEDS = ROOT / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl'


class ComparatorTests(unittest.TestCase):
    def test_strict_schema(self):
        operations = {'case': 'parse'}
        for rows in ([{'id': 'case', 'seconds': True}], [{'id': 'case', 'seconds': -1}],
                     [{'id': 'case', 'seconds': 2**32}], [{'id': 'case', 'error': 'crash'}],
                     [{'id': 'case', 'seconds': 0, 'error': 'System.FormatException'}], []):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                ttl.check(rows, operations, {'System.FormatException'})

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            ttl.read_rows(b'{"id":"a","id":"b"}')

    def test_non_json_and_missing_observation(self):
        for raw in (b'', b'process crashed', b'null', b'[]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ttl.read_rows(raw)

    def test_synthetic_comparator_controls(self):
        # Synthetic rows exercise the observer only and earn no reference parity credit.
        rows = [{'id': r['id'], **({'error': 'System.FormatException'} if r['id'].endswith('009') else
                 {'seconds': 0} if r['operation'] == 'parse' else {'text': 'synthetic'})}
                for r in ttl.read_rows(SEEDS.read_bytes())]
        with tempfile.TemporaryDirectory() as directory:
            a, b = [Path(directory) / name for name in ('a', 'b')]
            a.write_text(''.join(json.dumps(r) + '\n' for r in rows))
            b.write_bytes(a.read_bytes())
            self.assertEqual(len(compare(SEEDS, a, b)['controls']), 4)
            with self.assertRaises(ValueError):
                compare(SEEDS, a, a)
            b.write_bytes(b'')
            with self.assertRaises(ValueError):
                compare(SEEDS, a, b)


if __name__ == '__main__':
    unittest.main()
