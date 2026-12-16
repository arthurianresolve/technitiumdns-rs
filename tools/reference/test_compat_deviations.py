import csv
from pathlib import Path
import tempfile
import unittest

from compat_deviations import COLUMNS, check


class CompatibilityDeviationTests(unittest.TestCase):
    def test_project_register_has_traceable_entries(self):
        root = Path(__file__).resolve().parents[2]
        self.assertGreaterEqual(check(root), 33)

    def test_missing_work_or_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('evidence/observation.md', 'crates/tdns/src/lib.rs',
                         'crates/tdns/tests/deviation.rs'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('synthetic test marker')
            register = root / 'deviations.tsv'
            row = dict(zip(COLUMNS, (
                'S05-TEST', 'S05-TEST-001', 'answer', 'reference answer',
                'safer answer', 'bounds a lookup', 'evidence/observation.md',
                'crates/tdns/src/lib.rs', 'crates/tdns/tests/deviation.rs',
                'pending independent review',
            )))

            def write(item):
                with register.open('w', newline='') as output:
                    writer = csv.DictWriter(output, fieldnames=COLUMNS, delimiter='\t')
                    writer.writeheader()
                    writer.writerow(item)

            write(row)
            self.assertEqual(check(root, register, frozenset()), 1)
            for field, invalid in (
                ('evidence', 'evidence/absent.md'),
                ('implementation', 'evidence/observation.md'),
                ('regression', 'evidence/observation.md'),
                ('reason', ''),
                ('review_status', ''),
                ('implementation', str(Path(__file__).resolve())),
            ):
                with self.subTest(field=field, invalid=invalid):
                    write({**row, field: invalid})
                    with self.assertRaises(ValueError):
                        check(root, register, frozenset())
            write(row)
            with self.assertRaises(ValueError):
                check(root, register, frozenset({'S05-ABSENT'}))
            with register.open('a', newline='') as output:
                csv.DictWriter(output, fieldnames=COLUMNS, delimiter='\t').writerow(row)
            with self.assertRaises(ValueError):
                check(root, register, frozenset())


if __name__ == '__main__':
    unittest.main()
