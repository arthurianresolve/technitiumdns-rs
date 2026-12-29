import csv
from pathlib import Path
import tempfile
import unittest

from compat_deviations import COLUMNS, check, check_adjudication


class CompatibilityDeviationTests(unittest.TestCase):
    def test_adjudication_requires_complete_table(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            register = root / 'technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv'
            register.parent.mkdir(parents=True)
            register.write_text('id\nS05-A\nS05-B\n')
            review = root / 'evidence/s05/COMPATIBILITY-ADJUDICATION.md'
            review.parent.mkdir(parents=True)
            header = ('| ID | Engineering disposition | Remaining evidence | Decision |\n'
                      '| --- | --- | --- | --- |\n')
            first = '| S05-A | Retain A | Capture warm reply | Review pending |\n'
            second = '| S05-B | Retain B | — | Review pending |\n'
            review.write_text(header + first + second)
            self.assertEqual(check_adjudication(root), 2)
            for invalid in (
                first + second,
                header + first + '\n' + second,
                header + first + '\nS05-B is pending.\n',
                header + first + second + second,
                header + first + second.replace('Retain B', ''),
                header + first + second.replace('—', ''),
                header + first + second.replace('Review pending', ''),
                header + first + second.replace(' | —', ''),
            ):
                with self.subTest(review=invalid):
                    review.write_text(invalid)
                    with self.assertRaises(ValueError):
                        check_adjudication(root)

    def test_project_register_has_traceable_entries(self):
        root = Path(__file__).resolve().parents[2]
        self.assertGreaterEqual(check(root), 33)

    def test_missing_s04_deviation_names_the_lost_record(self):
        root = Path(__file__).resolve().parents[2]
        source = root / 'technitiumdns-rs/Technitium-Rust-Compatibility-Deviations.tsv'
        with tempfile.TemporaryDirectory() as directory:
            register = Path(directory) / 'deviations.tsv'
            register.write_text(''.join(line for line in source.read_text().splitlines(keepends=True)
                                        if not line.startswith('S04-LAST-VALID\t')))
            with self.assertRaisesRegex(ValueError, 'missing compatibility deviations: S04-LAST-VALID'):
                check(root, register)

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
            for field in ('pinned_reference', 'intended_rust', 'reason', 'review_status'):
                for artifact in ('evidence/observation.md', 'evidence/absent.md'):
                    with self.subTest(field=field, artifact=artifact):
                        write({**row, field: row[field] + ';' + artifact})
                        with self.assertRaisesRegex(ValueError, f'unvalidated artifact path in {field}'):
                            check(root, register, frozenset())
            vendor = root / 'vendor/hickory-net/src/dnssec/mod.rs'
            vendor.parent.mkdir(parents=True)
            vendor.write_text('synthetic patched verifier')
            write({**row, 'implementation': 'vendor/hickory-net/src/dnssec/mod.rs'})
            self.assertEqual(check(root, register, frozenset()), 1)
            for package in ('hickory-proto', 'unreviewed-library'):
                candidate = root / f'vendor/{package}/src/verifier.rs'
                candidate.parent.mkdir(parents=True)
                candidate.write_text('synthetic patched verifier')
                write({**row, 'implementation': str(candidate.relative_to(root))})
                if package == 'hickory-proto':
                    self.assertEqual(check(root, register, frozenset()), 1)
                else:
                    with self.assertRaises(ValueError):
                        check(root, register, frozenset())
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
