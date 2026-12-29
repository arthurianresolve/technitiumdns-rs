"""Bind listener condition occurrences to both retained source revisions."""

from pathlib import Path
import subprocess
import unittest

import s03_listener_socket_cases as cases

ROOT = Path(__file__).resolve().parents[2]


class ListenerSourceMappingTests(unittest.TestCase):
    def test_registered_source_spans_select_the_exact_primitive_expressions(self):
        for commit in ('a807b76241ac6d325362a48509cbd4246bdcff90',
                       'd063d3e0a9fccc5076a8be37381541d772e5909d'):
            with self.subTest(commit=commit):
                source = subprocess.check_output(['git', 'show', f'{commit}:{cases.SOURCE}'], cwd=ROOT)
                lines = source.splitlines()
                for (line, start, end, stop), expression in zip(
                        cases.condition_spans(source), cases.EXPRESSIONS, strict=True):
                    self.assertEqual(line, end)
                    self.assertEqual(lines[line - 1][start - 1:stop - 1].decode(), expression)

    def test_unregistered_source_cannot_reuse_a_condition_mapping(self):
        source = subprocess.check_output(
            ['git', 'show', f'd063d3e0a9fccc5076a8be37381541d772e5909d:{cases.SOURCE}'], cwd=ROOT)
        with self.assertRaisesRegex(ValueError, 'unregistered listener condition source'):
            cases.condition_spans(source.replace(b'expected.port() != 0', b'expected.port() == 0'))


if __name__ == '__main__':
    unittest.main()
