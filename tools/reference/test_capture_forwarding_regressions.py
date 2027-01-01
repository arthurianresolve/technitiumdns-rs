"""Pure parsing controls for current-source release regression capture."""

import unittest

from capture_forwarding_regressions import binary_from_build, test_summary


class ForwardingRegressionCaptureTests(unittest.TestCase):
    def test_summary_binds_names_and_result_counts(self):
        names, result = test_summary(
            'running 2 tests\ntest pool::first ... ok\ntest pool::second ... ok\n'
            'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; '
            '0 filtered out; finished in 0.01s\n'
        )
        self.assertEqual(names, ['pool::first', 'pool::second'])
        self.assertEqual(result['passed'], 2)

    def test_summary_rejects_failure(self):
        with self.assertRaisesRegex(ValueError, 'missing or failed'):
            test_summary('test result: FAILED. 1 passed; 1 failed; 0 ignored; finished in 0s')

    def test_build_selects_exact_test_binary(self):
        output = '{"reason":"compiler-artifact","target":{"name":"forwarding_config"},' \
                 '"executable":"/tmp/forwarding_config-a"}\n'
        with self.assertRaisesRegex(ValueError, 'expected one release test binary'):
            binary_from_build(output, 'other')


if __name__ == '__main__':
    unittest.main()
