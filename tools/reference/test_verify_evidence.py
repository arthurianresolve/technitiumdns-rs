"""The aggregate driver preserves phase order, provenance handoffs and failures."""

from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import unittest
from unittest.mock import patch

import verify_evidence


SECTIONS = (
    'current', 'foundation', 'policy', 'cache_denials', 'ecs_privacy',
    'wire_fallbacks', 'sharing', 'stale', 'validation', 'signed_stale',
    'views_ecs', 'forwarding', 'dnssec', 'authority', 'followups',
)


class VerifyEvidenceTests(unittest.TestCase):
    def replay(self, failing=None):
        calls = []
        core, blocking, forwarding = object(), object(), object()
        expected, reply, validation = object(), object(), object()
        results = {'policy': (core, blocking, forwarding),
                   'sharing': (expected, reply), 'validation': validation}

        def section(name):
            def verify(*args):
                calls.append((name, args))
                if name == failing:
                    raise ValueError(f'{name} rejected the evidence')
                return results.get(name)
            return SimpleNamespace(verify=verify)

        package = SimpleNamespace(**{name: section(name) for name in SECTIONS[:-1]})
        modules = {'evidence_checks': package, 'verify_s05_followups': section('followups')}
        with patch.dict(sys.modules, modules):
            if failing:
                with self.assertRaisesRegex(ValueError, f'{failing} rejected the evidence'):
                    verify_evidence.main(['--comparisons-only'])
            else:
                self.assertEqual(verify_evidence.main(['--comparisons-only']), 0)
        return calls, {
            'sharing': (core, blocking, forwarding),
            'stale': (expected, reply),
            'validation': (expected,),
            'signed_stale': (validation,),
        }

    def test_all_comparisons_keep_order_and_pass_checked_provenance(self):
        calls, arguments = self.replay()
        self.assertEqual([name for name, _ in calls], list(SECTIONS))
        for name, args in calls:
            self.assertEqual(args, arguments.get(name, ()), name)

    def test_each_rejection_stops_later_comparisons_and_final_freshness_check(self):
        for index, name in enumerate(SECTIONS):
            with self.subTest(section=name):
                calls, _ = self.replay(failing=name)
                self.assertEqual([section for section, _ in calls], list(SECTIONS[:index + 1]))

    def test_no_arguments_uses_the_existing_two_phase_runner(self):
        with patch('evidence_runner.verify_in_phases', return_value=7) as run, \
                patch.object(verify_evidence, 'verify') as compare:
            self.assertEqual(verify_evidence.main([]), 7)
        run.assert_called_once_with(Path(verify_evidence.__file__))
        compare.assert_not_called()

    def test_invalid_arguments_are_rejected_before_loading_comparisons(self):
        for args in (['--unknown'], ['--comparisons-only', 'extra']):
            with self.subTest(args=args), patch.object(verify_evidence, 'verify') as compare:
                with self.assertRaisesRegex(SystemExit, r'usage: verify_evidence.py \[--comparisons-only\]'):
                    verify_evidence.main(args)
                compare.assert_not_called()

    def test_import_does_not_load_or_execute_comparison_sections(self):
        folder = Path(__file__).resolve().parent
        code = ("import sys\nsys.path.insert(0, sys.argv[1])\nimport verify_evidence\n"
                "if {'evidence_checks', 'evidence_runner'} & sys.modules.keys():\n"
                "    raise RuntimeError('import loaded the verification phases')\n")
        result = subprocess.run([sys.executable, '-B', '-c', code, str(folder)],
                                capture_output=True, text=True, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))


if __name__ == '__main__':
    unittest.main()
