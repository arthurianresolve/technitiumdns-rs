"""Exercise source relocation and reject ambiguous release-harness mappings."""

import copy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    's03_release_cases', ROOT / 'tools/decision-coverage/s03_release_cases.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class ReleaseHarnessSourceTests(unittest.TestCase):
    def test_locations_follow_source_lines_and_function_boundaries(self):
        source = ('fn other() {\n    if allowed {\n    }\n}\n\n'
                  'fn selected() {\n    if allowed {\n    }\n}\n')
        resolve = lambda text: collector.condition_location(text, 'selected', 'if allowed {', 'allowed')
        self.assertEqual(resolve(source), (7, 8))
        self.assertEqual(resolve('\n\n' + source), (9, 8))

    def test_missing_and_duplicate_source_conditions_fail(self):
        examples = (
            'fn other() {\n    if allowed {\n    }\n}\n',
            'fn selected() {\n    if changed {\n    }\n}\n',
            'fn selected() {\n    if allowed {\n    }\n    if allowed {\n    }\n}\n',
            'fn selected() {\n    if allowed {\n    }\n',
            'fn selected() {\n    if allowed {\n    }\n}\nfn selected() {\n}\n',
        )
        for source in examples:
            with self.subTest(source=source), self.assertRaises(ValueError):
                collector.condition_location(source, 'selected', 'if allowed {', 'allowed')

    def test_actual_selectors_resolve_each_expected_function(self):
        sites = collector.source_sites()
        self.assertEqual(len(sites), 4)
        self.assertEqual(len({site[0] for site in sites}), 4)
        for (_, path, line, column, marker, _), selector in zip(sites, collector.SELECTORS, strict=True):
            text = path.read_text().splitlines()[line - 1]
            self.assertTrue(text[column - 1:].startswith(selector[4]), marker)

    def test_only_one_executed_single_evaluation_mapping_is_eligible(self):
        function = dict(name='connect_before::one', count=1,
                        filenames=[str(collector.EGRESS)], branches=[[5, 8, 5, 30, 0, 1, 0, 0, 4]])
        report = dict(data=[dict(functions=[function])])
        self.assertEqual(collector.branch(report, collector.EGRESS, 5, 8, 'connect_before'),
                         dict(compiled_occurrence='connect_before::one', true_count=0, false_count=1))
        for change in ('another copy', 'merged', 'wrong source', 'wrong column', 'wrong function'):
            changed = copy.deepcopy(report)
            fn = changed['data'][0]['functions'][0]
            if change == 'another copy':
                changed['data'][0]['functions'].append(copy.deepcopy(fn))
            elif change == 'merged':
                fn['count'] = 2
                fn['branches'][0][4] = 1
            elif change == 'wrong source':
                fn['filenames'] = [str(collector.CRYPTO)]
            elif change == 'wrong column':
                fn['branches'][0][1] = 9
            else:
                fn['name'] = 'another_function'
            with self.subTest(change=change), self.assertRaises(ValueError):
                collector.branch(changed, collector.EGRESS, 5, 8, 'connect_before')


if __name__ == '__main__':
    unittest.main()
