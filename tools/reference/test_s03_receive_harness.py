"""Reject shifted mappings, merged profiles and unisolated receive captures."""

import copy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    's03_udp_destination_single', ROOT / 'tools/decision-coverage/s03_udp_destination_single.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class ReceiveHarnessSourceTests(unittest.TestCase):
    def test_build_overlay_only_rebinds_the_original_module(self):
        original = collector.RUST.read_text()
        result = collector.harness_source(original)
        before = '#[path = "../../crates/tdns-transport/src/udp_destination.rs"]'
        after = f'#[path = "{collector.SOURCE}"]'
        self.assertEqual(result.replace(after, before), original)
        for source in (original + original, original.replace(before, 'mod different;')):
            with self.assertRaisesRegex(ValueError, 'module binding differs'):
                collector.harness_source(source)

    def test_locations_follow_source_and_reject_ambiguous_conditions(self):
        text = collector.SOURCE.read_text()
        locations = collector.locations(text)
        shifted = collector.locations('\n\n' + text)
        for key, location in locations.items():
            self.assertEqual(shifted[key], dict(line=location['line'] + 2, column=location['column']))
        for changed in (text.replace('MSG_TRUNC', 'MSG_CTRUNC'), text + text):
            with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                collector.locations(changed)

    def test_namespace_and_exit_identity_are_required(self):
        raw = dict(netns='net:[2]', parent_netns='net:[1]', links=['lo'], routes={'-4': [], '-6': []},
                   pid=17, exit_code=0)
        self.assertEqual(collector.execution(raw), dict(pid=17, exit_code=0, isolated_loopback=True))
        for key, value in (('netns', raw['parent_netns']), ('netns', True), ('pid', True),
                           ('exit_code', False), ('exit_code', 1), ('links', ['lo', 'eth0']),
                           ('routes', {'-4': [{'dst': 'default'}], '-6': []})):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, 'identity differs'):
                collector.execution(dict(raw, **{key: value}))

    def test_isolated_branch_rejects_repeated_counts_wrong_coordinates_and_copies(self):
        location = dict(line=5, column=12)
        function = dict(name='Destination7receive', count=1, filenames=[str(collector.SOURCE)],
                        branches=[[5, 12, 5, 30, 1, 0, 0, 0, 4]])
        report = dict(data=[dict(functions=[function])])
        self.assertEqual(collector.branch(report, location, 'Destination7receive')['true_count'], 1)
        for mutation in ('merged', 'copy', 'column', 'boolean'):
            changed = copy.deepcopy(report)
            fn = changed['data'][0]['functions'][0]
            if mutation == 'merged':
                fn['count'] = 2
                fn['branches'][0][5] = 1
            elif mutation == 'copy':
                changed['data'][0]['functions'].append(copy.deepcopy(fn))
            elif mutation == 'column':
                fn['branches'][0][1] = 13
            else:
                fn['count'] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                collector.branch(changed, location, 'Destination7receive')


if __name__ == '__main__':
    unittest.main()
