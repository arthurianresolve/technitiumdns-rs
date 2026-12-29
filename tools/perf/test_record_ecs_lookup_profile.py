"""Input validation and publication checks for the MI-028 recorder."""

import json
from pathlib import Path
import tempfile
import unittest

import record_ecs_lookup_profile as recorder


def sample_run(families=('ipv4', 'ipv6')):
    lines = [recorder.HEADER]
    for family in families:
        for views in recorder.VIEWS:
            for scopes in recorder.SCOPES:
                lines.append(
                    f'{family}, {views}, {scopes}, {views * scopes}, '
                    '500000, 7, 10.000;11.000;12.000;13.000;14.000;15.000;16.000, 13.000'
                )
    return '\n'.join(lines) + '\n'


class EcsLookupRecorderTests(unittest.TestCase):
    def test_complete_ordered_dual_stack_profile_is_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'run.csv'
            path.write_text(sample_run())
            workloads = recorder.parse_run(path, family_order=('ipv4', 'ipv6'))
        self.assertEqual(len(workloads), 40)
        self.assertEqual(workloads[0]['family'], 'ipv4')
        self.assertEqual(workloads[-1]['family'], 'ipv6')

    def test_changed_family_order_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'run.csv'
            path.write_text(sample_run(('ipv6', 'ipv4')))
            with self.assertRaisesRegex(ValueError, 'family order differs'):
                recorder.parse_run(path, family_order=('ipv4', 'ipv6'))

    def test_non_finite_samples_are_rejected(self):
        content = sample_run().replace('10.000;11.000;12.000;13.000;14.000;15.000;16.000',
                                       '10.000;11.000;12.000;13.000;14.000;15.000;nan', 1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'run.csv'
            path.write_text(content)
            with self.assertRaisesRegex(ValueError, 'invalid workload'):
                recorder.parse_run(path, family_order=('ipv4', 'ipv6'))

    def test_report_publication_replaces_file_with_complete_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'report.json'
            path.write_text('{"old": true}\n')
            recorder.atomic_report_write(path, {'schema': 2, 'case_id': 'S05-ECS-001'})
            self.assertEqual(json.loads(path.read_text()), {
                'schema': 2,
                'case_id': 'S05-ECS-001',
            })
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == '__main__':
    unittest.main()
