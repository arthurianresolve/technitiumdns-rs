"""Keep current S03 physical record selection tied to its live mapping."""

import unittest

import ecs_maximum_copies
import verify_s03_http_physical
import verify_quiescence_copies


class ImageBoundMappingTests(unittest.TestCase):
    def test_http_records_are_taken_from_the_image_bound_mapping(self):
        records = [dict(physical_record=5319), dict(physical_record=14518)]
        disposition = {'functions': {'symbol': {'physical_counter_records': records}}}
        self.assertEqual(verify_s03_http_physical.capture.bound_record_ids(disposition, 'symbol'),
                         (5319, 14518))
        metadata = {'symbol': 'symbol', 'binary_sha256': {'instrumented': '0' * 64}}
        self.assertEqual(verify_s03_http_physical.record_ids(metadata, disposition), (5319, 14518))
        with self.assertRaisesRegex(ValueError, 'unregistered HTTP counter layout'):
            verify_s03_http_physical.record_ids(metadata)
        for invalid in ([dict(physical_record=5319), dict(physical_record=5319)],
                        [dict(physical_record=5319), dict(physical_record=True)],
                        [dict(physical_record=5319)]):
            altered = {'functions': {'symbol': {'physical_counter_records': invalid}}}
            with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
                verify_s03_http_physical.capture.bound_record_ids(altered, 'symbol')

    def test_ecs_mapping_supplies_records_and_current_source_span(self):
        disposition = {'functions': {'symbol': {
            'physical_counter_records': [dict(physical_record=5259), dict(physical_record=5977)],
            'live_mapping': {'regions': [dict(kind=4, span=[1331, 12, 1331, 29])]},
        }}}
        self.assertEqual(ecs_maximum_copies.bound_layout(disposition, 'symbol'),
                         ((5259, 5977), [1331, 12, 1331, 29]))
        disposition['functions']['symbol']['physical_counter_records'][1]['physical_record'] = 5259
        with self.assertRaisesRegex(ValueError, 'mapping or physical records differ'):
            ecs_maximum_copies.bound_layout(disposition, 'symbol')

    def test_quiescence_schema_uses_historical_pin_and_current_source(self):
        self.assertEqual(
            verify_quiescence_copies.NATIVE_RESOURCE_VERSIONS[
                'be94763140c7c795cdc37310c979f7259e3c6091c7faed5e02941d41dcf52d14'],
            6,
        )
        build = {'binary_sha256': '0' * 64, 'source_commit': 'source-is-supplied'}
        self.assertEqual(verify_quiescence_copies.native_resource_version(
            build, b'native_resource_budget version=7 sampling=best_effort'), 7)


if __name__ == '__main__':
    unittest.main()
