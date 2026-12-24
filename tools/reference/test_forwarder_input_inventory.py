import unittest

from verify_forwarder_trials import validate_input_inventory


class InputInventoryTests(unittest.TestCase):
    def test_build_inputs_can_change_while_original_expectations_remain_fixed(self):
        old = {'Cargo.lock': 'old', 'tools/reference/collector.py': 'old-code',
               'evidence/s05/expected.json': 'independent-expectations'}
        current = dict(old, **{'Cargo.lock': 'new', 'tools/reference/collector.py': 'new-code'})
        validate_input_inventory(current, old)
        # This inventory check is followed by producer/current hash validation
        # for every input and complete committed-runtime qualification.
        for missing in old:
            changed = current.copy()
            del changed[missing]
            with self.assertRaisesRegex(ValueError, 'fixture set'):
                validate_input_inventory(changed, old)
        current['evidence/s05/expected.json'] = 'candidate-derived'
        with self.assertRaisesRegex(ValueError, 'fixture set'):
            validate_input_inventory(current, old)
