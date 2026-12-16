import copy
import json
import unittest

from compare import ROOT
from compare_policy_refresh import validate_reviewed_refresh


class RefreshReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = ROOT / 'evidence/s04'
        cls.inputs = json.loads((evidence / 'list-refresh-inputs.json').read_text())
        cls.reference = json.loads((evidence / 'list-refresh-reference.json').read_text())

    def test_pinned_refresh(self):
        validate_reviewed_refresh(self.reference, self.inputs)

    def test_reference_cannot_silently_adopt_retention(self):
        for backend in ('core', 'advanced'):
            for variant in ('empty', 'invalid'):
                for stage in ('updated', 'restart'):
                    with self.subTest(backend=backend, variant=variant, stage=stage):
                        changed = copy.deepcopy(self.reference)
                        states = {r['stage']: r for r in changed['states']
                                  if r['backend'] == backend and r['variant'] == variant}
                        target, initial = states[stage], states['initial']
                        target['files'][1] = initial['files'][1]
                        for before, after in zip(initial['matched'], target['matched'], strict=True):
                            if 'B' in before['sources']:
                                after['sources'].append('B')
                                after['blocked'] = True
                        with self.assertRaisesRegex(ValueError, 'feed B'):
                            validate_reviewed_refresh(changed, self.inputs)

    def test_attribution_with_unchanged_aggregate(self):
        for variant, sources in (('error-with-cache', ['A']), ('empty', ['A', 'B'])):
            with self.subTest(variant=variant):
                changed = copy.deepcopy(self.reference)
                state = next(r for r in changed['states'] if r['backend'] == 'core'
                             and r['variant'] == variant and r['stage'] == 'updated')
                shared = next(m for m in state['matched'] if m['name'] == 'shared.lab.example.com')
                self.assertTrue(shared['blocked'])
                shared['sources'] = sources
                with self.assertRaisesRegex(ValueError, 'attribution'):
                    validate_reviewed_refresh(changed, self.inputs)

    def test_missing_and_duplicate_observations(self):
        for section in ('http', 'states'):
            for duplicate in (True, False):
                with self.subTest(section=section, duplicate=duplicate):
                    changed = copy.deepcopy(self.reference)
                    rows = changed[section]
                    if duplicate:
                        rows[0] = rows[1]
                    else:
                        rows.pop()
                    with self.assertRaisesRegex(ValueError, 'duplicate|incomplete'):
                        validate_reviewed_refresh(changed, self.inputs)
