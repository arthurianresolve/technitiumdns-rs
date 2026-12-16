"""Negative controls for S06-PUBLISH and S06-DELEG."""
import copy
import unittest

from compare_zones import expected_publication, match_phase, match_publication, verify


class ZoneControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reference = verify()
        cls.original = reference['publication']
        cls.phases = reference['delegation']

    def snapshots(self):
        # Do not let a mutation change the reference or any adjacent observation.
        return [copy.deepcopy(r) for r in expected_publication(self.original)]

    def test_address_from_a_later_generation(self):
        rows = self.snapshots()
        by_step = {r['step']: r for r in rows}
        by_step['renamed']['zones'][0]['address'] = by_step['committed']['zones'][0]['address']
        with self.assertRaisesRegex(ValueError, 'renamed snapshot'):
            match_publication(self.original, rows)

    def test_silent_catalogue_takeover(self):
        rows = self.snapshots()
        takeover = next(r for r in rows if r['step'] == 'takeover')
        takeover['zones'][0]['catalog'] = takeover['zones'][1]['catalog']
        with self.assertRaisesRegex(ValueError, 'takeover snapshot'):
            match_publication(self.original, rows)

    def test_missing_restart(self):
        with self.assertRaisesRegex(ValueError, 'missing or repeated publication'):
            match_publication(self.original, self.snapshots()[:-1])

    def test_changed_opaque_byte(self):
        original = self.phases[6]
        for position in range(len(original['opaque'])):
            changed = copy.deepcopy(original)
            saved = changed['opaque'][position]
            data = bytearray.fromhex(saved['rdata'])
            data[-1] ^= 1
            saved['rdata'] = data.hex()
            with self.assertRaisesRegex(ValueError, 'reloaded opaque'):
                match_phase(original, changed, 'reloaded')

    def test_deleg_replaces_legacy_referral(self):
        original = self.phases[1]
        changed = copy.deepcopy(original)
        # Keep the query and ID intact. Substitute the DELEG-only reply.
        reply = changed['replies'][3]
        donor = self.phases[4]['replies'][3]
        self.assertEqual(reply['question'], donor['question'])
        self.assertTrue(donor['answer'] and reply['authority'])
        reply.update(donor, id=reply['id'])
        with self.assertRaisesRegex(ValueError, '42014 flags'):
            match_phase(original, changed, 'initial')

    def test_legacy_glue_is_part_of_the_comparison(self):
        original = self.phases[3]
        changed = copy.deepcopy(original)
        changed['replies'][0]['additional'].clear()
        with self.assertRaisesRegex(ValueError, '42031 additional'):
            match_phase(original, changed, 'imported')
