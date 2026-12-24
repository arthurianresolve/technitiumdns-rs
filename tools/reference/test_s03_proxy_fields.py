"""Reject an unproved or mutable skipped PROXY field value."""

import json
import unittest

from s03_proxy_fields import validate
from s03_proxy_review import pairs
from archived_s03_fixture import archived_root


ROOT = archived_root()


def read(name):
    return json.loads((ROOT / 'evidence/s03/current' / (name + '.json')).read_bytes())


class ProxyFieldProofTests(unittest.TestCase):
    def test_exact_pins_and_both_compiler_trials_are_required(self):
        self.assertTrue(validate(ROOT, read('proxy-fields')))
        for mutation in ('source', 'compiler', 'missing', 'input'):
            data = read('proxy-fields')
            if mutation == 'source':
                data['sources']['nightly']['commit'] = '0' * 40
            elif mutation == 'compiler':
                data['builds']['msrv']['rustc_vv'] = data['builds']['nightly']['rustc_vv']
            elif mutation == 'missing':
                data['builds']['nightly']['trials'].pop()
            else:
                data['inputs'].pop('crates/tdns-transport/src/proxy.rs')
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate(ROOT, data)

    def test_family_pairs_require_pure_exhaustion_in_every_observation(self):
        base, report = read('transport-extensions'), read('proxy')
        for build in ('msrv', 'nightly'):
            for n in range(2):
                for field, value in (('tail_none', False), ('tail_unchanged', False), ('second_none', False),
                                     ('family', [True, True]), ('fields', ['TCP4'])):
                    data = read('proxy-fields')
                    data['builds'][build]['trials'][n][1][field] = value
                    with self.subTest(build=build, trial=n, field=field), self.assertRaisesRegex(ValueError, 'state or control'):
                        pairs(ROOT, base, report, data)

    def test_extra_field_is_a_positive_observer_control(self):
        data = read('proxy-fields')
        for build in data['builds'].values():
            self.assertFalse(build['trials'][0][-1]['tail_none'])
            self.assertFalse(build['trials'][0][-1]['tail_unchanged'])
        data['builds']['nightly']['trials'][0][-1]['tail_none'] = True
        with self.assertRaises(ValueError):
            validate(ROOT, data)
