import copy
import json
import struct
import unittest

from compare import ROOT
from compare_resolver_ecs_stale_zero_ttl import validate_reference
from policy_report_wire import record_sections


class ResolverEcsStaleZeroTtlReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = ROOT / 'evidence/s05'
        cls.input_bytes = (root / 'resolver-ecs-stale-zero-ttl-inputs.json').read_bytes()
        cls.inputs = json.loads(cls.input_bytes)
        cls.report = json.loads((root / 'resolver-ecs-stale-zero-ttl-reference.json').read_bytes())

    def test_pinned_report(self):
        validate_reference(self.report, self.inputs, self.input_bytes)

    def test_rejects_changed_refresh_answer(self):
        changed = copy.deepcopy(self.report)
        row = changed['trial']['rows'][2]
        row['response_hex'] = row['response_hex'].replace('c0000203', 'c0000209')
        with self.assertRaisesRegex(ValueError, 'client A answer differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_ttl_outside_aging_bound(self):
        changed = copy.deepcopy(self.report)
        row = changed['trial']['rows'][3]
        wire = bytearray.fromhex(row['response_hex'])
        answer = record_sections(wire)[0][0]
        wire[answer.offset - 6:answer.offset - 2] = struct.pack('!I', 57)
        row['response_hex'] = wire.hex()
        with self.assertRaisesRegex(ValueError, 'warm client TTL differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_retained_zero_ttl_change(self):
        changed = copy.deepcopy(self.report)
        changed['trial']['rows'][2]['retained_after'][0]['original_ttl'] = 1
        with self.assertRaisesRegex(ValueError, 'cache state differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_removed_disjoint_answer(self):
        changed = copy.deepcopy(self.report)
        changed['trial']['rows'][3]['retained_after'].pop()
        with self.assertRaisesRegex(ValueError, 'cache state differs'):
            validate_reference(changed, self.inputs, self.input_bytes)

    def test_rejects_changed_assembly_digest(self):
        changed = copy.deepcopy(self.report)
        changed['provenance']['assemblies'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'loaded assembly digest differs'):
            validate_reference(changed, self.inputs, self.input_bytes)
