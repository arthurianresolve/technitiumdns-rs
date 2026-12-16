import copy
import json
import struct
import unittest

from compare import ROOT
from compare_resolver_reply import packets_match
from compare_resolver_views import client_wire, question


class ResolverReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / 'evidence/s05'
        cls.inputs = json.loads((folder / 'resolver-reply-inputs.json').read_text())
        cls.rows = json.loads((folder / 'resolver-reply-reference.json').read_text())['packets']

    def test_owner_class_address_ttl_and_correlated_flag_change(self):
        packets_match(self.rows, self.inputs)
        for field in ('owner', 'class', 'address', 'ttl', 'ad'):
            with self.subTest(field=field):
                rows = copy.deepcopy(self.rows)
                row = rows[0]
                wire = bytearray.fromhex(row['response_hex'])
                answer = len(bytes.fromhex(row['query_hex']))
                self.assertEqual(wire[answer:answer+2], b'\xc0\x0c')
                if field == 'ad':
                    wire[3] ^= 0x20
                    row['ad'] = False
                else:
                    offset, value = {'owner': (1, 16), 'class': (5, 3), 'address': (15, 2), 'ttl': (9, 0)}[field]
                    wire[answer + offset] = value
                row['response_hex'] = wire.hex()
                with self.assertRaises(ValueError):
                    packets_match(rows, self.inputs)

    def test_cname_target_and_negative_authority(self):
        for scenario, before, after in (
            ('mixed-proof', b'\x06target', b'\x06broken'),
            ('secure-denial', b'\x0ahostmaster', b'\x0ahostmastex'),
            ('mixed-authority', b'\x02ns', b'\x02xx'),
        ):
            with self.subTest(scenario=scenario):
                rows = copy.deepcopy(self.rows)
                row = next(r for r in rows if r['scenario'] == scenario)
                wire = bytes.fromhex(row['response_hex'])
                self.assertIn(before, wire)
                row['response_hex'] = wire.replace(before, after, 1).hex()
                with self.assertRaises(ValueError):
                    packets_match(rows, self.inputs)

    def test_view_answer_requires_question_owner_and_internet_class(self):
        inputs = json.loads((ROOT / 'evidence/s05/resolver-views-inputs.json').read_text())
        row = dict(id=24000, rcode=0, ad=False, cd=False, public_ecs=False, address='192.0.2.1', ttl=60)
        header = struct.pack('!6H', row['id'], 0x8180, 1, 1, 0, 0) + question(inputs)
        for owner, rr_class in ((12, 1), (16, 1), (12, 3)):
            answer = struct.pack('!HHHIH4B', 0xc000 | owner, 1, rr_class, 60, 4, 192, 0, 2, 1)
            row['response_hex'] = (header + answer).hex()
            if (owner, rr_class) == (12, 1):
                self.assertEqual(client_wire(row, inputs), (row['address'], 60))
            else:
                with self.assertRaises(ValueError):
                    client_wire(row, inputs)
