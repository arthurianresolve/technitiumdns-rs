"""Reject wrong peers, inferred warm work and unbound development overlays."""

import copy
import struct
import unittest
from unittest.mock import patch

import compare_forwarding_index as compare
import capture_forwarding_index as capture
import forwarding_index_case as case
from policy_report_wire import read_name
from replay_forwarding_index import query_wire


class ForwardingIndexControls(unittest.TestCase):
    def test_producer_inventory_uses_the_actual_reference_project_files(self):
        self.assertIn('packages.lock.json', capture.PROJECT_FILES['NativeRoutes'])
        self.assertNotIn('packages.lock.json', capture.PROJECT_FILES['Forwarding'])
        for path in capture.SOURCES:
            with self.subTest(path=path):
                self.assertTrue((case.ROOT / path).is_file())

    def test_linear_control_retains_the_exact_prior_scanner(self):
        text = (case.ROOT / case.POLICY).read_text()
        identities = case.scanner_identity(text)
        changed = case.linear_source(text)
        self.assertEqual(case.scanner_identity(changed), identities)
        self.assertIn('select_rule(group.rules.iter().map(|rule| (rule, &rule.targets)), labels)', changed)
        with self.assertRaisesRegex(ValueError, 'prior linear scanner implementation changed'):
            case.linear_source(text.replace('domain.len() > previous.len()', 'domain.len() >= previous.len()'))

    def test_unknown_overlay_anchor_is_rejected(self):
        text = (case.ROOT / case.POLICY).read_text()
        with self.assertRaisesRegex(ValueError, 'overlay anchor changed'):
            case.observer_source(text.replace('        Some(ForwardRoute {', '        Some (ForwardRoute {'))
        with self.assertRaisesRegex(ValueError, 'overlay anchor changed'):
            case.original_source((case.ROOT / case.ORIGINAL).read_text().replace('args.Length != 4', 'args.Length != 9'))

    def test_root_and_literal_star_are_valid_independent_wire_inputs(self):
        for name in ('', 'a.*.b'):
            wire = query_wire(case.FIRST, name)
            observed, end = read_name(wire, 12)
            self.assertEqual(observed, name)
            self.assertEqual(wire[end:end + 4], b'\0\1\0\1')
            self.assertEqual(struct.unpack_from('!6H', wire), (case.FIRST, 0x100, 1, 0, 0, 1))

    def test_namespace_and_process_identity_are_actual_fields(self):
        actor = dict(pid=1, netns='net:[2]', parent_netns='net:[1]')
        compare.execution(actor)
        for key, value in (('pid', True), ('netns', 'net:[1]'), ('netns', None)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare.execution(dict(actor, **{key: value}))

    def physical_row(self):
        name = 'probe.example.com'; query = query_wire(case.FIRST, name)
        _, end = read_name(query, 12); question = query[12:end + 4]
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 14])
        peer_query = bytearray(query); struct.pack_into('!I', peer_query, len(peer_query) - 6, 0x8000)
        peer_reply = query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + question + answer
        client_reply = query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 1) + question + answer + query[-11:]
        return dict(id=case.FIRST, case_id='S05-FORWARD-001', order='setup', name=name, client=case.CLIENTS[0],
            phase='cold', daemon_pid=3, quiet_ms=100, query_hex=query.hex(), response_hex=client_reply.hex(),
            upstream=[dict(peer='fallback', source=['127.0.0.1', 50000], destination=['127.0.0.1', 54165],
                           query_hex=peer_query.hex(), response_hex=peer_reply.hex())])

    def test_same_client_answer_cannot_hide_a_wrong_actual_peer(self):
        row = self.physical_row()
        context = [('setup', dict(id='setup', name=row['name'], client=row['client']), 'cold')]
        with patch.object(case, 'cases', return_value=iter(context)):
            self.assertEqual(len(compare.physical_rows([row], [], role='index')), 1)
        row['upstream'][0]['peer'] = 'first'
        with patch.object(case, 'cases', return_value=iter(context)), self.assertRaisesRegex(ValueError, 'actual peer'):
            compare.physical_rows([row], [], role='index')

    def test_missing_cold_work_and_inferred_quiet_zero_are_rejected(self):
        original = self.physical_row()
        context = [('setup', dict(id='setup', name=original['name'], client=original['client']), 'cold')]
        for change in (lambda r: r.update(upstream=[]), lambda r: r.update(quiet_ms=False)):
            row = copy.deepcopy(original); change(row)
            with patch.object(case, 'cases', return_value=iter(context)), self.assertRaises(ValueError):
                compare.physical_rows([row], [], role='index')


if __name__ == '__main__':
    unittest.main()
