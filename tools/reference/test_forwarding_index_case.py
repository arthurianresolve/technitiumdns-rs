"""Reject wrong peers, inferred warm work and unbound development overlays."""

import copy
import hashlib
import struct
import unittest
from unittest.mock import patch

import compare_forwarding_index as compare
import capture_forwarding_index as capture
import forwarding_index_case as case
from policy_report_wire import read_name
from replay_forwarding_index import query_wire
from replay_authority import query as authority_query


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

    def test_original_events_freeze_headers_questions_and_client_endpoints(self):
        source = case.original_source((case.ROOT / case.ORIGINAL).read_text())
        self.assertIn('CloneHeadersAndQuestions', source)
        self.assertEqual(source.count('Enqueue((Snapshot(request), new IPEndPoint('), 2)
        self.assertNotIn('Enqueue((request, remoteEP', source)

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

    def test_root_reply_decodes_without_the_shared_nonroot_encoder(self):
        request = struct.pack('!6H', 44025, 0x100, 1, 0, 0, 1) + b'\0\0\1\0\1'
        opt = struct.pack('!BHHIH', 0, 41, 1232, 0, 0)
        reply = struct.pack('!6H', 44025, 0x8180, 1, 1, 0, 1) + b'\0\0\1\0\1'
        reply += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 10]) + opt
        row = dict(query_hex=(request + opt).hex(), response_hex=reply.hex())
        self.assertEqual(compare.response(row, ''), ['8180', ['. 60 IN A 192.0.2.10'], [], ['OPT 1232']])
        for field, packet in (
            ('query_hex', request[:13] + b'\0' + request[13:] + opt),
            ('query_hex', request + struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0)),
            ('response_hex', b'\0\0' + reply[2:]),
            ('response_hex', reply[:13] + b'\0' + reply[13:]),
            ('response_hex', reply + b'\0'),
        ):
            with self.subTest(field=field, packet=packet), self.assertRaises(ValueError):
                compare.response(dict(row, **{field: packet.hex()}), '')

    def physical_row(self):
        name = 'probe.example.com'; query = query_wire(case.FIRST, name)
        _, end = read_name(query, 12); question = query[12:end + 4]
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 14])
        peer_query = query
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

    def test_explicit_peer_workload_preserves_clear_do(self):
        row = self.physical_row()
        context = [('setup', dict(id='setup', name=row['name'], client=row['client']), 'cold')]
        peer = bytearray.fromhex(row['upstream'][0]['query_hex'])
        struct.pack_into('!I', peer, len(peer) - 6, 0x8000)
        row['upstream'][0]['query_hex'] = peer.hex()
        with patch.object(case, 'cases', return_value=iter(context)), self.assertRaisesRegex(ValueError, 'EDNS'):
            compare.physical_rows([row], [], role='index')

    def internal_row(self):
        names = ['x.lab.example.com', 'lab.example.com', 'example.com', 'com']
        return dict(order='empty-target', phase='cold', name=names[0], internal_app=[dict(
            id=0, name=names[0], kind=1, dns_class=1, client='0.0.0.0:0', protocol='Tcp',
            recursion_allowed=True, response_present=False,
            query_hex=authority_query(0, names[0], 1, 0x100, edns=False).hex(),
            query_sha256=hashlib.sha256(authority_query(0, names[0], 1, 0x100, edns=False)).hexdigest()), *[dict(
            id=0, name=name, kind=2, dns_class=1, client='0.0.0.0:0', protocol='Tcp',
            recursion_allowed=False, response_present=False,
            query_hex=authority_query(0, name, 2, 0x100, edns=False).hex(),
            query_sha256=hashlib.sha256(authority_query(0, name, 2, 0x100, edns=False)).hexdigest())
            for name in names]])

    def test_internal_cache_and_delegation_callbacks_retain_their_own_identity(self):
        row = self.internal_row()
        self.assertEqual(compare.internal_requests(row, dict(routes=None)),
                         [{k: v for k, v in e.items() if k != 'query_hex'} for e in row['internal_app']])
        for field, value in (('id', False), ('kind', 28), ('client', '127.0.0.1:50000'),
                             ('protocol', 'Udp'), ('recursion_allowed', False), ('response_present', True),
                             ('query_sha256', '0' * 64)):
            changed = copy.deepcopy(row); changed['internal_app'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                compare.internal_requests(changed, dict(routes=None))

    def test_internal_suffix_walk_cannot_be_omitted_reordered_or_misattributed(self):
        for change in (lambda r: r['internal_app'].pop(), lambda r: r.update(internal_app=[]),
                       lambda r: r.update(internal_app=None), lambda r: r['internal_app'].reverse()):
            row = self.internal_row(); change(row)
            with self.assertRaises(ValueError):
                compare.internal_requests(row, dict(routes=None))
        with self.assertRaises(ValueError):
            compare.internal_requests(self.internal_row(), dict(routes=[{}]))


if __name__ == '__main__':
    unittest.main()
