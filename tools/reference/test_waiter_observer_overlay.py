"""Preserve historical overlays and current client-waiter guard ownership."""

import hashlib
import json
import subprocess
import unittest

import waiter_deadline_case as case


class WaiterOverlayControls(unittest.TestCase):
    def test_recorded_pool_overlays_remain_byte_identical(self):
        for folder in ('waiter-deadlines', 'waiter-deadlines-counter-refresh', 'waiter-deadlines-pool-refresh',
                       'waiter-deadlines-encrypted-refresh', 'waiter-deadlines-admission-refresh',
                       'waiter-deadlines-83de0832'):
            record = json.loads((case.ROOT / 'evidence/s05' / folder / 'report.json').read_bytes())['build']
            original = subprocess.check_output(['git', 'show', f'{record["source_commit"]}:{case.POOL}'], cwd=case.ROOT, text=True)
            with self.subTest(folder=folder):
                self.assertEqual(hashlib.sha256(case.pool_source(original).encode()).hexdigest(), record['observer']['pool_sha256'])

    def test_current_overlay_keeps_client_waiter_in_the_original_scope(self):
        text = case.pool_source((case.ROOT / case.POOL).read_text())
        self.assertIn('let (receiver, permit, _client_waiter, stale) = {', text)
        self.assertIn('(rx, permit, client_waiter, stale_key.is_some())', text)

    def test_wrapper_forwards_identity_and_preserves_counters(self):
        source = (case.ROOT / case.POOL).read_text()
        text = case.pool_source(source)
        self.assertIn('self.lookup_inner(key, address, Some(request), server_limit, ingress_deadline, observer_client)', text)
        self.assertIn('.lookup_native_inner(key, address, request, server_limit, ingress_deadline, observer_client)', text)
        self.assertIn('self.lookup_inner(key, address, None, 1232, ingress_deadline, None)', text)
        self.assertEqual(text.count('observer_client: Option<std::net::IpAddr>'), 3)
        counters = lambda value: [line for line in value.splitlines() if 'self.counters.' in line]
        self.assertEqual(counters(text), counters(source))

    def test_unknown_or_duplicated_wrapper_is_rejected(self):
        source = (case.ROOT / case.POOL).read_text()
        for call in ('self.lookup_inner(key, address, Some(request), server_limit, ingress_deadline)',
                     '.lookup_native_inner(key, address, request, server_limit, ingress_deadline)',
                     'self.lookup_inner(key, address, None, 1232, ingress_deadline)'):
            for changed in ('', call + call):
                with self.subTest(call=call, changed=changed), self.assertRaisesRegex(ValueError, 'lookup wrapper changed'):
                    case.pool_source(source.replace(call, changed))

    def test_native_client_identity_is_separate_from_ecs_and_request(self):
        source = (case.ROOT / case.NATIVE).read_text()
        observed = case.native_source(source)
        self.assertIn('ingress.deadline,\n                Some(ingress.peer.ip()),\n                request,', observed)
        self.assertEqual(observed.replace('                Some(ingress.peer.ip()),\n', ''), source)
        with self.assertRaisesRegex(ValueError, 'caller anchor changed'):
            case.native_source(source + source)

    def test_unknown_binding_is_rejected(self):
        text = (case.ROOT / case.POOL).read_text().replace('_client_waiter, stale', '_other_guard, stale')
        with self.assertRaisesRegex(ValueError, 'binding anchor changed'):
            case.pool_source(text)


if __name__ == '__main__':
    unittest.main()
