"""Controls for current-source Q045 release-pair attribution."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import s03_daemon_udp_destination as pinned
import s03_daemon_udp_destination_current as current


def site(symbol, count, value):
    return {
        'compiled_occurrence': symbol,
        'line': 1,
        'column': 1,
        'function_count': count,
        'true_count': count if value else 0,
        'false_count': 0 if value else count,
    }


def row(case, binary, profile, wildcard):
    return {
        'case': case,
        'binary_sha256': binary,
        'profile_sha256': profile,
        'sites': {
            'new': site('Destination3new', 2, wildcard),
            'send': site('Destination4send', 1, wildcard),
        },
    }


def trials():
    return [
        [row('wildcard', 'b' * 64, '1' * 64, True),
         row('concrete', 'b' * 64, '2' * 64, False)],
        [row('wildcard', 'b' * 64, '3' * 64, True),
         row('concrete', 'b' * 64, '4' * 64, False)],
    ]


class CurrentDestinationPairs(unittest.TestCase):
    def setUp(self):
        self.previous_sites = pinned.SITES
        pinned.SITES = current.source_sites()

    def tearDown(self):
        pinned.SITES = self.previous_sites

    def test_sites_follow_unique_source_anchors(self):
        result = current.source_sites()
        self.assertEqual(set(result), {'new', 'send'})
        self.assertEqual(result['new'][2], 'Destination3new')
        self.assertEqual(result['send'][2], 'Destination4send')
        self.assertNotEqual(result['new'][:2], result['send'][:2])

    def test_ambiguous_source_anchor_is_rejected(self):
        source = current.SOURCE.read_text()
        with self.assertRaisesRegex(ValueError, 'expected one current source anchor'):
            current.source_sites(source + '\nif bound.ip().is_unspecified() {\n')

    def test_constructor_invocations_follow_one_daemon_udp_socket(self):
        flow = current.source_flow()
        self.assertEqual(flow['destination_constructor_call_sites'],
                         {'bind_dns': 31, 'serve_datagrams': 200})
        self.assertEqual(flow['dns_listener_flow'],
                         {'bind_dns': 130, 'listener_retains_udp': 131, 'serve_udp': 370})
        self.assertEqual(flow['constructor_evaluations_per_daemon'], 2)

    def test_unmapped_constructor_invocation_is_rejected(self):
        source = current.INGRESS_SOURCE.read_text()
        with self.assertRaisesRegex(ValueError, 'call sites are incomplete or ambiguous'):
            current.source_flow(ingress=source + '\nlet _ = Destination::new(&udp);\n')

    def test_wildcard_concrete_pairs_keep_repeated_constructor_uncredited(self):
        pairs = current.validate_pairs(trials())
        self.assertEqual(len(pairs), 2)
        self.assertIn('two-call-site pair', pairs[0]['verdict'])
        self.assertIn('independent review pending', pairs[1]['verdict'])

    def test_repeated_profile_is_rejected(self):
        observations = trials()
        observations[1][1]['profile_sha256'] = observations[1][0]['profile_sha256']
        with self.assertRaisesRegex(ValueError, 'profiles are not independent'):
            current.validate_pairs(observations)

    def test_same_send_outcome_is_not_an_independence_pair(self):
        observations = trials()
        observations[0][1]['sites']['send'] = deepcopy(observations[0][0]['sites']['send'])
        with self.assertRaisesRegex(ValueError, 'daemon pair attribution differs'):
            current.validate_pairs(observations)


if __name__ == '__main__':
    unittest.main()
