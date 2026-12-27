import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from check_powerdns_recursor import auth, check_trial, configure


class PowerDnsRecursorTests(unittest.TestCase):
    def setUp(self):
        path = auth.ROOT / 'evidence/s05/pq-dnssec-powerdns-recursor-244aff0.json'
        trials = json.loads(path.read_bytes())['pairs']
        self.trial = next(pair[0] for pair in trials if pair[0]['scenario'] == 'online-nsec3')

    def test_control_sockets_use_private_working_directories(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / ('deep-' * 24)
            authority = root / 'auth'
            authority.mkdir(parents=True)
            files = auth.package_files(root)
            files['schema'] = root / 'empty.sql'
            files['schema'].touch()
            auth.setup_database(authority, files)
            configure(root, bytes(32))
            self.assertIn('socket-dir=.', (authority / 'pdns.conf').read_text().splitlines())
            self.assertIn('  socket_dir: "."', (root / 'recursor.yml').read_text().splitlines())
            with patch.object(auth, 'service') as launch:
                auth.authority_service(files, authority, root / 'peer.log')
                self.assertEqual(launch.call_args.args[1], authority)
            with patch.object(auth.subprocess, 'check_output', return_value='udp-queries=2') as run:
                self.assertEqual(auth.counters(files['control'], authority), {'udp-queries': 2})
                self.assertEqual(run.call_args.kwargs['cwd'], authority)

    def test_terminal_denial_requires_ad_target_and_denial_proof(self):
        step = next(row for row in self.trial['rows']
                    if row['actor'] == 'ordinary' and row['step'] == 'missing-alias')
        response = step['response']
        for field, value in [('ad', False), ('cnames', []), ('proofs', [])]:
            with self.subTest(field=field), patch.dict(response, {field: value}):
                with self.assertRaises(ValueError):
                    check_trial(self.trial, before=False)

    def test_negative_repeat_requires_target_lookup_attributed_to_recursor(self):
        rows = self.trial['rows']
        index = next(i for i, row in enumerate(rows)
                     if row['actor'] == 'recursor' and row['step'] == 'missing-alias-warm')
        start = sum(rows[index - 1]['counts'].values())
        stop = sum(rows[index]['counts'].values())
        repeat = next(query for query in self.trial['queries'][start:stop] if query[3] == 'A')
        repeat[2] = auth.LEAF.rstrip('.')
        with self.assertRaisesRegex(ValueError, 'NSEC3 negative repeat'):
            check_trial(self.trial, before=False)
