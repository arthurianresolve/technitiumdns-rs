"""Campaign diagnosis must preserve failures and never infer deployment credit."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

import replay_campaigns as campaigns


def row(name):
    return dict(id=name, checker=campaigns.COMMANDS.get(name, 'tools/reference/verify_example.py'),
                status='requalification_required', missing_inputs=[])


class CampaignReplayTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stderr(io.StringIO()))

    def test_registered_checks_are_addressable_and_restricted_to_reference_tools(self):
        for item in json.loads(campaigns.REGISTRY.read_bytes())['campaigns']:
            with self.subTest(name=item['id']):
                campaigns.command(item)
                self.assertTrue((campaigns.ROOT / item['checker']).is_file())
        for path in ('../outside.py', '/tmp/tool.py', 'tools/reference/../other.py', 'tools/reference/x;exit.py'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                campaigns.command(dict(row('fixture'), checker=path))
        with self.assertRaises(ValueError):
            campaigns.command(dict(row(campaigns.DEPLOYMENT), checker='tools/reference/example.py'))

    def test_failure_does_not_hide_later_results_or_grant_freshness(self):
        run = Mock(side_effect=[subprocess.CompletedProcess([], 1, '', 'stale'),
                                subprocess.CompletedProcess([], 0, '0', ''),
                                subprocess.CompletedProcess([], 0, 'ok', '')])
        results = campaigns.replay([row('first'), row('second'), dict(row('third'), missing_inputs=['file'])], run)
        self.assertEqual([r['result'] for r in results], ['failed', 'passed', 'missing_inputs'])
        self.assertTrue(all(r['inputs'] == 'requalification_required' for r in results))
        self.assertEqual(run.call_count, 3)

    def test_history_and_deployment_share_one_check_but_never_share_credit(self):
        for order in ((campaigns.HISTORY, campaigns.DEPLOYMENT), (campaigns.DEPLOYMENT, campaigns.HISTORY)):
            output = json.dumps(dict(target_host_campaign='unqualified', target_qualification_credit=0))
            run = Mock(return_value=subprocess.CompletedProcess([], 0, output, ''))
            result = campaigns.replay([row(name) for name in order], run)
            run.assert_called_once()
            self.assertEqual({r['id']: r['result'] for r in result},
                             {campaigns.HISTORY: 'passed', campaigns.DEPLOYMENT: 'unqualified'})

    def test_moving_candidate_cannot_emit_a_report(self):
        with patch.object(campaigns, 'clean_revision', side_effect=['a', 'b']), \
                patch.object(campaigns, 'assess', return_value=dict(campaigns=[row('fixture')])), \
                patch.object(campaigns, 'replay', return_value=[]), patch('sys.argv', ['replay']), \
                redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as stopped:
            campaigns.main()
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(output.getvalue(), '')
