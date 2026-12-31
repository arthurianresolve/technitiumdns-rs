"""Guard the narrowly approved sparse-worktree collector update."""

import json
from pathlib import Path
import subprocess
import unittest

import verify_forwarder_trials as trials


class SignedEcsCaptureUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build = json.loads((trials.FOLDER / 'build.json').read_bytes())
        cls.captured = subprocess.check_output(
            ['git', 'show', f"{build['peer_commit']}:{trials.SIGNED_ECS_COLLECTOR}"],
            cwd=trials.ROOT,
        ).decode()
        cls.current = (trials.ROOT / trials.SIGNED_ECS_COLLECTOR).read_text()

    def test_only_archived_evidence_is_removed_from_the_sparse_checkout(self):
        self.assertTrue(trials.signed_ecs_checkout_only_update(self.captured, self.current))

    def test_capture_behavior_changes_are_rejected(self):
        changed = self.current.replace(
            "commit = git('rev-parse', 'HEAD')",
            "commit = git('rev-parse', 'HEAD')\n    require(False, 'changed')", 1)
        self.assertFalse(trials.signed_ecs_checkout_only_update(self.captured, changed))

    def test_checkout_scope_changes_are_rejected(self):
        changed = self.current.replace(
            "'crates', 'vendor', '.cargo', 'tools/reference',",
            "'crates', 'vendor', '.cargo', 'tools/reference', 'evidence/s05',", 1)
        self.assertFalse(trials.signed_ecs_checkout_only_update(self.captured, changed))


if __name__ == '__main__':
    unittest.main()
