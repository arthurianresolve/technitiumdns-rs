"""Keep the signed ECS build checkout limited to its actual inputs."""

import unittest

import replay_signed_ecs_overlap as replay


class SignedEcsCaptureCheckoutTests(unittest.TestCase):
    def test_sparse_checkout_excludes_archived_evidence(self):
        self.assertEqual(
            replay.CAPTURE_CHECKOUT_PATHS,
            ('crates', 'vendor', '.cargo', 'tools/reference'),
        )


if __name__ == '__main__':
    unittest.main()
