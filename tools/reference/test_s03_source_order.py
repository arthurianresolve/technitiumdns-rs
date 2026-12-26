"""Reject an obsolete release map before reading ranges against another source tree."""

import unittest
from unittest.mock import patch

import verify_current_transport as transport


class SourceOrder(unittest.TestCase):
    def test_map_precedes_source_span_checks(self):
        with patch.object(transport, 'validate_map', side_effect=ValueError('obsolete map')) as guard, \
                patch.object(transport, 'validate_audit') as spans:
            with self.assertRaisesRegex(ValueError, 'obsolete map'):
                transport.derive(transport.ROOT)
            guard.assert_called_once()
            spans.assert_not_called()
