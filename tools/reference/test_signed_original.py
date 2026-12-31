"""Mutation checks for the signed, source-bound reference and candidate comparisons."""

from copy import deepcopy
import unittest
from unittest.mock import patch

from denial_replay import pinned
import verify_integrated_bounds as integrated
import verify_signed_original as original
import verify_signed_shapes as shapes
import verify_signed_stale_ttl as stale


class SignedComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports = {m: pinned(m.REPORT, m.REPORT_SHA) for m in (integrated, original, shapes, stale)}

    def reject(self, module, index, change, error):
        report = self.reports[module]
        rows = list(report['rows'])
        rows[index] = deepcopy(rows[index])
        change(rows[index])
        with self.assertRaisesRegex(ValueError, error):
            module.validate(dict(report, rows=rows), require_current=False)

    def test_complete_replays(self):
        for module, replies in ((integrated, 192), (original, 634), (shapes, 64), (stale, 160)):
            with self.subTest(module=module.__name__):
                self.assertEqual(module.validate(self.reports[module], require_current=False)['replies'], replies)

    def test_archived_reports_do_not_qualify_the_current_runtime(self):
        expected = {
            integrated: dict(processes=72, anchors=66, replies=192, peers=584, local=192),
            original: dict(processes=254, anchors=246, replies=634, peers=1526),
            shapes: dict(processes=8, anchors=4, replies=64, peers=72),
            stale: dict(processes=20, replies=160, peers=196),
        }
        for module, result in expected.items():
            archived = pinned(module.ARCHIVE_REPORT, module.ARCHIVE_REPORT_SHA)
            with self.subTest(module=module.__name__):
                self.assertEqual(module.validate(archived, require_current=False), result)
                with self.assertRaisesRegex(ValueError, 'runtime source differs from current committed source'):
                    module.validate(archived, require_current=True)

    def test_archives_are_hashed_without_unpacking_and_still_reject_changes(self):
        for module in self.reports:
            with self.subTest(module=module.__name__), \
                    patch('denial_replay.gzip.decompress', side_effect=AssertionError('unexpected decode')), \
                    patch.object(module, 'ADMISSION_DOCS_SHA', '0' * 64):
                with self.assertRaisesRegex(ValueError, 'evidence digest differs'):
                    module.verify(require_current=False)

    def test_reference_and_shape_runs_bind_the_same_driver_and_window_helper(self):
        for module in (original, shapes):
            report = self.reports[module]
            with self.subTest(module=module.__name__):
                changed = dict(report['sources'])
                changed.pop('tools/reference/signed_reference_window.py')
                with self.assertRaisesRegex(ValueError, 'inputs differ'):
                    module.validate(dict(report, sources=changed), require_current=False)
                with self.assertRaisesRegex(ValueError, 'collector differs'):
                    module.validate(dict(report, driver_sha256='0' * 64), require_current=False)
        changed = dict(self.reports[shapes]['sources'])
        changed.pop(shapes.SOURCE)
        with self.assertRaisesRegex(ValueError, 'shape inputs differ'):
            shapes.validate(dict(self.reports[shapes], sources=changed), require_current=False)

    def test_a_later_valid_build_cannot_replace_the_recorded_capture_image(self):
        later = pinned(original.ROOT / 'evidence/s05/denial-corpus-68dc24e0/build.json',
                       '3a9f52718c44c56f0a71c4aada98833dd7f184feb434c6bd4b40808f293e6d8a')
        for module in (integrated, shapes, stale):
            report = dict(self.reports[module], build=later)
            with self.subTest(module=module.__name__), self.assertRaisesRegex(ValueError, 'build differs'):
                module.validate(report, require_current=False)

    def test_dispatch_refusal_is_distinct_from_authenticated_nodata(self):
        self.reject(original, 4, lambda r: r['replies'][2].update(flags=0x81a0), 'flags')
        self.reject(original, 6, lambda r: r['replies'][0].update(ede=[]), 'diagnostic')

    def test_wrong_signer_and_incomplete_denial(self):
        def wrong_signer(row):
            next(s for s in row['signatures'] if s['kind'] == 'NSEC')['signer'] = 'corpus.example.'
        self.reject(original, 27, wrong_signer, 'signature provenance')
        self.reject(original, 49, lambda r: r['replies'][0]['authority'].pop(), 'section count')

    def test_missing_peer_counts_and_changed_failure(self):
        self.reject(original, 75, lambda r: r['replies'][0]['peer'].pop(), 'peer count')
        self.reject(original, 70, lambda r: r['replies'][1].update(ede=[]), 'diagnostic')

    def test_original_lifetime_and_boundary(self):
        self.reject(original, 116, lambda r: r['replies'][1]['answers'][1].update(ttl=60), 'TTL')
        self.reject(original, 124, lambda r: r['replies'][4].update(after_ns=(r['generated'] + 5) * 10**9),
                    'outage boundary')
        self.reject(original, 126, lambda r: r['replies'][-1].update(authority=[]), 'section count')

    def test_expiration_rounding_requires_distinct_windows_and_results(self):
        for early in (94, 111):
            self.reject(original, early, lambda r: r['replies'][0].update(
                after_ns=r['generated'] * 10**9 + 500_000_000), 'ambiguous expiration')
            self.reject(original, early + 1, lambda r: r['replies'][0].update(
                before_ns=r['generated'] * 10**9 + 500_000_000), 'ambiguous expiration')
            self.reject(original, early + 1, lambda r: r['replies'][1].update(
                flags=0x81a3, ede=[]), 'diagnostic')

    def test_shape_eligibility_and_recovery(self):
        self.reject(shapes, 0, lambda r: r['candidate']['replies'][2].update(answers=r['supplied']), 'answer')
        self.reject(shapes, 1, lambda r: r['candidate']['replies'][-1].update(answers=r['supplied']), 'answer')
        self.reject(shapes, 2, lambda r: r['replies'][2].update(ede=[]), 'diagnostic')
        self.reject(shapes, 3, lambda r: r['fresh'][1].update(data='2001:db8::1'), 'data differs')

    def test_integrated_boundary_requires_the_timing_helper_and_both_timestamps(self):
        report = self.reports[integrated]
        sources = dict(report['sources'])
        sources.pop('tools/reference/signed_reference_window.py')
        with self.assertRaisesRegex(ValueError, 'integrated source differs'):
            integrated.validate(dict(report, sources=sources), require_current=False)
        index = next(i for i, row in enumerate(report['rows']) if row['profile']['value'] == 'expiration')
        self.reject(integrated, index, lambda r: r['replies'][1].update(
            after_ns=(r['generated'] + 1) * 10**9), 'signature boundary missed')
        self.reject(integrated, index, lambda r: r['replies'][0].update(
            before_ns=r['generated'] * 10**9 - 1), 'integrated time invalid')

    def test_integrated_authority_and_ttl(self):
        self.reject(integrated, 0, lambda r: r['replies'][1].update(local_sha256='0'*64), 'local authority')
        self.reject(integrated, 4, lambda r: r['replies'][2]['authority'][0].update(ttl=3), 'proof or TTL')
        self.reject(integrated, 5, lambda r: r['replies'][1].update(peer=[]), 'physical peer work')

    def test_order_and_identity(self):
        self.reject(original, -1, lambda r: r.update(label='substitute'), 'profile differs')
        self.reject(shapes, 0, lambda r: r['identity']['assemblies'][0].update(sha256='0'*64), 'trust context')
        self.reject(integrated, 0, lambda r: r.update(exit_code=False), 'profile differs')


if __name__ == '__main__':
    unittest.main()
