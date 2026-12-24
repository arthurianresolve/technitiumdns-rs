"""Reject the shared-cache stock/observer substitution before capture."""

import unittest

import native_stock_build as stock


class StockBuildControls(unittest.TestCase):
    def artifacts(self):
        return [dict(reason='compiler-artifact', manifest_path=str(stock.ROOT / 'crates' / crate / 'Cargo.toml'),
                     target=dict(name=crate.replace('-', '_')), fresh=False)
                for crate in ('tdns-resolver', 'tdnsd')]

    def test_reused_resolver_or_daemon_is_rejected(self):
        for index in (0, 1):
            rows = self.artifacts(); rows[index]['fresh'] = True
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'reused a repository artifact'):
                stock.project_artifacts(rows)

    def test_external_cache_can_be_reused_but_repository_artifacts_cannot(self):
        rows = self.artifacts()
        external = dict(reason='compiler-artifact', manifest_path='/external/registry/dependency/Cargo.toml',
                        target=dict(name='dependency'), fresh=True)
        expected = stock.project_artifacts(rows)
        self.assertEqual(stock.project_artifacts([external, *rows]), expected)
        vendor = dict(external, manifest_path=str(stock.ROOT / 'vendor/hickory-net/Cargo.toml'))
        with self.assertRaisesRegex(ValueError, 'reused a repository artifact'):
            stock.project_artifacts([vendor, *rows])

    def test_missing_compilation_cannot_claim_a_stock_build(self):
        for rows in ([], self.artifacts()[:1], self.artifacts()[1:]):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, 'omitted resolver or daemon'):
                stock.project_artifacts(rows)


if __name__ == '__main__':
    unittest.main()
