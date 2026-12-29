"""Reject the shared-cache stock/observer substitution before capture."""

from pathlib import Path
import subprocess
import tempfile
import unittest

import native_stock_build as stock


class StockBuildControls(unittest.TestCase):
    def test_build_checkout_materializes_only_pinned_cargo_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / 'source'
            checkout = Path(work) / 'build'
            root.mkdir()
            inputs = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo/config.toml',
                      'crates/tdnsd/src/main.rs', 'vendor/hickory-net/src/lib.rs']
            for name in [*inputs, 'evidence/archive.json']:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name)
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                            'commit', '-qm', 'inputs'], cwd=root, check=True)
            commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
            (root / 'Cargo.lock').write_text('dirty')
            stock.build_checkout(root, checkout, commit)
            for name in inputs:
                self.assertEqual((checkout / name).read_text(), name)
            self.assertFalse((checkout / 'evidence').exists())
            self.assertEqual((root / 'Cargo.lock').read_text(), 'dirty')
            self.assertTrue((root / 'evidence/archive.json').exists())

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
