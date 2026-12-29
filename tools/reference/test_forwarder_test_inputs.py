"""Controls for source-bound forwarding modules and embedded fixture inputs."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from forwarder_test_inputs import TEST_PATHS, forwarding_test_inputs, included_paths


class ForwarderTestInputTests(unittest.TestCase):
    def test_only_real_macro_calls_add_literal_inputs(self):
        source = '''
// include_str!("missing-comment.json")
/* outer /* include_bytes!("missing-nested.json") */ comment */
let text = r#"include_str!("missing-string.json")"#;
let data = include_str! /* marker */ ("../fixture.json",);
let bytes = include_bytes!("bytes.bin");
'''
        self.assertEqual(list(included_paths('tests/modules/a.rs', source)),
                         ['tests/fixture.json', 'tests/modules/bytes.bin'])

    def test_dynamic_and_escaped_paths_require_explicit_classification(self):
        for source in ('include_str!(concat!("a", ".json"))',
                       'include_str![concat!("a", ".json")]',
                       'include_bytes!{concat!("a", ".bin")}',
                       r'include_str!("escaped\\name.json")'):
            with self.subTest(source=source):
                with self.assertRaisesRegex(ValueError, 'literal path'):
                    list(included_paths('test.rs', source))

    def test_alternate_macro_delimiters_are_inventoried(self):
        self.assertEqual(list(included_paths('test.rs',
                         'include_str!["a.json"]; include_bytes!{"b.bin",}')),
                         ['a.json', 'b.bin'])

    def test_raw_literal_paths_keep_their_contents(self):
        self.assertEqual(list(included_paths('test.rs',
                         'include_str!(r"a.json"); include_bytes!(r#"b.bin"#);')),
                         ['a.json', 'b.bin'])

    def test_repository_escape_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'escapes the repository'):
            list(included_paths('test.rs', 'include_str!("../outside.json")'))

    def test_whitespace_before_macro_bang_is_allowed(self):
        self.assertEqual(list(included_paths('test.rs',
                         'include_str /* gap */ ! ("a.json"); include_bytes !{"b.bin"}')),
                         ['a.json', 'b.bin'])

    def test_include_recursion_uses_the_macro_kind(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected = self.make_repository(root)
            fragment = 'crates/tdnsd/tests/forwarding_config/part.inc'
            fixture = 'fixtures/extra.json'
            data = 'fixtures/data.rs'
            (root / TEST_PATHS[0]).write_text('include!("forwarding_config/part.inc");')
            (root / fragment).write_text(
                'include!("part.inc"); include_str!("../../../../fixtures/extra.json");'
                'include_bytes!("../../../../fixtures/data.rs");')
            (root / fixture).write_text('{}')
            (root / data).write_bytes(bytes([255]))
            subprocess.run(['git', 'add', '.'], cwd=root, check=True)
            subprocess.run(['git', '-c', 'user.name=Fixture', '-c',
                            'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'Include fragment'],
                           cwd=root, check=True)
            self.assertEqual(forwarding_test_inputs(root, 'HEAD'), expected | {fragment, fixture, data})

    def make_repository(self, root, *, missing=False):
        files = {
            TEST_PATHS[0]: 'mod helpers;\n',
            'crates/tdnsd/tests/forwarding_config/helpers.rs':
                'include_str!("../../../../fixtures/expected.json");\n',
            'crates/tdnsd/tests/forwarding_config/signal.py': 'pass\n',
            TEST_PATHS[2]: 'fn receive() {}\n',
        }
        if not missing:
            files['fixtures/expected.json'] = '{"independent":true}\n'
        for name, contents in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
        subprocess.run(['git', 'init', '--quiet'], cwd=root, check=True)
        subprocess.run(['git', 'add', '.'], cwd=root, check=True)
        subprocess.run(['git', '-c', 'user.name=Fixture', '-c',
                        'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'Freeze inputs'],
                       cwd=root, check=True)
        return set(files)

    def test_modules_scripts_and_fixtures_come_from_the_committed_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected = self.make_repository(root)
            self.assertEqual(forwarding_test_inputs(root, 'HEAD'), expected)
            (root / TEST_PATHS[0]).write_text('include_str!("uncommitted.json");')
            self.assertEqual(forwarding_test_inputs(root, 'HEAD'), expected)

    def test_missing_include_is_not_an_empty_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.make_repository(root, missing=True)
            with self.assertRaisesRegex(ValueError, 'expected a committed source blob'):
                forwarding_test_inputs(root, 'HEAD')


if __name__ == '__main__':
    unittest.main()
