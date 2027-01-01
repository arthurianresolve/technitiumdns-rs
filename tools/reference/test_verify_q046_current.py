import unittest
from unittest.mock import patch

import json
from pathlib import Path
import re
import subprocess
import tempfile

from compare_q046_resource_reporting import EvidenceError, validate_sample
from committed_sources import source_blobs
from verify_q046_current import (
    FOLDER,
    ORIGINAL_OBSERVER_SOURCE_PATHS,
    verify,
    verify_candidate_lockfile_bindings,
    verify_current_mapping_version,
    verify_original_source_bindings,
)
from q046_source_scope import (
    ROOT,
    SOURCE_PATHS,
    SCOPED_PATHS,
    EXTERNAL_TEST_MODULES,
    INLINE_TEST_MODULES,
    TEST_BODIES,
    _INACTIVE_FUNCTIONS,
    _UNSIGNED_ROUTES,
    SourceScopeError,
    check_source_freshness,
    project_source,
)
from rust_source_projection import normalize_rust


POOL = "crates/tdns-resolver/src/pool.rs"
SCOPED_CACHE = "crates/tdns-cache/src/lib.rs"
COUNTERS = "crates/tdns-resolver/src/counters.rs"
FORWARDER_RESOURCES = "crates/tdns-resolver/src/forwarder_resources.rs"
OBSERVER = "crates/tdnsd/tests/q046_resource_comparison.rs"
MAIN = "crates/tdnsd/src/main.rs"
DNSSEC = "vendor/hickory-net/src/dnssec/mod.rs"
UNSIGNED_CAPTURE = "dab34453151951db6821a44be699f7799969733f"
COUNTER_TEST = b"""
#[test]
fn s05_resource_counter_cap() {
    let counters = ResolverCounters::default();
    counters.0[ResolverEvent::Requests as usize].store(u64::MAX, Ordering::Relaxed);
    counters.record(ResolverEvent::Requests);
    assert_eq!(counters.snapshot().get(ResolverEvent::Requests), u64::MAX);
}
"""
COUNTER_FIXTURE = b"""
#[cfg(test)]
fn fresh_counters() -> ResolverCounters {
    ResolverCounters::default()
}
"""
ASYNC_COUNTER_TEST = b"""
#[cfg(test)]
#[tokio::test]
async fn counts_one_request() {
    let counters = fresh_counters();
    counters.record(ResolverEvent::Requests);
    tokio::task::yield_now().await;
    assert_eq!(counters.snapshot().get(ResolverEvent::Requests), 1);
}
"""
TEST_IMPORT = b"#[cfg(test)]\nuse std::time::Duration;\n"


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True, capture_output=True, check=True
    )
    return result.stdout.strip()


def fixture_item(item) -> str:
    body = "Duration, Instant};" if item.header.endswith("::{") else " const TEST: u8 = 0; }"
    return " ".join((*item.parents, item.header + body)) + " }" * len(item.parents)


def fixture_items(path: str) -> str:
    items = [fixture_item(item) for item in TEST_BODIES.get(path, ())]
    for name in INLINE_TEST_MODULES.get(path, ()):
        items.append(f"#[cfg(test)]\nmod {name} {{ fn cap_fixture() {{}} }}")
    for name in EXTERNAL_TEST_MODULES.get(path, ()):
        items.append(f'#[cfg(test)]\n#[path = "{name}.rs"]\nmod {name};')
    return "\n".join(items)


def source_fixture(root: Path) -> str:
    excluded = "".join(
        "// Q046-SCOPE-EXCLUDE-BEGIN multi-target-mask-cap\n"
        f"target cap v{index}\n"
        "// Q046-SCOPE-EXCLUDE-END multi-target-mask-cap\n"
        for index in range(5)
    )
    files = {path: "resource input v1\n" for path in SOURCE_PATHS}
    files.update({
        "crates/tdns-resolver/src/lib.rs": (
            "owner-before\n" + excluded + "owner-after\n"
        ),
        "crates/tdnsd/src/forwarding.rs": (
            "forwarding-before\n"
            "// Q046-SCOPE-EXCLUDE-BEGIN multi-target-config-cap\n"
            "target cap v1\n"
            "// Q046-SCOPE-EXCLUDE-END multi-target-config-cap\n"
            "valid route path\n"
            "// Q046-SCOPE-EXCLUDE-BEGIN multi-target-config-cap\n"
            "target count v1\n"
            "// Q046-SCOPE-EXCLUDE-END multi-target-config-cap\n"
            "// Q046-SCOPE-EXCLUDE-BEGIN error-only-config-rejection\n"
            "invalid config error v1\n"
            "// Q046-SCOPE-EXCLUDE-END error-only-config-rejection\n"
            "forwarding-after\n"
        ),
        "crates/tdns-resolver/src/pool.rs": "resource owner v1\n",
        "crates/tdns-resolver/src/pool/tests.rs": "S05 cache cap test v1\n",
        "crates/tdns-resolver/tests/multi_target.rs": "S05 target cap test v1\n",
        "crates/tdns-resolver/src/health.rs": "unmeasured health v1\n",
    })
    for path, content in files.items():
        full_path = root / path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(content + fixture_items(path))
    git(root, "init", "-q")
    git(root, "config", "user.name", "Q046 scope test")
    git(root, "config", "user.email", "q046-scope@example.invalid")
    git(root, "add", "--", *files)
    git(root, "commit", "-qm", "Initial Q046 scope fixture")
    return git(root, "rev-parse", "HEAD")


def reviewed_profile(*sources: str) -> dict[str, bytes]:
    """Keep old, narrowly reviewed exceptions tied to their actual recipe and source."""
    paths = (*sources, OBSERVER, "crates/tdnsd/Cargo.toml",
             "tools/reference/capture_q046_candidate_resource.sh")
    return dict(source_blobs(ROOT, UNSIGNED_CAPTURE, paths))


class CurrentQ046VerificationTests(unittest.TestCase):
    def historical_pool_with_scan_bound(self, value):
        """The reviewed four-entry exception applies to the old deque scan."""
        source, count = re.subn(
            rb"let mut candidates = 0\.\.[0-9]+;",
            f"let mut candidates = 0..{value};".encode(),
            reviewed_profile(POOL)[POOL],
        )
        self.assertEqual(count, 1)
        return source

    def test_scope_is_literal_and_keeps_resource_owners(self):
        self.assertNotIn("crates", SOURCE_PATHS)
        self.assertNotIn("vendor", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/src/health.rs", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/src/pool/tests.rs", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/tests/multi_target.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-resolver/src/pool.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-resolver/src/native_sockets.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-resolver/src/persistent_cache.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-transport/src/quic_resources.rs", SOURCE_PATHS)
        self.assertIn("vendor/hickory-resolver/src/caching_client.rs", SOURCE_PATHS)
        self.assertIn("vendor/hickory-resolver/src/resolver.rs", SOURCE_PATHS)
        self.assertIn("crates/tdnsd/src/main.rs", SOURCE_PATHS)
        self.assertIn("crates/tdnsd/tests/q046_resource_comparison.rs", SOURCE_PATHS)
        self.assertIn(
            "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/observations.json",
            SOURCE_PATHS,
        )
        self.assertIn(
            "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/comparison.json",
            SOURCE_PATHS,
        )
        self.assertEqual(
            SCOPED_PATHS,
            {
                "crates/tdns-resolver/src/lib.rs",
                "crates/tdnsd/src/forwarding.rs",
            },
        )
        self.assertTrue(INLINE_TEST_MODULES.keys().isdisjoint(EXTERNAL_TEST_MODULES))
        for inventory in (INLINE_TEST_MODULES, EXTERNAL_TEST_MODULES, TEST_BODIES):
            self.assertTrue(inventory.keys() <= set(SOURCE_PATHS))
            self.assertTrue(all("/src/" in path for path in inventory))
        self.assertEqual(
            INLINE_TEST_MODULES["crates/tdns-resolver/src/lib.rs"], ("invalid_response_cache_tests",)
        )
        for path in SCOPED_PATHS:
            self.assertNotIn(
                b"Q046-SCOPE-EXCLUDE",
                project_source(path, (ROOT / path).read_bytes()),
            )

    def test_identical_capture_head_and_worktree_skip_all_source_projections(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = source_fixture(root)
            git(root, "commit", "--allow-empty", "-qm", "Advance HEAD without changing inputs")
            with patch("q046_source_scope.source_blobs", wraps=source_blobs) as blobs:
                check_source_freshness(root, capture)
                blobs.assert_called_once_with(root, git(root, "rev-parse", "HEAD"), SOURCE_PATHS)
            (root / "crates/tdns-resolver/src/pool/tests.rs").write_text("new cap test\n")
            git(root, "commit", "-qam", "Advance HEAD with an unrelated cap test")
            head = git(root, "rev-parse", "HEAD")
            with self.assertRaisesRegex(SourceScopeError, "repository HEAD changed"):
                check_source_freshness(root, capture, expected_head=capture)
            for revision in (capture, head, "HEAD"):
                with (self.subTest(revision=revision),
                      patch("q046_source_scope.source_blobs", wraps=source_blobs) as blobs,
                      patch("q046_source_scope.project_source", wraps=project_source) as project):
                    check_source_freshness(root, revision, expected_head=head)
                    project.assert_not_called()
                    blobs.assert_called_once_with(root, head, SOURCE_PATHS)

    def test_only_changed_owner_is_projected_once_per_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = source_fixture(root)
            counters = root / COUNTERS
            original = counters.read_bytes()
            committed = original + b"\n// updated docs"
            working = committed + b"\n// more docs"
            counters.write_bytes(committed)
            git(root, "commit", "-qam", "Edit counter docs")
            counters.write_bytes(working)
            with (patch("q046_source_scope.source_blobs", wraps=source_blobs) as blobs,
                  patch("q046_source_scope.project_source", wraps=project_source) as project):
                check_source_freshness(root, capture)
            self.assertEqual(
                [call.args[1:] for call in blobs.call_args_list],
                [(git(root, "rev-parse", "HEAD"), SOURCE_PATHS), (capture, (COUNTERS,))],
            )
            self.assertCountEqual(
                [call.args for call in project.call_args_list],
                [(COUNTERS, content) for content in (original, committed, working)],
            )

    def test_each_reviewed_test_body_is_outside_runtime_projection(self):
        for path, modules in INLINE_TEST_MODULES.items():
            source = (ROOT / path).read_bytes()
            baseline = project_source(path, source)
            for name in modules:
                with self.subTest(path=path, module=name):
                    header = f"mod {name} {{".encode()
                    edited = source.replace(header, header + b"\n    #[test] fn cap_only() {}", 1)
                    self.assertNotEqual(source, edited)
                    self.assertEqual(baseline, project_source(path, edited))

    def test_helpers_blocks_imports_and_combined_gates_on_real_sources(self):
        for path, items in TEST_BODIES.items():
            source = normalize_rust(path, (ROOT / path).read_text())
            baseline = project_source(path, source.encode())
            for item in items:
                with self.subTest(path=path, header=item.header):
                    self.assertEqual(source.count(item.header), 1)
                    extra = "Sleep, " if item.header.endswith("::{") else " const EXTRA: u8 = 2;"
                    changed = source.replace(item.header, item.header + extra)
                    self.assertEqual(baseline, project_source(path, changed.encode()))

    def test_each_test_item_keeps_adjacent_runtime_code_and_requires_its_context(self):
        for path, items in TEST_BODIES.items():
            source = fixture_items(path)
            for item in items:
                original = fixture_item(item)
                wrapped = "const BEFORE: u8 = 1;\n" + original + "\nconst AFTER: u8 = 2;"
                bounded = source.replace(original, wrapped)
                baseline = project_source(path, bounded.encode())
                for owner in ("BEFORE", "AFTER"):
                    with self.subTest(path=path, header=item.header, owner=owner):
                        changed = bounded.replace(owner, "CHANGED")
                        self.assertNotEqual(baseline, project_source(path, changed.encode()))
                for invalid in (
                    "",
                    original + "\n" + original,
                    original.replace("test", "not(test)", 1),
                    "mod nested { " + original + " }",
                    "emit!(" + original + ");",
                    "/* " + original + " */",
                    'const FAKE: &str = r###"' + original + '"###;',
                    original.replace(item.header, item.header + "]"),
                ):
                    with self.subTest(path=path, header=item.header, invalid=invalid):
                        with self.assertRaises(SourceScopeError):
                            project_source(path, source.replace(original, invalid).encode())

    def test_production_alternative_feature_gates_and_observers_stay_bound(self):
        for path, before, after in (
            ("vendor/hickory-net/src/runtime.rs", "use tokio::runtime::Runtime;",
             "use tokio::runtime::Handle;"),
            ("vendor/hickory-resolver/src/name_server.rs", "use std::time::{Duration, Instant};",
             "use std::time::{Duration, SystemTime};"),
            ("vendor/hickory-resolver/src/cache.rs", "self.cache.entry_count()", "0"),
            ("vendor/hickory-resolver/src/caching_client.rs", "self.cache.capacity()", "0"),
            ("vendor/hickory-resolver/src/resolver.rs", "self.client_cache.response_cache_snapshot()", "(0, 0)"),
            ("vendor/hickory-net/src/dnssec/mod.rs", "self.validation_cache.snapshot()", "missing()"),
            ("vendor/hickory-proto/src/dnssec/mtl.rs", "Some(cache.entries.len())", "Some(0)"),
            ("crates/tdns-resolver/src/pool.rs", "Event::Requests", "Event::CacheHits"),
            ("crates/tdnsd/tests/q046_resource_comparison.rs", "TDNS_Q046_INCLUDE_ITERATIVE",
             "DISABLE_ITERATIVE"),
            ("crates/tdnsd/tests/support/q046_peer.rs", "from_millis(500)", "from_millis(250)"),
        ):
            with self.subTest(path=path):
                source = (ROOT / path).read_bytes()
                changed = source.replace(before.encode(), after.encode(), 1)
                self.assertNotEqual(project_source(path, source), project_source(path, changed))

    def test_cache_test_block_cannot_move_into_another_method_or_macro(self):
        path = "vendor/hickory-resolver/src/cache.rs"
        source = fixture_items(path)
        for invalid in (
            source.replace("entry_count", "other_count"),
            source.replace("impl ResponseCache", "impl AnotherCache"),
            source.replace("#[cfg(test)] {", "macro_call! { #[cfg(test)] {", 1) + " }",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(SourceScopeError):
                project_source(path, invalid.encode())

    def test_external_test_paths_can_change_but_runtime_modules_stay_bound(self):
        for path, modules in EXTERNAL_TEST_MODULES.items():
            source = (ROOT / path).read_bytes()
            baseline = project_source(path, source)
            for name in modules:
                with self.subTest(path=path, module=name):
                    edited = re.sub(
                        rb'(?:#\[path\s*=\s*"[^"\n]+"\]\s*)?mod\s+' + name.encode() + rb'\s*;',
                        f'#[path = "moved/{name}.rs"]\nmod {name};'.encode(),
                        source,
                        count=1,
                    )
                    self.assertNotEqual(source, edited)
                    self.assertEqual(baseline, project_source(path, edited))
                    self.assertNotEqual(baseline, project_source(path, edited + b"\nmod runtime;"))

    def test_external_test_declarations_require_ordered_direct_test_gates(self):
        path = "vendor/hickory-net/src/tcp/mod.rs"
        gate = b"#[cfg(test)]\n"
        lint = b"#[allow(clippy::print_stdout)]\n"
        declaration = b"mod tests;\n"
        self.assertEqual(
            project_source(path, gate + lint + declaration),
            project_source(path, gate + declaration),
        )
        for invalid in (
            lint + declaration,
            gate + b"mod changed;",
            gate + declaration + gate + declaration,
            b"mod outer { " + gate + declaration + b"}",
            b"macro!(" + gate + declaration + b");",
            gate + b'#[path = "moved.rs"]\nmod tests {}',
        ):
            with self.subTest(invalid=invalid), self.assertRaises(SourceScopeError):
                project_source(path, invalid)
        with self.assertRaises(SourceScopeError):
            project_source(
                "crates/tdns-resolver/src/native.rs",
                gate + b"mod do_tests;\n" + gate + b"mod ecs_tests;\n",
            )

    def test_test_module_boundaries_keep_runtime_and_ignore_literal_braces(self):
        path = "crates/tdns-resolver/src/backend/udp.rs"
        source = (
            "fn runtime_owner() {}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn timeout_fixture() { let _ = \"}\"; /* { /* } */ ( */ }\n"
            "    const X: &str = r##\"}\n#[cfg(test)]\nmod tests {\"##;\n"
            "    const Y: char = '}'; // } ] )\n"
            "}\n"
            "fn runtime_after_tests() {}\n"
        )
        baseline = project_source(path, source.encode())
        changed_test = source.replace("timeout_fixture", "timeout_fixture_changed")
        self.assertEqual(baseline, project_source(path, changed_test.encode()))
        shifted = source.replace("#[cfg(test)]\n", "#[cfg(test)]\n/* unit tests */\n", 1)
        self.assertEqual(baseline, project_source(path, shifted.encode()))

        for changed in (
            source.replace("runtime_owner", "runtime_owner_changed"),
            source.replace("runtime_after_tests", "new_owner"),
            source.replace("}\nfn runtime_after_tests() {}", "fn runtime_after_tests() {}\n}"),
            source.replace("fn runtime_owner() {}\n", "").replace(
                "mod tests {", "mod tests { fn runtime_owner() {}", 1
            ),
        ):
            self.assertNotEqual(baseline, project_source(path, changed.encode()))

    def test_missing_duplicate_nested_and_malformed_modules_fail_closed(self):
        path = "crates/tdns-resolver/src/backend/udp.rs"
        module = "#[cfg(test)]\nmod tests {}\n"
        for invalid in (
            "fn runtime_owner() {}\n",
            module + module,
            module.replace("mod tests", "mod changed"),
            module.replace("cfg(test)", "cfg(not(test))"),
            "mod outer {\n" + module + "}",
            "call!(\n" + module + ");",
            "/*\n" + module + "*/",
            'const DATA: &str = r#"\n' + module + '"#;',
            module.replace("{}", "{"),
            module.replace("{}", "{ ( ] }"),
            module.replace("{}", "{ /* }"),
            module.replace("{}", '{ r##" }'),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(SourceScopeError):
                project_source(path, invalid.encode())

    def test_nested_modules_macro_inputs_literals_and_observers_stay_bound(self):
        path = "crates/tdns-resolver/src/native_sockets.rs"
        module = "#[cfg(test)]\nmod tests { fn observe() {} }\n"
        for wrapper in ("mod outer {\n%s}", "emit![\n%s];", 'const S: &str = r#"\n%s"#;'):
            source = (wrapper % module) + "\n" + module
            edited = source.replace("observe", "changed", 1)
            self.assertNotEqual(
                project_source(path, source.encode()), project_source(path, edited.encode())
            )
        for observer in (
            "crates/tdnsd/tests/q046_resource_comparison.rs",
            "crates/tdnsd/tests/support/q046_peer.rs",
        ):
            self.assertIn(observer, SOURCE_PATHS)
            self.assertNotEqual(
                project_source(observer, module.encode()),
                project_source(observer, module.replace("observe", "changed").encode()),
            )

    def test_tokio_feature_alone_keeps_production_code_in_scope(self):
        path = "vendor/hickory-net/src/tcp/tcp_stream.rs"
        gate = b'#[cfg(feature = "tokio")]\n'
        runtime = gate + b"mod runtime { fn connect() {} }\n"
        tests = b"#[cfg(test)]\n" + gate + b"mod tests { fn fixture() {} }\n"
        baseline = project_source(path, runtime + tests)
        self.assertEqual(baseline, project_source(path, runtime + tests.replace(b"fixture", b"new")))
        self.assertNotEqual(
            baseline, project_source(path, runtime.replace(b"connect", b"disconnect") + tests)
        )
        with self.assertRaises(SourceScopeError):
            project_source(path, runtime + tests.removeprefix(b"#[cfg(test)]\n"))

    def test_comments_and_indentation_preserve_strings_and_token_boundaries(self):
        path = "crates/tdns-resolver/src/backend/tls.rs"
        original = b'fn owner() {\n    record("a // b", r#"x /* } */"#);\n}\n'
        shifted = b"/// New owner docs\n" + original.replace(b"    ", b"  /* note */  ")
        self.assertEqual(project_source(path, original), project_source(path, shifted))
        for token in (b"a // b", b"x /* } */", b"record"):
            self.assertNotEqual(
                project_source(path, original), project_source(path, original.replace(token, b"z"))
            )
        self.assertNotEqual(project_source(path, b"a/**/b"), project_source(path, b"ab"))

    def test_standalone_counter_test_requires_direct_top_level_builtin_test(self):
        source = (ROOT / COUNTERS).read_bytes()
        baseline = project_source(COUNTERS, source)
        for gate in (b"", b"#[cfg(test)]"):
            self.assertEqual(baseline, project_source(COUNTERS, source + gate + COUNTER_TEST))
        for item in (
            COUNTER_TEST.replace(b"#[test]", b""),
            COUNTER_TEST.replace(b"#[test]", b"#[cfg(not(test))]"),
            b"#[other_attribute]" + COUNTER_TEST,
            b"emit!(" + COUNTER_TEST + b");",
            b"mod nested {" + COUNTER_TEST + b"}",
            b'const DATA: &str = r#"' + COUNTER_TEST + b'"#;',
        ):
            with self.subTest(item=item):
                self.assertNotEqual(baseline, project_source(COUNTERS, source + item))
        for malformed in (COUNTER_TEST + COUNTER_TEST, COUNTER_TEST.rstrip()[:-1], COUNTER_TEST + b"]"):
            with self.subTest(malformed=malformed), self.assertRaises(SourceScopeError):
                project_source(COUNTERS, source + malformed)
        for observer in (OBSERVER, "crates/tdnsd/tests/support/q046_peer.rs"):
            self.assertNotEqual(project_source(observer, b""), project_source(observer, COUNTER_TEST))

    def test_new_private_test_helpers_require_direct_top_level_cfg_test(self):
        source = (ROOT / COUNTERS).read_bytes()
        baseline = project_source(COUNTERS, source)
        for item in (COUNTER_FIXTURE, ASYNC_COUNTER_TEST, b"#[cfg(test)] async fn setup() {}"):
            with self.subTest(item=item):
                self.assertEqual(baseline, project_source(COUNTERS, source + item))
                for other in (
                    item.replace(b"#[cfg(test)]", b""),
                    item.replace(b"#[cfg(test)]", b'#[cfg(any(test, feature = "tokio"))]'),
                    b"#[other_attribute]" + item,
                    b"emit!{" + item + b"}",
                    b"mod nested {" + item + b"}",
                    b'const DATA: &str = r#"' + item + b'"#;',
                ):
                    self.assertNotEqual(baseline, project_source(COUNTERS, source + other))
                for observer in (OBSERVER, "crates/tdnsd/tests/support/q046_peer.rs"):
                    self.assertNotEqual(project_source(observer, b""), project_source(observer, item))
                for malformed in (item + item, item.rstrip()[:-1], item + b"]"):
                    with self.assertRaises(SourceScopeError):
                        project_source(COUNTERS, source + malformed)
        for unsupported in (
            COUNTER_FIXTURE.replace(b"fn ", b"pub fn "),
            COUNTER_FIXTURE.replace(b"fn ", b"pub(crate) fn "),
            COUNTER_FIXTURE.replace(b"fresh_counters()", b"fresh_counters(count: u64)"),
            COUNTER_FIXTURE.replace(b"-> ResolverCounters", b"-> Option<ResolverCounters>"),
            ASYNC_COUNTER_TEST.replace(b"#[tokio::test]", b"#[other::test]"),
            ASYNC_COUNTER_TEST.replace(b"#[tokio::test]", b"#[tokio::test(start_paused = true)]"),
        ):
            with self.subTest(unsupported=unsupported):
                self.assertNotEqual(baseline, project_source(COUNTERS, source + unsupported))
        # A same-name helper cannot replace a required test module.
        with self.assertRaisesRegex(SourceScopeError, "modules changed"):
            project_source(COUNTERS, b"#[cfg(test)] fn tests() {}")

    def test_private_test_imports_require_complete_top_level_direct_gates(self):
        source = (ROOT / COUNTERS).read_bytes()
        baseline = project_source(COUNTERS, source)
        self.assertEqual(baseline, project_source(COUNTERS, TEST_IMPORT + source))
        self.assertEqual(baseline, project_source(COUNTERS, source + TEST_IMPORT))
        for item in (
            TEST_IMPORT.replace(b"#[cfg(test)]", b""),
            TEST_IMPORT.replace(b"#[cfg(test)]", b'#[cfg(any(test, feature = "tokio"))]'),
            TEST_IMPORT.replace(b"use ", b"pub use "),
            TEST_IMPORT.replace(b"Duration;", b"Duration as Clock;"),
            TEST_IMPORT.replace(b"Duration;", b"*;"),
            TEST_IMPORT.replace(b"Duration;", b"{Duration, Instant};"),
            TEST_IMPORT.replace(b";", b""),
            b"#[other_attribute]" + TEST_IMPORT,
            b"emit!(" + TEST_IMPORT + b");",
            b"mod nested {" + TEST_IMPORT + b"}",
            b'const DATA: &str = r#"' + TEST_IMPORT + b'"#;',
            TEST_IMPORT + b"use std::time::Instant;",
        ):
            with self.subTest(item=item):
                self.assertNotEqual(baseline, project_source(COUNTERS, source + item))
        for observer in (OBSERVER, "crates/tdnsd/tests/support/q046_peer.rs"):
            self.assertNotEqual(project_source(observer, b""), project_source(observer, TEST_IMPORT))
        with self.assertRaisesRegex(SourceScopeError, "duplicate test item"):
            project_source(COUNTERS, source + TEST_IMPORT + TEST_IMPORT)
        with self.assertRaisesRegex(SourceScopeError, "modules changed"):
            project_source(COUNTERS, b"#[cfg(test)] use crate::tests;")

    def test_private_counter_fixtures_do_not_reopen_the_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            counters = root / COUNTERS
            source = (ROOT / COUNTERS).read_bytes()
            counters.write_bytes(source)
            git(root, "commit", "-qam", "Use the real Q046 counters")
            capture = git(root, "rev-parse", "HEAD")
            added = source + TEST_IMPORT + COUNTER_FIXTURE + ASYNC_COUNTER_TEST
            counters.write_bytes(added)
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Add a private test fixture and asynchronous counter test")
            check_source_freshness(root, capture)
            for changed in (
                added.replace(TEST_IMPORT, b"use std::time::Duration;\n"),
                source + COUNTER_FIXTURE.replace(b"#[cfg(test)]", b"") + ASYNC_COUNTER_TEST,
                added.replace(b"n.saturating_add(1)", b"n.saturating_add(2)"),
                added + b"fn adjacent_runtime_owner() {}",
            ):
                counters.write_bytes(changed)
                with self.assertRaisesRegex(SourceScopeError, COUNTERS):
                    check_source_freshness(root, capture)

    def test_scan_bound_equivalence_requires_the_four_entry_schedule_and_clamp(self):
        source = self.historical_pool_with_scan_bound(16)
        observer = project_source(OBSERVER, reviewed_profile()[OBSERVER])
        changed = self.historical_pool_with_scan_bound(32)
        baseline = project_source(POOL, source, observer=observer)
        for value in (0, 3, 4, 32):
            candidate = self.historical_pool_with_scan_bound(value)
            with self.subTest(value=value):
                self.assertEqual(baseline == project_source(POOL, candidate, observer=observer), value >= 4)
        for profile in (b"", observer.replace(b'"entries": 4', b'"entries": 32'), observer + observer):
            self.assertNotEqual(project_source(POOL, source, observer=profile),
                                project_source(POOL, changed, observer=profile))
        for before, after in (
            (b".min(self.order.len())", b".max(self.order.len())"),
            (b"impl State {", b"impl OtherState {"),
            (b"fn make_room(", b"fn another_scan("),
        ):
            with self.subTest(before=before):
                self.assertNotEqual(
                    project_source(POOL, source.replace(before, after), observer=observer),
                    project_source(POOL, changed.replace(before, after), observer=observer),
                )

    def test_indexed_expiry_scan_changes_reopen_the_pair(self):
        source = (ROOT / POOL).read_bytes()
        observer = project_source(OBSERVER, (ROOT / OBSERVER).read_bytes())
        baseline = project_source(POOL, source, observer=observer)
        for before, after in (
            (b"let mut candidates = 16;", b"let mut candidates = 32;"),
            (b".take(candidates)", b".take(1)"),
            (b"Bound::Excluded(sequence)", b"Bound::Included(sequence)"),
        ):
            with self.subTest(before=before):
                self.assertEqual(source.count(before), 1)
                self.assertNotEqual(
                    baseline, project_source(POOL, source.replace(before, after), observer=observer)
                )

    def test_native_failure_cap_requires_matching_admission_and_report_clamps(self):
        frozen = reviewed_profile(POOL)
        source = frozen[POOL]
        observer = project_source(OBSERVER, frozen[OBSERVER])
        clamp = rb"entries\.clamp\(1, [0-9]+\)"

        def capped(value, content=source, count=0):
            return re.sub(clamp, f"entries.clamp(1, {value})".encode(), content, count=count)

        def project(content, profile=observer, default=True):
            return project_source(POOL, content, observer=profile, default_daemon=default)

        self.assertEqual(len(re.findall(clamp, source)), 2)
        original = capped(1024)
        baseline = project(original)
        for value in (1, 3, 4, 5, 2048):
            with self.subTest(cap=value):
                self.assertEqual(project(capped(value)) == baseline, value >= 4)
        raised = capped(2048)
        for value, content in ((2048, original), (1024, raised)):
            self.assertNotEqual(baseline, project(capped(value, content, count=1)))
        for before, after in (
            (b"clamp(1,", b"clamp(2,"),
            (b"self.failures.len() >= capacity", b"self.failures.len() > capacity"),
            (b"failure_entry_limit: self.limits", b"failure_entry_limit: other.limits"),
        ):
            with self.subTest(before=before):
                self.assertIn(before, original)
                self.assertNotEqual(project(original.replace(before, after)),
                                    project(raised.replace(before, after)))
        larger = observer.replace(b'"entries": 4', b'"entries": 8')
        for profile, default in ((b"", True), (larger, True), (observer + b" altered", True), (observer, False)):
            self.assertNotEqual(project(original, profile, default), project(raised, profile, default))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            for path, content in frozen.items():
                (root / path).write_bytes(content)
            pool = root / POOL
            pool.write_bytes(original)
            git(root, "commit", "-qam", "Use the four-entry Q046 observer and native pool")
            capture = git(root, "rev-parse", "HEAD")
            pool.write_bytes(raised)
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Raise both failure cache caps")
            check_source_freshness(root, capture)
            pool.write_bytes(capped(3))
            with self.assertRaisesRegex(SourceScopeError, POOL):
                check_source_freshness(root, capture)

    def test_explicit_cache_index_threshold_requires_the_reviewed_four_entry_profile(self):
        frozen = reviewed_profile(SCOPED_CACHE)
        declaration = b"const ECS_SCOPE_INDEX_THRESHOLD: usize = 16;"
        source, count = re.subn(
            rb"const ECS_SCOPE_INDEX_THRESHOLD: usize = [0-9]+;", declaration,
            frozen[SCOPED_CACHE],
        )
        self.assertEqual(count, 1)
        observer = project_source(OBSERVER, frozen[OBSERVER])

        def threshold(value, content=source):
            return content.replace(declaration, f"const ECS_SCOPE_INDEX_THRESHOLD: usize = {value};".encode())

        def project(content, profile=observer, default=True):
            return project_source(SCOPED_CACHE, content, observer=profile, default_daemon=default)

        baseline = project(source)
        for value in (0, 1, 2, 3, 4, 5, 32):
            with self.subTest(value=value):
                self.assertEqual(baseline == project(threshold(value)), value > 4)
        # A newer cache with the same threshold cannot inherit the MI-028 exception.
        persistent = dict(source_blobs(ROOT, "988875aa37becc306dec7901a4b392d741da0dcf",
                                       (SCOPED_CACHE,)))[SCOPED_CACHE]
        self.assertEqual(persistent.count(declaration), 1)
        self.assertNotEqual(project(persistent), project(threshold(32, persistent)))
        larger = observer.replace(b'"--forwarder-cache-entries", "4"', b'"--forwarder-cache-entries", "32"')
        self.assertNotEqual(larger, observer)
        for profile, default in ((b"", True), (larger, True), (observer, False)):
            self.assertNotEqual(project(source, profile, default), project(threshold(32), profile, default))
        for before, after in (
            (b"entries.len() + 1 <", b"entries.len() + 2 <"),
            (b"entries.len() >= ECS_SCOPE_INDEX_THRESHOLD", b"entries.len() < ECS_SCOPE_INDEX_THRESHOLD"),
            (b"self.entry_count += 1", b"self.entry_count += 2"),
            (b"now < entry.expires_at", b"now <= entry.expires_at"),
        ):
            with self.subTest(before=before):
                modified = source.replace(before, after)
                self.assertNotEqual(baseline, project(threshold(32, modified)))
                self.assertNotEqual(project(modified), project(threshold(32, modified)))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            for path, content in frozen.items():
                (root / path).write_bytes(content)
            cache = root / SCOPED_CACHE
            cache.write_bytes(source)
            git(root, "commit", "-qam", "Use the four-entry Q046 observer and hybrid cache")
            capture = git(root, "rev-parse", "HEAD")
            cache.write_bytes(threshold(32))
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Raise the large-vector promotion threshold")
            check_source_freshness(root, capture)
            cache.write_bytes(threshold(4))
            with self.assertRaisesRegex(SourceScopeError, SCOPED_CACHE):
                check_source_freshness(root, capture)

    def test_unsigned_schedule_requires_every_inactive_function_in_its_original_context(self):
        frozen = dict(source_blobs(ROOT, UNSIGNED_CAPTURE, _INACTIVE_FUNCTIONS))
        for path, source in frozen.items():
            baseline = project_source(path, source, unsigned=True)
            for name in _INACTIVE_FUNCTIONS[path]:
                with self.subTest(path=path, name=name):
                    header = re.compile(rb"\bfn " + name.encode() + rb"\b[^{};]*\{")
                    edited, count = header.subn(rb"\g<0> let _ = 17;", source)
                    self.assertEqual(count, 1)
                    self.assertEqual(baseline, project_source(path, edited, unsigned=True))
                    self.assertNotEqual(project_source(path, source), project_source(path, edited))
                    duplicate = header.sub(rb"fn " + name.encode() + rb"() {} \g<0>", source)
                    with self.assertRaisesRegex(SourceScopeError, "duplicate or misplaced"):
                        project_source(path, duplicate, unsigned=True)
                    renamed = re.sub(rb"\bfn " + name.encode() + rb"\b", b"fn renamed", source)
                    with self.assertRaisesRegex(SourceScopeError, "missing Q046 function"):
                        project_source(path, renamed, unsigned=True)
        source = frozen[DNSSEC]
        helper = b"\n#[cfg(test)] mod helper { fn verify_nsec() {} }"
        self.assertEqual(project_source(DNSSEC, source, unsigned=True),
                         project_source(DNSSEC, source + helper, unsigned=True))
        for changed in (
            source.replace(b"impl<H: DnsHandle> DnssecDnsHandle<H> {", b"impl<H: DnsHandle> OtherHandle<H> {"),
            source.replace(b"fn verify_nsec(", b"impl OtherHandle { fn verify_nsec(")
                  .replace(b"fn no_closer_matches(", b"} fn no_closer_matches("),
        ):
            with self.assertRaisesRegex(SourceScopeError, "duplicate or misplaced"):
                project_source(DNSSEC, changed, unsigned=True)

    def test_unsigned_daemon_reuses_only_inactive_function_bodies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            paths = (*_UNSIGNED_ROUTES, OBSERVER, "crates/tdnsd/Cargo.toml",
                     "tools/reference/capture_q046_candidate_resource.sh")
            # Use the reviewed route set even after an unrelated working-tree edit.
            frozen = dict(source_blobs(ROOT, UNSIGNED_CAPTURE, paths))
            for path, content in frozen.items():
                (root / path).write_bytes(content)
            git(root, "commit", "-qam", "Use the unsigned Q046 daemon and resolver routes")
            capture = git(root, "rev-parse", "HEAD")

            def replace(path, before, after):
                item = root / path
                original = item.read_text()
                self.assertIn(before, original)
                item.write_text(original.replace(before, after, 1))
                return original

            replace(MAIN, 'operation != "preview"', 'operation != "preview-zone"')
            replace(DNSSEC, "let mut ancestor = name.clone();",
                    'let mut ancestor = name.clone(); let _ = r#"literal } {"#;')
            replace(DNSSEC, "let nsec1_yield =", "let _ = 1; let nsec1_yield =")
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Change only offline authority and signed validation logic")
            check_source_freshness(root, capture)

            for path, before, after in (
                (MAIN, 'arg == "authority"', 'arg == "--admin-listen"'),
                (MAIN, "fn authority_command(", "fn renamed_command("),
                (MAIN, "if config.resource_report {", "if false {"),
                (MAIN, "fn wait_for_shutdown(", "fn changed_shutdown("),
                (DNSSEC, "self.validation_cache.snapshot()", "other.snapshot()"),
                (DNSSEC, "self.mtl_ladder_cache.snapshot()", "other.snapshot()"),
                (DNSSEC, "fn verify_nsec(", "fn renamed_nsec("),
                (DNSSEC, "fn verify_nsec(", "fn new_owner() {} fn verify_nsec("),
                (DNSSEC, "let _ = 1;", "let _ = (1];"),
                (DNSSEC, "let _ = 1;", "static GLOBAL: usize = 0;"),
                (DNSSEC, "let _ = 1;", "impl ActiveOwner {}"),
                (DNSSEC, "let _ = 1;", "register_owner!();"),
                (DNSSEC, "let _ = 1;", "other::debug!();"),
                (MAIN, "let operation = args", "#[allow(unused)] let operation = args"),
                (OBSERVER, '"validate": false', '"validate": true'),
                ("crates/tdns-resolver/src/backend.rs", "opts.validate = validate;", "opts.validate = true;"),
                ("vendor/hickory-resolver/src/resolver.rs", "if context.options.validate {", "if true {"),
            ):
                with self.subTest(path=path, before=before):
                    original = replace(path, before, after)
                    with self.assertRaisesRegex(SourceScopeError, path):
                        check_source_freshness(root, capture)
                    (root / path).write_text(original)

            for path, before, after in (
                (OBSERVER, '"validate": false', '"validate": true'),
                ("crates/tdns-resolver/src/backend.rs", "opts.validate = validate;", "opts.validate = true;"),
            ):
                with self.subTest(capture=path):
                    for item in (MAIN, DNSSEC, OBSERVER):
                        (root / item).write_bytes(frozen[item])
                    replace(path, before, after)
                    git(root, "commit", "-qam", "Capture a different validation profile")
                    replace(DNSSEC, "let nsec1_yield =", "let _ = 2; let nsec1_yield =")
                    with self.assertRaisesRegex(SourceScopeError, DNSSEC):
                        check_source_freshness(root)

    def test_dnscrypt_monitor_does_not_reopen_the_default_pair(self):
        main = "crates/tdnsd/src/main.rs"
        dns = "crates/tdnsd/src/dns.rs"
        manifest = "crates/tdnsd/Cargo.toml"
        script = "tools/reference/capture_q046_candidate_resource.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            for path, content in reviewed_profile().items():
                (root / path).write_bytes(content)
            listener = root / dns
            daemon = root / main
            listener.write_text("impl Listener { fn announce() { announce_dns(); } } " + fixture_items(dns))
            daemon.write_text("""async fn run(config: Args) -> io::Result<()> {
    let listeners = config.dns.bind(ingress_limits).await?;
    let first = loop {
        tokio::select! {
            _ = transport_stats.recv() => {
                let mut stderr = io::stderr().lock();
                if config.resource_report {
                    let forwarder = current_forwarder_monitor(&forwarder_resources);
                    let _ = write_resource_report(&mut stderr, ingress_limits, &clients, resources.as_ref(), forwarder.as_ref(), "running");
                }
            }
        }
    };
    if config.resource_report {
        let forwarder = current_forwarder_monitor(&forwarder_resources);
        let _ = write_resource_report(
            &mut io::stderr().lock(), ingress_limits, &clients, resources.as_ref(), forwarder.as_ref(), "shutdown",
        );
    }
    result
}
""" + fixture_items(main))
            git(root, "commit", "-qam", "Use the default Q046 daemon and capture recipe")
            capture = git(root, "rev-parse", "HEAD")

            listener.write_text(listener.read_text().replace("impl Listener {", """impl Listener {
    #[cfg(feature = "dnscrypt")]
    pub(crate) fn dnscrypt_resource_monitor(&self) -> Option<tdns_dnscrypt::ResourceMonitor> {
        match self {
            Self::Crypt(_, _, server, ..) => Some(server.resource_monitor()),
            _ => None,
        }
    }
"""))
            daemon.write_text(daemon.read_text().replace("let first =", """#[cfg(feature = "dnscrypt")]
    let monitor = listeners.iter().find_map(dns::Listener::dnscrypt_resource_monitor);
    let first =""").replace(
                "let _ = write_resource_report(\n            &mut io::stderr().lock(),",
                "let mut stderr = io::stderr().lock(); let _ = write_resource_report( &mut stderr,"
            ).replace("let _ = write_resource_report(", """#[cfg(feature = "dnscrypt")]
    let _ = write_dnscrypt_resource_report(&mut stderr, monitor.as_ref());
    #[cfg(not(feature = "dnscrypt"))]
    let _ = write_dnscrypt_resource_report(&mut stderr, None);
    let _ = write_resource_report(""") + """
#[cfg(feature = "dnscrypt")]
fn write_dnscrypt_resource_report(
    out: &mut impl io::Write, monitor: Option<&tdns_dnscrypt::ResourceMonitor>,
) -> io::Result<()> {
    if let Some(monitor) = monitor { monitor.write(out) } else { writeln!(out, "}}") }
}
#[cfg(not(feature = "dnscrypt"))]
fn write_dnscrypt_resource_report(
    out: &mut impl io::Write, _monitor: Option<&()>,
) -> io::Result<()> {
    writeln!( out, "dnscrypt_state_ownership unavailable=true reason=feature_disabled" )
}
""")
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Add DNSCrypt monitoring and an unobserved disabled diagnostic")
            check_source_freshness(root, capture)

            for path, before, after in (
                (dns, 'cfg(feature = "dnscrypt")', 'cfg(not(feature = "dnscrypt"))'),
                (dns, "announce_dns();", "announce_other();"),
                (main, "feature_disabled", "changed"),
                (main, "dnscrypt_state_ownership", "resource_budget"),
                (main, "stderr, None", "stderr, changed()"),
                (main, "io::stderr().lock()", "other_lock()"),
                (main, '"shutdown"', '"running"'),
                (main, "forwarder.as_ref()", "None"),
                (OBSERVER, 'line.starts_with("resource=")', 'line.starts_with("dnscrypt_state_ownership ")'),
                (manifest, "[features]", '[features]\ndefault = ["dnscrypt"]'),
                (script, "--locked -p tdnsd", "--locked -p tdnsd --features dnscrypt"),
            ):
                target = root / path
                original = target.read_text()
                self.assertIn(before, original)
                target.write_text(original.replace(before, after))
                with self.subTest(path=path, before=before), self.assertRaisesRegex(SourceScopeError, path):
                    check_source_freshness(root, capture)
                target.write_text(original)

            # An enabled-feature capture must still bind the same method body.
            cargo = root / manifest
            cargo.write_text(cargo.read_text().replace("[features]", '[features]\ndefault = ["dnscrypt"]'))
            git(root, "commit", "-qam", "Enable the DNSCrypt default feature")
            listener.write_text(listener.read_text().replace("Some(server.resource_monitor())", "None"))
            with self.assertRaisesRegex(SourceScopeError, dns):
                check_source_freshness(root)

    def test_only_the_observer_discards_the_disabled_diagnostic(self):
        source = (ROOT / OBSERVER).read_text()
        sample = source[source.index("fn sample("):source.index("fn budget<")]
        prefixes = tuple(re.findall(r'line.starts_with\("([^"]+)"\)', sample))
        diagnostic = "dnscrypt_state_ownership unavailable=true reason=feature_disabled"
        capture = json.loads((FOLDER / "candidate-resource-report-a.json").read_bytes())
        for phase in ("after_warm", "after_shutdown"):
            lines = capture["native_udp"]["samples"][phase]
            raw = [diagnostic, *lines]
            observed = [line for line in raw if line.startswith(prefixes)]
            self.assertEqual(observed, lines)
            validate_sample("native_udp", phase, observed, 0, False, require_sockets=True,
                            require_hickory=True, extended_hickory=True, explicit_socket_ownership=True)
            with self.assertRaisesRegex(EvidenceError, "unexpected reports"):
                validate_sample("native_udp", phase, raw, 0, False, require_sockets=True,
                                require_hickory=True, extended_hickory=True, explicit_socket_ownership=True)

    def test_dnscrypt_projection_preserves_alternative_gates_and_non_daemon_contexts(self):
        main = "crates/tdnsd/src/main.rs"
        body = 'fn report() { writeln!(out, "}}"); }'
        helper = '#[cfg(feature = "dnscrypt")] ' + body
        for path, source in (
            (main, '#[cfg(not(feature = "dnscrypt"))] ' + body),
            (main, '#[cfg(any(unix, feature = "dnscrypt"))] ' + body),
            (main, "#[other] " + helper),
            (main, "emit!(" + helper + ");"),
            (main, 'const S: &str = r#"' + helper + '"#;'),
            (main, 'fn other() { #[cfg(feature = "dnscrypt")] let _ = report(); }'),
            (OBSERVER, helper),
            ("crates/tdnsd/tests/support/q046_peer.rs", helper),
        ):
            original = (source + "\n" + fixture_items(path)).encode()
            with self.subTest(path=path, source=source):
                self.assertNotEqual(
                    project_source(path, original, default_daemon=True),
                    project_source(path, original.replace(b"report", b"changed"), default_daemon=True),
                )

    def test_s05_counter_test_and_scan_cap_do_not_reopen_the_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            pool = root / POOL
            pool.write_bytes(self.historical_pool_with_scan_bound(16))
            (root / OBSERVER).write_bytes(reviewed_profile()[OBSERVER])
            for path in (COUNTERS, FORWARDER_RESOURCES):
                (root / path).write_bytes((ROOT / path).read_bytes())
            git(root, "commit", "-qam", "Use real Q046 native cache and counter inputs")
            capture = git(root, "rev-parse", "HEAD")
            counters = root / COUNTERS
            pool.write_bytes(self.historical_pool_with_scan_bound(32))
            counters.write_bytes(counters.read_bytes() + COUNTER_TEST)
            check_source_freshness(root, capture)
            git(root, "commit", "-qam", "Add S05 counter test and widen the expiry scan")
            check_source_freshness(root, capture)
            for path, before, after in (
                (POOL, b"candidates = 0..32;", b"candidates = 0..3;"),
                (POOL, b"native_resource_budget version=", b"changed_budget version="),
                (COUNTERS, b"n.saturating_add(1)", b"n.saturating_add(2)"),
                (FORWARDER_RESOURCES, b"self.sockets.snapshot()", b"Default::default()"),
                (OBSERVER, b'"entries": 4', b'"entries": 32'),
                ("tools/reference/capture_q046_candidate_resource.sh", b"v1", b"v2"),
                ("tools/reference/verify_q046_current.py", b"v1", b"v2"),
            ):
                file = root / path
                original = file.read_bytes()
                self.assertIn(before, original)
                file.write_bytes(original.replace(before, after))
                with self.subTest(path=path, before=before), self.assertRaisesRegex(SourceScopeError, path):
                    check_source_freshness(root, capture)
                file.write_bytes(original)

    def test_unrelated_health_and_cap_edits_do_not_stale_after_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            health = root / "crates/tdns-resolver/src/health.rs"
            health.write_text("unrelated health change\n")
            cache_tests = root / "crates/tdns-resolver/src/pool/tests.rs"
            cache_tests.write_text("S05 cache cap test changed\n")
            pool = root / "crates/tdns-resolver/src/pool.rs"
            pool.write_text(
                pool.read_text().replace('"tests.rs"', '"pool/tests.rs"')
                .replace("const TEST: u8 = 0", "const TEST: u8 = 1")
            )
            multi_target_tests = root / "crates/tdns-resolver/tests/multi_target.rs"
            multi_target_tests.write_text("S05 target cap test changed\n")
            lib = root / "crates/tdns-resolver/src/lib.rs"
            lib.write_text(
                lib.read_text().replace("target cap v0", "target cap edited")
                .replace("cap_fixture", "changed_cap_fixture")
            )
            forwarding = root / "crates/tdnsd/src/forwarding.rs"
            forwarding.write_text(
                forwarding.read_text()
                .replace("target cap v1", "target cap edited")
                .replace("target count v1", "target count edited")
                .replace("invalid config error v1", "invalid config error edited")
                .replace("cap_fixture", "changed_cap_fixture")
            )
            check_source_freshness(root, source_commit)

            # The captured commit is provenance. Advance the complete Git tree
            # with these unrelated S05 cap changes and prove the Q046 pair's
            # scoped inputs remain identical across the new HEAD.
            git(root, "add", "--", "crates/tdns-resolver/src/health.rs",
                "crates/tdns-resolver/src/pool.rs",
                "crates/tdns-resolver/src/pool/tests.rs",
                "crates/tdns-resolver/tests/multi_target.rs",
                "crates/tdns-resolver/src/lib.rs",
                "crates/tdnsd/src/forwarding.rs")
            git(root, "commit", "-qm", "Add unrelated S05 cap regressions")
            self.assertNotEqual(source_commit, git(root, "rev-parse", "HEAD"))
            check_source_freshness(root, source_commit)

    def test_new_source_missing_at_capture_still_stales(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            (root / "new.rs").write_text("new input")
            git(root, "add", "new.rs")
            git(root, "commit", "-qm", "Add a new input")
            with self.assertRaisesRegex(SourceScopeError, "new.rs"):
                check_source_freshness(root, source_commit, paths=("new.rs",))

    def test_resource_owner_edits_still_stale(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            pool = root / "crates/tdns-resolver/src/pool.rs"
            pool.write_text(pool.read_text().replace("resource owner v1", "resource owner changed"))
            with self.assertRaisesRegex(SourceScopeError, "relevant worktree edits: .*pool.rs"):
                check_source_freshness(root, source_commit)

    def test_quic_socket_owner_changes_invalidate_the_resource_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            path = "crates/tdns-transport/src/quic_resources.rs"
            owner = root / path
            original = owner.read_text()
            check_source_freshness(root, source_commit)
            owner.write_text(original.replace("resource input v1", "changed QUIC socket owner"))
            with self.assertRaisesRegex(SourceScopeError, "relevant worktree edits: .*quic_resources.rs"):
                check_source_freshness(root, source_commit)
            git(root, "commit", "-qam", "Change QUIC socket owner")
            owner.write_text(original)
            with self.assertRaisesRegex(SourceScopeError, "changed after capture: .*quic_resources.rs"):
                check_source_freshness(root, source_commit)

    def test_persistent_cache_source_changes_invalidate_the_resource_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            path = "crates/tdns-resolver/src/persistent_cache.rs"
            owner = root / path
            original = owner.read_text()
            check_source_freshness(root, source_commit)
            owner.write_text("changed persistent cache owner\n")
            with self.assertRaisesRegex(SourceScopeError, "relevant worktree edits: .*persistent_cache.rs"):
                check_source_freshness(root, source_commit)
            git(root, "commit", "-qam", "Change persistent cache source")
            owner.write_text(original)
            with self.assertRaisesRegex(SourceScopeError, "changed after capture: .*persistent_cache.rs"):
                check_source_freshness(root, source_commit)

    def test_unreviewed_capture_recipe_cannot_enable_old_cap_equivalence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_fixture(root)
            for path, content in reviewed_profile(POOL).items():
                (root / path).write_bytes(content)
            script = root / "tools/reference/capture_q046_candidate_resource.sh"
            script.write_bytes(script.read_bytes().replace(b"--locked -p tdnsd", b"--locked --offline -p tdnsd"))
            git(root, "commit", "-qam", "Use a different capture recipe")
            capture = git(root, "rev-parse", "HEAD")
            pool = root / POOL
            changed, count = re.subn(rb"entries\.clamp\(1, [0-9]+\)", b"entries.clamp(1, 2048)", pool.read_bytes())
            self.assertEqual(count, 2)
            pool.write_bytes(changed)
            with self.assertRaisesRegex(SourceScopeError, POOL):
                check_source_freshness(root, capture)

    def test_capture_recipe_bounds_temporary_build_storage(self):
        recipe = (ROOT / "tools/reference/capture_q046_candidate_resource.sh").read_text()
        self.assertIn("export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0", recipe)

    def test_supplemental_original_inputs_reopen_the_resource_pair(self):
        paths = (
            "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/observations.json",
            "evidence/material-improvements/original-resource-reporting/q046-repeat-20270101/comparison.json",
        )
        for path in paths:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source_commit = source_fixture(root)
                check_source_freshness(root, source_commit)
                (root / path).write_text("updated independent reference input\n")
                with self.assertRaisesRegex(
                    SourceScopeError, "replay input differs from HEAD: .*q046-repeat-20270101"
                ):
                    check_source_freshness(root, source_commit)

    def test_dirty_revert_cannot_mask_committed_owner_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            path = "crates/tdnsd/src/forwarding.rs"
            owner = root / path
            original = owner.read_text()
            owner.write_text(original.replace("valid route path", "changed route path"))
            (root / COUNTERS).write_bytes((root / COUNTERS).read_bytes() + b"\n// updated docs")
            (root / "tools/reference/verify_q046_current.py").write_text("new replay rules\n")
            git(root, "commit", "-qam", "Change production forwarding, docs and replay rules")
            owner.write_text(original)
            with (patch("q046_source_scope.source_blobs", wraps=source_blobs) as blobs,
                  self.assertRaisesRegex(SourceScopeError, "changed after capture: .*forwarding.rs")):
                check_source_freshness(root, source_commit)
            self.assertEqual(
                [call.args[1:] for call in blobs.call_args_list],
                [(git(root, "rev-parse", "HEAD"), SOURCE_PATHS), (source_commit, (COUNTERS, path))],
            )

    def test_legacy_schema_cannot_omit_current_native_socket_obligations(self):
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        for version in range(3, 7):
            schema = f"q046-resource-comparison-v{version}"
            comparison["schema"] = schema
            with self.subTest(schema=schema), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                folder = root / "evidence/material-improvements"
                folder.mkdir(parents=True)
                (folder / "candidate-resource-comparison.json").write_text(json.dumps(comparison))
                with self.assertRaisesRegex(ValueError, r"explicit-peer socket ownership \(schema v7\)"):
                    verify(root=root)

    def test_committed_pair_replays_against_original_with_source_freshness(self):
        try:
            result = verify()
        except ValueError as error:
            self.assertRegex(
                str(error),
                "Q046 current captures require native resource report version 7|"
                "Q046 runtime or observer input changed after capture",
            )
        else:
            self.assertEqual(result["field_mappings"], 13)
            self.assertEqual(result["candidate_only_field_mappings"], 26)
            self.assertEqual(result["candidate_captures"], 2)
            self.assertEqual(result["candidate_controls_rejected"], 67)
            self.assertEqual(result["original_controls_rejected"], 14)
            self.assertEqual(
                result["supplemental_original_repeat"],
                {
                    "original_source_commit": "219313987868119a2a1ddae6e630e54dec25df67",
                    "original_captures": 2,
                    "field_mappings": 13,
                    "candidate_only_field_mappings": 26,
                    "candidate_controls_rejected": 67,
                    "original_controls_rejected": 14,
                    "independent_review": "pending",
                },
            )
            self.assertEqual(result["independent_review"], "pending")

    def test_original_bindings_require_the_complete_observer_inventory(self):
        observations_paths = (
            FOLDER / "original-resource-reporting/observations.json",
            FOLDER / "original-resource-reporting/q046-repeat-20270101/observations.json",
        )
        observations_by_cohort = [json.loads(path.read_bytes()) for path in observations_paths]
        for observations in observations_by_cohort:
            self.assertEqual(
                set(observations["source_digests"]["observer_sources"]),
                ORIGINAL_OBSERVER_SOURCE_PATHS,
            )
            self.assertEqual(
                verify_original_source_bindings(ROOT, observations),
                observations["source_commit"],
            )
        capture_recipe = (ROOT / "tools/reference/capture_original_resource_reporting.sh").read_text()
        source_block = re.search(r"source_paths=\(\n(.*?)\n\)", capture_recipe, re.DOTALL)
        self.assertIsNotNone(source_block)
        self.assertEqual(
            set(re.findall(r"^\s+([^\s]+)$", source_block.group(1), re.MULTILINE)),
            ORIGINAL_OBSERVER_SOURCE_PATHS,
        )

        for cohort, observations in enumerate(observations_by_cohort):
            for inventory in (
                {"evidence/material-improvements/original-resource-input.json": "0" * 64},
                {
                    **observations["source_digests"]["observer_sources"],
                    "tools/reference/unreviewed-observer.py": "0" * 64,
                },
            ):
                changed = json.loads(json.dumps(observations))
                changed["source_digests"]["observer_sources"] = inventory
                with self.subTest(cohort=cohort, paths=sorted(inventory)), \
                        self.assertRaisesRegex(ValueError, "observer source inventory differs"):
                    verify_original_source_bindings(ROOT, changed)

    def test_capture_recipe_refreshes_the_supplemental_comparison(self):
        recipe = (ROOT / "tools/reference/capture_q046_candidate_resource.sh").read_text()
        self.assertIn('"$repeat_dir/observations.json"', recipe)
        self.assertIn('"$repeat_dir/comparison.json"', recipe)
        self.assertIn('--output-dir "$repeat_output" --controls', recipe)
        self.assertIn(
            'cp "$repeat_output/candidate-resource-comparison.json"', recipe
        )

    def test_current_gate_requires_v7_capture_and_full_mapping(self):
        routes = ("native_udp", "native_dot", "iterative", "deadline_rejoin")

        def capture(version):
            return {
                route: {"samples": {"after_shutdown": [
                    f"native_resource_budget version={version} quiescent=true"
                ]}}
                for route in routes
            }

        with self.assertRaisesRegex(ValueError, "captures require native resource report version 7"):
            verify_current_mapping_version(
                {"candidate_only_field_mapping": [{}] * 26}, (capture(6), capture(6)))
        with self.assertRaisesRegex(ValueError, "requires all 26 candidate-only mappings"):
            verify_current_mapping_version(
                {"candidate_only_field_mapping": [{}] * 25}, (capture(7), capture(7)))
        self.assertEqual(
            verify_current_mapping_version(
                {"candidate_only_field_mapping": [{}] * 26}, (capture(7), capture(7))),
            26,
        )

    def test_equal_but_false_lockfile_digests_are_rejected(self):
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        captures = [
            json.loads((FOLDER / f"candidate-resource-report-{label}.json").read_bytes())
            for label in ("a", "b")
        ]
        for capture in captures:
            capture["lockfile_sha256"] = "0" * 64

        with self.assertRaisesRegex(
            ValueError, "does not match Cargo.lock at source commit"
        ):
            verify_candidate_lockfile_bindings(
                ROOT, comparison["candidate_source_commit"], tuple(captures)
            )


if __name__ == "__main__":
    unittest.main()
