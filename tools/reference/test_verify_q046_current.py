import unittest

import json
from pathlib import Path
import subprocess
import tempfile

from verify_q046_current import FOLDER, verify
from q046_source_scope import (
    ROOT,
    SOURCE_PATHS,
    SCOPED_PATHS,
    TEST_MODULE_PATHS,
    SourceScopeError,
    check_source_freshness,
    project_source,
)


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True, capture_output=True, check=True
    )
    return result.stdout.strip()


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
        "crates/tdns-resolver/src/backend/udp.rs": (
            "fn runtime_owner() {}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn timeout_fixture() { let _ = \"}\"; /* { ignored */ }\n"
            "}\n"
            "fn runtime_after_tests() {}\n"
        ),
    })
    for path, content in files.items():
        full_path = root / path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(content)
    git(root, "init", "-q")
    git(root, "config", "user.name", "Q046 scope test")
    git(root, "config", "user.email", "q046-scope@example.invalid")
    git(root, "add", "--", *files)
    git(root, "commit", "-qm", "Initial Q046 scope fixture")
    return git(root, "rev-parse", "HEAD")


class CurrentQ046VerificationTests(unittest.TestCase):
    def test_scope_is_literal_and_keeps_resource_owners(self):
        self.assertNotIn("crates", SOURCE_PATHS)
        self.assertNotIn("vendor", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/src/health.rs", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/src/pool/tests.rs", SOURCE_PATHS)
        self.assertNotIn("crates/tdns-resolver/tests/multi_target.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-resolver/src/pool.rs", SOURCE_PATHS)
        self.assertIn("crates/tdns-resolver/src/native_sockets.rs", SOURCE_PATHS)
        self.assertIn("crates/tdnsd/src/main.rs", SOURCE_PATHS)
        self.assertIn("crates/tdnsd/tests/q046_resource_comparison.rs", SOURCE_PATHS)
        self.assertEqual(
            SCOPED_PATHS,
            {
                "crates/tdns-resolver/src/lib.rs",
                "crates/tdnsd/src/forwarding.rs",
            },
        )
        self.assertEqual(
            TEST_MODULE_PATHS,
            {"crates/tdns-resolver/src/backend/udp.rs"},
        )
        for path in SCOPED_PATHS:
            self.assertNotIn(
                b"Q046-SCOPE-EXCLUDE",
                project_source(path, (ROOT / path).read_bytes()),
            )

    def test_udp_test_module_is_outside_runtime_projection(self):
        path = "crates/tdns-resolver/src/backend/udp.rs"
        source = (
            "fn runtime_owner() {}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    fn timeout_fixture() { let _ = \"}\"; /* { ignored */ }\n"
            "}\n"
            "fn runtime_after_tests() {}\n"
        )
        baseline = project_source(path, source.encode())
        changed_test = source.replace("timeout_fixture", "timeout_fixture_changed")
        self.assertEqual(baseline, project_source(path, changed_test.encode()))

        changed_runtime = source.replace("runtime_owner", "runtime_owner_changed")
        self.assertNotEqual(baseline, project_source(path, changed_runtime.encode()))

        with self.assertRaisesRegex(SourceScopeError, "expected one"):
            project_source(path, b"fn runtime_owner() {}\n")
        with self.assertRaisesRegex(SourceScopeError, "found 2"):
            project_source(path, (source + source).encode())

    def test_unrelated_health_and_cap_edits_do_not_stale_after_commit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_commit = source_fixture(root)
            health = root / "crates/tdns-resolver/src/health.rs"
            health.write_text("unrelated health change\n")
            cache_tests = root / "crates/tdns-resolver/src/pool/tests.rs"
            cache_tests.write_text("S05 cache cap test changed\n")
            multi_target_tests = root / "crates/tdns-resolver/tests/multi_target.rs"
            multi_target_tests.write_text("S05 target cap test changed\n")
            lib = root / "crates/tdns-resolver/src/lib.rs"
            lib.write_text(
                lib.read_text().replace("target cap v0", "target cap edited")
            )
            forwarding = root / "crates/tdnsd/src/forwarding.rs"
            forwarding.write_text(
                forwarding.read_text()
                .replace("target cap v1", "target cap edited")
                .replace("target count v1", "target count edited")
                .replace("invalid config error v1", "invalid config error edited")
            )
            check_source_freshness(root, source_commit)

            # The captured commit is provenance. Advance the complete Git tree
            # with these unrelated S05 cap changes and prove the Q046 pair's
            # scoped inputs remain identical across the new HEAD.
            git(root, "add", "--", "crates/tdns-resolver/src/health.rs",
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
            pool.write_text("resource owner changed\n")
            with self.assertRaisesRegex(SourceScopeError, "pool.rs"):
                check_source_freshness(root, source_commit)

    def test_legacy_schema_cannot_omit_current_native_socket_obligations(self):
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        comparison["schema"] = "q046-resource-comparison-v3"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root / "evidence/material-improvements"
            folder.mkdir(parents=True)
            (folder / "candidate-resource-comparison.json").write_text(json.dumps(comparison))
            with self.assertRaisesRegex(ValueError, "requires native socket ownership"):
                verify(root=root)

    def test_committed_pair_replays_against_original_with_source_freshness(self):
        result = verify()
        self.assertEqual(result["field_mappings"], 13)
        self.assertEqual(result["candidate_captures"], 2)
        comparison = json.loads((FOLDER / "candidate-resource-comparison.json").read_bytes())
        self.assertEqual(
            result["candidate_controls_rejected"],
            len(comparison["negative_controls_rejected"]),
        )
        self.assertEqual(result["original_controls_rejected"], 14)
        self.assertEqual(result["independent_review"], "pending")


if __name__ == "__main__":
    unittest.main()
