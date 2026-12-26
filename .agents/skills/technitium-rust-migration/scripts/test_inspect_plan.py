"""Exercise the offline lookup through its command-line interface."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("inspect_plan.py")


class InspectPlanTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        plan = self.root / "technitiumdns-rs"
        plan.mkdir()
        self.arch = plan / "Technitium-Rust-Architecture.md"
        self.questions = plan / "Technitium-Rust-Behaviour-Questions.tsv"
        self.deviations = plan / "Technitium-Rust-Compatibility-Deviations.tsv"
        self.write_gates("open")
        self.questions.write_text(
            "id\trevision\tgate\tstate\tcase_ids\tquestion\tprobe\tclosure_test\tsupport_ids\tconflict_ids\treview_ref\n"
            "Q003\t1\tS00\tresolved\tS02-TTL-003\tTTL?\tparse\ttime\tref\t-\tttl.md\n"
            "Q043\t1\tS05\topen\tS05-ECS-001\tScope?\tlookup\tscope\t-\t-\tecs.md\n"
            "Q044\t2\tS05\tdisputed\tS05-ECS-001,S05-PQ-002\tSigned?\tvalidate\tproof\t-\t-\tpq.md\n"
        )

    def write_gates(self, transport):
        states = {"S00": "[accepted](ttl.md)", "S03": transport, "S05": "open"}
        checks = {"S06": "Repeat Q043–Q044", "S10": "Repeat Q044"}
        lines = ["**Revision 1.0**"]
        for number in range(16):
            gate = f"S{number:02}"
            state = states.get(gate, "planned")
            check = checks.get(gate, "Verify")
            lines.append(f"| {gate} | {state} | Goal | {check} |")
        self.arch.write_text("\n".join(lines))

    def lookup(self, *args, success=True):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.root), *args],
            capture_output=True, text=True,
        )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout
        self.assertNotEqual(result.returncode, 0)
        return result.stderr

    def test_shared_case_reports_each_review_and_its_reruns(self):
        output = self.lookup("s05-ecs-001")
        self.assertEqual(output.count("S05 [open]"), 1)
        first, second = output.split("Q044 [disputed]")
        self.assertIn("Q043 [open]", first)
        self.assertIn("Review: ecs.md", first)
        self.assertIn("S06", first)
        self.assertNotIn("S10", first)
        self.assertIn("Review: pq.md", second)
        self.assertIn("S06, S10", second)
        self.assertIn("S10 exit: Repeat Q044", second)

    def test_ownership_uses_each_question_gate_and_preserves_direct_lookup(self):
        self.questions.write_text(self.questions.read_text().replace("Q044\t2\tS05", "Q044\t2\tS10"))
        output = self.lookup("S05-ECS-001")
        self.assertIn("First gate: S05", output)
        self.assertIn("First gate: S10", output)
        self.assertNotIn("Q043 [open]", self.lookup("Q044"))
        self.assertIn("S00 [accepted]", self.lookup("S02-TTL-003"))
        self.assertIn("Q043 [open]", self.lookup("S05"))
        self.assertIn("S01 [planned]", self.lookup())

    def test_open_questions_include_disputes(self):
        output = self.lookup("--open-questions")
        self.assertIn("Q043 [open]", output)
        self.assertIn("Q044 [disputed]", output)
        self.assertNotIn("Q003", output)

    def test_compare_to_pinned_plan_without_switching_checkout(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.root), *args], text=True)

        git("init", "--quiet")
        self.write_gates("[accepted](transport.md)")
        git("add", "technitiumdns-rs")
        git("-c", "user.name=Test", "-c", "user.email=test@example.com",
            "commit", "--quiet", "--no-gpg-sign", "-m", "Accepted transport")
        self.write_gates("open")
        before = git("status", "--porcelain")
        current = self.lookup("--reopened-slices", "HEAD")
        self.assertIn("S03 [open]", current)
        self.assertNotIn("S05 [open]", current)
        pinned = self.lookup("--ref", "HEAD", "--reopened-slices", "HEAD")
        self.assertNotIn("S03 [open]", pinned)
        self.assertEqual(before, git("status", "--porcelain"))

    def test_deviation_search_retains_uncertain_ids(self):
        self.deviations.write_text(
            "id\tcase_id\treview_status\n"
            "S05-A\tS05-ECS-001\tComparison complete. Review pending.\n"
            "S05-B\tS05-PQ-002\tIndependent review remains open.\n"
            "S05-C\tS05-PQ-002\tSee separate dossier.\n"
        )
        output = self.lookup("--pending-deviations")
        self.assertIn(hashlib.sha256(self.deviations.read_bytes()).hexdigest(), output)
        self.assertIn("2 of 3", output)
        self.assertIn("S05-A | S05-ECS-001", output)
        self.assertIn("S05-B | S05-PQ-002", output)
        self.assertIn("inspect separately: S05-C", output)
        with self.deviations.open("a") as stream:
            stream.write("S05-A\tS05-ECS-001\tPending\n")
        self.assertIn("Duplicate deviation", self.lookup("--pending-deviations", success=False))

    def test_invalid_queries_and_intra_question_duplicates_still_fail(self):
        self.assertIn("No slice", self.lookup("S05-ECS-099", success=False))
        self.lookup("--open-questions", "S03", success=False)
        self.questions.write_text(self.questions.read_text().replace("S05-PQ-002", "S05-ECS-001"))
        self.assertIn("repeated case IDs", self.lookup("S05-ECS-001", success=False))


if __name__ == "__main__":
    unittest.main()
