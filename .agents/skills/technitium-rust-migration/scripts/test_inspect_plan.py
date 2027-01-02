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
        self.ledger = plan / "Technitium-Material-Improvements.md"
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

    def add_scoped_s01_followup(self, *, declared=True, state="open", gate="S01"):
        suffix = "; open follow-up Q046" if declared else ""
        current = self.arch.read_text()
        self.arch.write_text(current.replace(
            "| S01 | planned | Goal | Verify |",
            f"| S01 | [accepted{suffix}](s01.md) | Goal | Verify |",
        ))
        with self.questions.open("a") as stream:
            stream.write(
                f"Q046\t1\t{gate}\t{state}\tS01-RESOURCE-001\tResources?\tmeasure\tcompare\t"
                "S01-RESOURCE-001\t-\tq046.md\n"
            )

    def test_scoped_acceptance_preserves_an_explicit_open_followup(self):
        self.add_scoped_s01_followup()
        output = self.lookup("--open-questions")
        self.assertIn("Q046 [open]", output)
        scoped = self.lookup("Q046")
        self.assertIn("S01 [accepted]", scoped)
        self.assertIn("Q046 [open]", scoped)

    def test_accepted_slice_rejects_an_unlisted_open_question(self):
        self.add_scoped_s01_followup(declared=False)
        self.assertIn("S01 claims acceptance with Q046 still open",
                      self.lookup("--open-questions", success=False))

    def test_scoped_followup_must_remain_open(self):
        self.add_scoped_s01_followup(state="resolved")
        error = self.lookup("--open-questions", success=False)
        self.assertIn("S01 open follow-up Q046 is missing, assigned elsewhere or resolved", error)

    def test_scoped_followup_must_belong_to_the_accepted_slice(self):
        self.add_scoped_s01_followup(gate="S05")
        error = self.lookup("--open-questions", success=False)
        self.assertIn("S01 open follow-up Q046 is missing, assigned elsewhere or resolved", error)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True)

    def commit_plan(self):
        self.git("init", "--quiet")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.com",
                 "commit", "--quiet", "--no-gpg-sign", "-m", "Plan snapshot")

    def test_compare_to_pinned_plan_without_switching_checkout(self):
        self.write_gates("[accepted](transport.md)")
        self.commit_plan()
        self.write_gates("open")
        before = self.git("status", "--porcelain")
        current = self.lookup("--reopened-slices", "HEAD")
        self.assertIn("S03 [open]", current)
        self.assertNotIn("S05 [open]", current)
        pinned = self.lookup("--ref", "HEAD", "--reopened-slices", "HEAD")
        self.assertNotIn("S03 [open]", pinned)
        self.assertEqual(before, self.git("status", "--porcelain"))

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
        self.assertIn("Manual review (1)\nS05-C | S05-PQ-002", output)
        with self.deviations.open("a") as stream:
            stream.write("S05-A\tS05-ECS-001\tPending\n")
        self.assertIn("Duplicate deviation", self.lookup("--pending-deviations", success=False))

    def write_ledger(self):
        self.ledger.write_text(
            "| Status | Recommendations | Meaning |\n|---|---|---|\n"
            "| Implemented to the cited scope | MI-001–002 | Still needs review. |\n"
            "| Partial | MI-003, MI-005 | Remaining work. |\n"
            "| Planned | MI-004 | Later. |\n\n"
            "| ID | Task and evidence | Questions, cases and deviations | Outstanding decision or check |\n"
            "| --- | --- | --- | --- |\n"
            "| `MI-001` | [First](matrix.md#first) | `S05-DIFF` | Measure load. |\n"
            "| `MI-002` | Second | `Q003`<br>`S02-TTL-003` | Review scope. |\n"
            "| `MI-003` | Third | [`S14-BOOT-001`](boot.md) | Check service. |\n"
            "| `MI-004` | Fourth | `S05-ECS-001` | Check replays. |\n"
            "| `MI-005` | Fifth | `S05-PQ-002` | Review. |\n"
        )
        self.deviations.write_text(
            "id\tcase_id\treview_status\n"
            "S05-DIFF\tS05-ECS-001,S05-PQ-002\tIndependent compatibility review remains pending.\n"
        )

    def test_ledger_with_status_per_row(self):
        heading = "| ID | Status | Task and evidence | Questions, cases and deviations | Remaining work |\n"
        rows = (heading + "| `MI-001` | Implemented | [First](matrix.md#first) | `Q003` | Check load. |\n"
                "\n### Next section\n" + heading +
                "| `MI-002` | Partial | Second | `S02-TTL-003` | Review scope. |\n")
        self.ledger.write_text(rows)
        output = self.lookup("--improvements")
        self.assertIn("Recommendations: 2 | Implemented: 1 | Partial: 1", output)
        self.assertIn("MI-001 [Implemented] [First](matrix.md#first)", self.lookup("Q003"))
        self.assertIn("Outstanding: Review scope.", self.lookup("MI-002"))
        self.ledger.write_text(rows.replace("Partial", "Accepted"))
        self.assertIn("Unknown implementation status", self.lookup("--improvements", success=False))

    def test_ledger_totals_and_specialist_links(self):
        self.write_ledger()
        output = self.lookup("--improvements")
        self.assertIn("Recommendations: 5 | Implemented to the cited scope: 2 | Partial: 2 | Planned: 1", output)
        self.assertIn("MI-004 [Planned]", output)
        self.assertIn("MI-002 [Implemented to the cited scope]", self.lookup("Q003"))
        self.assertIn("No owning question", self.lookup("MI-003"))
        self.assertIn("boot.md", self.lookup("S14-BOOT-001"))
        self.lookup("--improvements", "--pending-deviations", success=False)

    def test_reverse_links_follow_multiple_cases_without_merging_questions(self):
        self.write_ledger()
        for focus in ("mi-001", "S05-DIFF", "S05-ECS-001"):
            output = self.lookup(focus)
            self.assertIn("MI-001 [Implemented to the cited scope]", output)
            self.assertIn("Measure load.", output)
            self.assertIn("Deviation S05-DIFF [Pending review]", output)
            self.assertEqual(output.count("Q043 [open]"), 1)
            self.assertEqual(output.count("Q044 [disputed]"), 1)
        self.assertNotIn("MI-004", self.lookup("MI-001"))
        output = self.lookup("Q043")
        self.assertIn("MI-001", output)
        self.assertIn("MI-004", output)
        self.assertNotIn("MI-005", output)
        self.assertNotIn("Q044 [disputed]", output)

    def test_case_that_is_also_a_deviation_retains_both_roles(self):
        self.write_ledger()
        with self.deviations.open("a") as stream:
            stream.write("S05-ECS-001\tS05-ECS-001\tPending independent review.\n")
        output = self.lookup("s05-ecs-001")
        self.assertIn("Deviation S05-ECS-001 [Pending review]", output)
        self.assertIn("Deviation S05-DIFF", output)
        self.assertIn("Q043 [open]", output)
        self.assertIn("Q044 [disputed]", output)

    def test_older_ledger_without_summary_is_read_only_at_requested_revision(self):
        self.ledger.write_text(
            "| ID | Owning case IDs | Matrix task | Disposition |\n|---|---|---|---|\n"
            "| `MI-001` | `Q003`, `S02-TTL-003` | First label | Partial observation. |\n"
        )
        self.commit_plan()
        self.write_ledger()
        pinned = self.lookup("--ref", "HEAD", "MI-001")
        self.assertIn("MI-001 [unrecorded] First label", pinned)
        self.assertIn("Q003 [resolved]", pinned)
        self.assertNotIn("S05-DIFF", pinned)
        self.assertIn("MI-001 [Implemented", self.lookup("MI-001"))
        self.lookup("--ref", "HEAD", "S05-DIFF", success=False)

    def test_ledger_rejects_bad_ranges_duplicate_rows_and_missing_status(self):
        self.write_ledger()
        original = self.ledger.read_text()
        for old, new, error in (
            ("MI-001–002", "MI-002–001", "Invalid improvement range"),
            ("MI-004 | Later", "MI-001 | Later", "Duplicate implementation status"),
            ("`MI-003`", "`MI-004`", "Duplicate improvement ID"),
            ("MI-003, MI-005", "MI-003", "IDs differ"),
            ("`Q003`<br>", "`BAD`<br>", "linked IDs"),
        ):
            with self.subTest(error=error):
                self.ledger.write_text(original.replace(old, new))
                self.assertIn(error, self.lookup("--improvements", success=False))

    def write_review(self):
        self.deviations.write_text(
            "id\tcase_id\treview_status\tevidence\n"
            "S05-DIFF\tS05-ECS-001\tApproved scoped compatibility improvement in evidence/d.md. "
            "Q043 and S05 remain open.\tevidence/d.md\n"
            "S05-OLD\tS05-PQ-002\tSuperseded observation pending independent review.\tretained.md\n"
            "S05-QUAL\tS05-PQ-002\tReview complete, structural coverage remains open.\tother.md\n"
            "S05-OTHER\tS05-PQ-002\tRequest pending for 50 ms.\tother.md\n"
        )
        review = self.root / "evidence/d.md"
        review.parent.mkdir()
        review.write_text(
            "**Review date:** 2026-12-28\n**Independent reviewer:** Test reviewer\n"
            f"**Candidate reviewed:** `{'a' * 40}`\n"
            "**Disposition:** approve `S05-DIFF` as a scoped compatibility improvement.\n"
        )
        return review

    def test_scoped_disposition_does_not_close_a_question_or_slice(self):
        self.write_review()
        output = self.lookup("--pending-deviations")
        self.assertIn("Pending review signals: 0 of 4", output)
        self.assertIn("Scoped approval (1)\nS05-DIFF", output)
        self.assertIn("Superseded observation (1)\nS05-OLD", output)
        self.assertIn("Outstanding qualification (1)\nS05-QUAL", output)
        self.assertIn("Manual review (1)\nS05-OTHER", output)
        output = self.lookup("S05-DIFF")
        for expected in ("Scoped approval", "evidence/d.md", "a" * 40, "Q043 [open]", "S05 [open]"):
            self.assertIn(expected, output)

    def test_approval_needs_the_matching_review_from_the_same_snapshot(self):
        review = self.write_review()
        self.commit_plan()
        original = review.read_text()
        for changed in (original.replace("DIFF", "OTHER"), original.replace("approve", "reject"),
                        original.replace("Candidate reviewed", "Candidate proposed"),
                        original + "**Disposition:** defer\n"):
            review.write_text(changed)
            self.assertIn("S05-DIFF [Manual review]", self.lookup("S05-DIFF"))
        review.unlink()
        self.assertIn("S05-DIFF [Manual review]", self.lookup("S05-DIFF"))
        self.assertIn("S05-DIFF [Scoped approval]", self.lookup("--ref", "HEAD", "S05-DIFF"))

    def test_unlinked_or_conflicting_disposition_stays_visible_for_manual_review(self):
        self.write_review()
        original = self.deviations.read_text()
        for changed in (original.replace("\tevidence/d.md", "\tevidence/other.md"),
                        original.replace("Q043 and S05 remain open.", "Approval revoked."),
                        original.replace("Q043 and S05 remain open.", "Independent review pending.")):
            self.deviations.write_text(changed)
            self.assertIn("Manual review", self.lookup("S05-DIFF"))
            self.assertNotIn("Scoped approval", self.lookup("--pending-deviations"))

    def test_invalid_queries_and_intra_question_duplicates_still_fail(self):
        self.assertIn("No slice", self.lookup("S05-ECS-099", success=False))
        self.lookup("--open-questions", "S03", success=False)
        self.questions.write_text(self.questions.read_text().replace("S05-PQ-002", "S05-ECS-001"))
        self.assertIn("repeated case IDs", self.lookup("S05-ECS-001", success=False))


if __name__ == "__main__":
    unittest.main()
