"""Mutation checks for migration metadata independent of runtime replay."""

import unittest
from unittest.mock import patch

import check_migration_plan as plan


class MigrationPlanTests(unittest.TestCase):
    def test_change_needs_a_higher_revision(self):
        old = {"Q033": {"revision": "9", "closure_test": "startup"}}
        new = {"Q033": {"revision": "9", "closure_test": "reload"}}
        with self.assertRaisesRegex(ValueError, "Q033 changed"):
            plan.check_revisions(old, new)
        new["Q033"]["revision"] = "10"
        plan.check_revisions(old, new)
        with self.assertRaisesRegex(ValueError, "removed"):
            plan.check_revisions(old, {})

    def test_duplicate_register_entry(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            plan.register("id\tscope\nA\tpilot\nA\tcritical", "id")

    def test_case_shared_across_questions_but_not_duplicated_within_one(self):
        questions = plan.register(plan.QUESTIONS.read_text(), "id")
        plan.check_cases(questions)
        questions["Q047"]["case_ids"] = "S04-LISTS-001,S04-LISTS-001"
        with self.assertRaisesRegex(ValueError, "Q047.*repeated"):
            plan.check_cases(questions)

    def test_wrong_count(self):
        with self.assertRaisesRegex(ValueError, "13 cases"):
            plan.check_count("113 cases", 13, "cases")

    def test_missing_link_and_fragment(self):
        source = plan.PLAN / "README.md"
        for ref in ("missing.md", "#no-such-section", "../Cargo.toml#L3-L1"):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, "missing"):
                plan.check_link(source, ref)

    def test_ledger_id_drift(self):
        with patch.object(plan.Path, "read_text", side_effect=[
            "| [MI-001] Task |", "| `MI-002` |\n| `MI-073` |",
        ]):
            with self.assertRaisesRegex(ValueError, "ledger IDs"):
                plan.check_recommendations()
