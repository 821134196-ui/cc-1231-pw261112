import sys
import pathlib
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from helpers import build_base_system, cpu_rule, encrypt_rule, exposure_rule, T2

from inspection_rules.diff import (
    REVIEW_DORMANT,
    REVIEW_NEEDS,
    REVIEW_OBSOLETE,
    EXC_INVALIDATED,
    diff_versions,
)


class DiffPreviewTests(unittest.TestCase):
    def test_extension_diff_classifies_changes_and_invalidates_exception(self):
        system, v1, baseline = build_base_system()
        candidate = system.propose_extend(
            [cpu_rule(limit=70, severity="high"), encrypt_rule()],
            note="upgrade",
        )
        report = system.preview(candidate, baseline_run_id=baseline.run_id)

        self.assertEqual(report.from_version_id, "v1")
        self.assertEqual(report.to_version_id, "proposal-2")
        statuses = {d.rule_id: d.status for d in report.rule_deltas}
        self.assertEqual(statuses["R-CPU"], "modified")
        self.assertEqual(statuses["R-ENCRYPT"], "added")
        self.assertEqual(statuses["R-OWNER"], "unchanged")
        self.assertEqual(statuses["R-EXPOSURE"], "unchanged")

        cpu_delta = next(d for d in report.rule_deltas if d.rule_id == "R-CPU")
        self.assertTrue(cpu_delta.semantic_changed)
        self.assertTrue(cpu_delta.severity_changed)
        self.assertIn("params", cpu_delta.changed_fields)
        self.assertTrue(cpu_delta.rescan_required)

        exc = next(e for e in report.exception_deltas if e.exception_id == "EX-1")
        self.assertEqual(exc.status, EXC_INVALIDATED)
        self.assertEqual(exc.invalid_reason, "rule_changed")
        self.assertTrue(exc.valid_before)
        self.assertFalse(exc.valid_after)
        self.assertEqual(exc.matched_resources_before, 1)
        self.assertEqual(exc.matched_resources_after, 0)
        self.assertIn("vm-a", exc.affected_resource_ids)

        # The unaffected exception remains valid.
        exc2 = next(e for e in report.exception_deltas if e.exception_id == "EX-2")
        self.assertEqual(exc2.status, "still_valid")

        # Three CPU historical rows need re-review; the suppressed vm-a row is
        # included with the exception-loss reason via the shared plan.
        needs = report.reviews_needing_rereview
        cpu_reviews = [h for h in needs if h.rule_id == "R-CPU"]
        self.assertEqual(len(cpu_reviews), 3)
        a_review = next(h for h in cpu_reviews if h.resource_id == "vm-a")
        self.assertTrue(a_review.rescan_required)
        self.assertIn("rule_changed", a_review.reasons)
        self.assertEqual(a_review.pinned_version_id, "v1")

        affected = {a.resource_id: set(a.reasons) for a in report.affected_resources}
        self.assertIn("vm-a", affected)
        self.assertTrue(any(r.startswith("exception_invalidated:EX-1") for r in affected["vm-a"]))
        self.assertTrue(any(r.startswith("rule_added:R-ENCRYPT") for r in affected["vm-a"]))
        # All three inventory resources are touched by the CPU scope change.
        self.assertEqual(set(affected), {"vm-a", "vm-b", "db-c"})
        self.assertEqual(report.rescan_pair_count, 5)
        self.assertEqual(report.rescan_resource_count, 3)

        counts = report.counts()
        self.assertEqual(counts["rules_added"], 1)
        self.assertEqual(counts["rules_modified_semantically"], 1)
        self.assertEqual(counts["rules_severity_changed"], 1)
        self.assertEqual(counts["rules_severity_only"], 0)
        self.assertEqual(counts["exceptions_invalidated"], 1)
        self.assertEqual(counts["reviews_needs_rereview"], 3)

    def test_disable_and_remove_classify_historical_results(self):
        system, v1, baseline = build_base_system()
        v2 = system.disable_rule("R-EXPOSURE", created_at=T2)
        report = system.diff_between("v1", v2.version_id, baseline_run_id=baseline.run_id)

        delta = next(d for d in report.rule_deltas if d.rule_id == "R-EXPOSURE")
        self.assertEqual(delta.status, "disabled")
        self.assertFalse(delta.rescan_required)

        dormant = [h for h in report.historical_reviews if h.status == REVIEW_DORMANT]
        self.assertEqual({h.resource_id for h in dormant}, {"vm-a", "vm-b", "db-c"})
        self.assertTrue(all(h.rule_id == "R-EXPOSURE" for h in dormant))
        self.assertEqual(report.plan.rescan_pairs, ())

        exc = next(e for e in report.exception_deltas if e.exception_id == "EX-2")
        self.assertEqual(exc.status, EXC_INVALIDATED)
        self.assertEqual(exc.invalid_reason, "rule_disabled")

    def test_rule_removal_makes_history_obsolete(self):
        system, v1, baseline = build_base_system()
        # Removing a rule means committing a snapshot whose catalogue omits it.
        v2 = system._commit(
            [cpu_rule(), exposure_rule()],
            "extend",
            parent_id=v1.version_id,
            note="owner rule removed",
            created_at=T2,
        )
        report = system.diff_between("v1", v2.version_id, baseline_run_id=baseline.run_id)
        delta = next(d for d in report.rule_deltas if d.rule_id == "R-OWNER")
        self.assertEqual(delta.status, "removed")
        obsolete = [h for h in report.historical_reviews if h.status == REVIEW_OBSOLETE]
        self.assertEqual(len(obsolete), 3)
        self.assertTrue(all(h.rule_id == "R-OWNER" for h in obsolete))
        counts = report.counts()
        self.assertEqual(counts["rules_removed"], 1)
        # A removed rule is semantically gone but must not be counted as a
        # semantically *modified* rule (which requires old and new snapshots).
        self.assertEqual(counts["rules_modified_semantically"], 0)
        self.assertEqual(counts["rules_severity_changed"], 0)

    def test_severity_only_change_flags_review_but_no_rescan(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=80, severity="critical")], created_at=T2)
        report = system.diff_between("v1", v2.version_id, baseline_run_id=baseline.run_id)
        delta = next(d for d in report.rule_deltas if d.rule_id == "R-CPU")
        self.assertEqual(delta.status, "severity_changed")
        self.assertFalse(delta.semantic_changed)
        self.assertTrue(delta.severity_changed)
        cpu_review = next(
            h for h in report.historical_reviews if h.resource_id == "vm-b" and h.rule_id == "R-CPU"
        )
        self.assertEqual(cpu_review.status, REVIEW_NEEDS)
        self.assertIn("severity_changed", cpu_review.reasons)
        self.assertFalse(cpu_review.rescan_required)
        # No pair is rescanned for a priority-only change.
        self.assertEqual(report.rescan_pair_count, 0)
        counts = report.counts()
        self.assertEqual(counts["rules_severity_changed"], 1)
        self.assertEqual(counts["rules_severity_only"], 1)
        self.assertEqual(counts["rules_modified_semantically"], 0)

    def test_baseline_version_mismatch_rejected(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=70)], created_at=T2)
        other_run = system.run_full(v2.version_id, run_id="OTHER-V2", created_at=T2)
        with self.assertRaises(ValueError):
            system.diff_between("v1", v2.version_id, baseline_run_id=other_run.run_id)

    def test_diff_without_baseline_still_computes_impact(self):
        system, v1, _ = build_base_system()
        candidate = system.propose_extend([encrypt_rule()])
        report = diff_versions(v1, candidate, system.resources, system.exceptions)
        self.assertEqual(report.historical_reviews, ())
        self.assertEqual(report.rescan_pair_count, 2)
        self.assertIn("vm-a", {a.resource_id for a in report.affected_resources})


if __name__ == "__main__":
    unittest.main()
