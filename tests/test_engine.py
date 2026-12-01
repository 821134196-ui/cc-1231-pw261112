import sys
import pathlib
import unittest
from dataclasses import replace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from helpers import build_base_system, cpu_rule, resources, T0, T1, T2

from inspection_rules.engine import (
    AuditRun,
    compare_runs,
    evaluate_full,
    verify_incremental,
)
from inspection_rules.history import InspectionSystem
from inspection_rules.models import Assessment, Resource, Rule


class EvaluationTests(unittest.TestCase):
    def test_baseline_verdicts_and_suppression(self):
        system, v1, baseline = build_base_system()
        by = baseline.by_pair
        self.assertEqual(by[("vm-a", "R-CPU")].verdict, "suppressed")
        self.assertEqual(by[("vm-a", "R-CPU")].raw_verdict, "fail")
        self.assertEqual(by[("vm-a", "R-CPU")].applied_exceptions, ("EX-1@1",))
        self.assertEqual(by[("vm-b", "R-CPU")].verdict, "pass")
        self.assertEqual(by[("db-c", "R-CPU")].verdict, "fail")
        self.assertEqual(by[("db-c", "R-EXPOSURE")].verdict, "suppressed")
        # Exceptions never suppress a passing raw result.
        self.assertEqual(by[("vm-b", "R-EXPOSURE")].verdict, "pass")

    def test_exception_with_stale_fingerprint_is_not_applied(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=70, severity="high")], created_at=T2)
        full = evaluate_full(v2, system.resources, system.exceptions, run_id="F2")
        cpu_a = full.get("vm-a", "R-CPU")
        self.assertEqual(cpu_a.verdict, "fail")
        self.assertEqual(cpu_a.applied_exceptions, ())
        # The old waiver record is still retained with its original fingerprint.
        ex = system.exceptions.latest("EX-1")
        self.assertEqual(ex.revision, 1)
        self.assertNotEqual(ex.rule_fingerprint, v2.rule("R-CPU").semantic_fingerprint())


class IncrementalVerificationTests(unittest.TestCase):
    def test_threshold_change_incremental_matches_full_and_counts(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=70, severity="high")], created_at=T2)
        report = verify_incremental(
            v1, v2, system.resources, system.exceptions, baseline,
            full_run_id="REF", incremental_run_id="INC",
        )
        self.assertTrue(report.passed, msg=[m.to_dict() for m in report.mismatches])
        self.assertEqual(len(report.false_suppressions), 0)
        self.assertEqual(report.rescan_pair_count, 3)  # all resources in R-CPU scope
        self.assertEqual(report.rescan_resource_count, 3)
        # Only vm-a changes verdict (suppressed -> fail); vm-b stays pass and
        # db-c stays fail.
        self.assertEqual(report.changed_pairs, (("vm-a", "R-CPU"),))
        self.assertEqual(len(report.unnecessary_rescans), 2)

    def test_added_rule_scans_only_new_scope_and_carries_others(self):
        from helpers import encrypt_rule

        system, v1, baseline = build_base_system()
        v2 = system.extend([encrypt_rule()], created_at=T2)
        report = verify_incremental(
            v1, v2, system.resources, system.exceptions, baseline,
            full_run_id="REF2", incremental_run_id="INC2",
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.rescan_pair_count, 2)  # prod vm-a, vm-b
        self.assertEqual(report.plan.rescan_resources, ("vm-a", "vm-b"))
        self.assertIn(("vm-a", "R-ENCRYPT"), report.changed_pairs)
        self.assertIn(("vm-b", "R-ENCRYPT"), report.changed_pairs)
        # Existing unchanged pairs are carried (9 baseline pairs).
        self.assertEqual(len(report.plan.carried), 9)
        inc_enc_a = report.incremental_run.get("vm-a", "R-ENCRYPT")
        self.assertEqual(inc_enc_a.verdict, "fail")  # encrypted=False
        self.assertEqual(report.full_run.get("vm-a", "R-ENCRYPT").verdict, "fail")

    def test_disable_drops_pairs_and_rescans_nothing(self):
        system, v1, baseline = build_base_system()
        v2 = system.disable_rule("R-EXPOSURE", created_at=T2)
        report = verify_incremental(
            v1, v2, system.resources, system.exceptions, baseline,
            full_run_id="REF3", incremental_run_id="INC3",
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.rescan_pair_count, 0)
        self.assertEqual(report.rescan_resource_count, 0)
        self.assertEqual(len(report.plan.drop_pairs), 3)
        self.assertIsNone(report.incremental_run.get("db-c", "R-EXPOSURE"))
        self.assertIsNone(report.full_run.get("db-c", "R-EXPOSURE"))
        # Other rules remain and agree.
        self.assertEqual(len(report.incremental_run.assessments), 6)

    def test_revoked_exception_forces_rescan_and_verification_catches_false_suppression(self):
        system, v1, baseline = build_base_system()
        # A no-op new version carries the revocation event at seq 2.
        v2 = system.extend([], note="policy reaffirmed", created_at=T2)
        system.revoke_exception("EX-1", version_id=v2.version_id, created_at=T2)

        good = verify_incremental(
            v1, v2, system.resources, system.exceptions, baseline,
            full_run_id="REF4", incremental_run_id="INC4",
        )
        self.assertTrue(good.passed, msg=[m.to_dict() for m in good.mismatches])
        self.assertIn(("vm-a", "R-CPU"), good.plan.rescan_set)
        self.assertEqual(good.incremental_run.get("vm-a", "R-CPU").verdict, "fail")

        # Simulate a broken incremental engine that blindly carries the old
        # suppressed verdict even though the waiver was revoked.  The full
        # reference must flag it as a false suppression.
        full = evaluate_full(v2, system.resources, system.exceptions, run_id="FULL-BAD")
        stale = baseline.get("vm-a", "R-CPU")
        bad_assessment = replace(
            stale, rule_version_id=v2.version_id, severity=v2.rule("R-CPU").severity
        )
        bad_run = AuditRun(
            run_id="BAD-INCREMENTAL",
            version_id=v2.version_id,
            mode="incremental",
            created_at=T2,
            assessments=(bad_assessment,),
            baseline_run_id=baseline.run_id,
        )
        report = compare_runs(full, bad_run, baseline, good.plan)
        self.assertFalse(report.passed)
        self.assertEqual(len(report.false_suppressions), 1)
        fs = report.false_suppressions[0]
        self.assertEqual((fs.resource_id, fs.rule_id), ("vm-a", "R-CPU"))
        self.assertEqual(fs.incremental_verdict, "suppressed")
        self.assertEqual(fs.full_verdict, "fail")

    def test_expired_exception_is_not_applied(self):
        system = InspectionSystem(resources=resources())
        v1 = system.create_initial([cpu_rule()], created_at=T0)
        system.add_exception(
            "R-CPU",
            exception_id="EX-EXP",
            resource_ids=["vm-a"],
            reason="already expired waiver",
            expires_at="2026-01-01",
            created_at=T0,
        )
        run = system.run_full(v1.version_id, run_id="RUN-EXPIRED", created_at=T1)
        self.assertEqual(run.get("vm-a", "R-CPU").verdict, "fail")

    def test_expiry_accepts_compact_date_and_normalizes(self):
        system = InspectionSystem(resources=resources())
        system.create_initial([cpu_rule()], created_at=T0)
        record = system.add_exception(
            "R-CPU",
            exception_id="EX-COMPACT",
            resource_ids=["vm-a"],
            reason="compact expiry",
            expires_at="20270101",
            created_at=T0,
        )
        self.assertEqual(record.expires_at, "2027-01-01")
        # Compact past date is normalized and then enforced as expired.
        system.add_exception(
            "R-CPU",
            exception_id="EX-COMPACT-PAST",
            resource_ids=["vm-b"],
            reason="compact past expiry",
            expires_at="20260101",
            created_at=T0,
        )
        self.assertEqual(system.exceptions.latest("EX-COMPACT-PAST").expires_at, "2026-01-01")
        run = system.run_full(system.active_version.version_id, run_id="RUN-COMPACT", created_at=T1)
        self.assertEqual(run.get("vm-a", "R-CPU").verdict, "suppressed")  # 2027-01-01 in future
        self.assertEqual(run.get("vm-b", "R-CPU").verdict, "pass")  # cpu 55 <= 80 anyway

    def test_invalid_expiry_date_is_rejected(self):
        system = InspectionSystem(resources=resources())
        system.create_initial([cpu_rule()], created_at=T0)
        with self.assertRaises(ValueError):
            system.add_exception(
                "R-CPU",
                exception_id="EX-BAD-DATE",
                resource_ids=["vm-a"],
                reason="bad expiry",
                expires_at="not-a-date",
                created_at=T0,
            )
        with self.assertRaises(ValueError):
            system.add_exception(
                "R-CPU",
                exception_id="EX-BAD-DATE2",
                resource_ids=["vm-a"],
                reason="bad expiry",
                expires_at="2026-13-40",
                created_at=T0,
            )

    def test_forbidden_value_matches_explicit_none(self):
        system = InspectionSystem(resources=[Resource("r-null", attributes={"m": None})])
        rule = Rule.create(
            "R-NULL", "forbidden_value", {"attribute": "m", "value": None}
        )
        v1 = system.create_initial([rule], created_at=T0)
        run = system.run_full(v1.version_id, run_id="RUN-NULL", created_at=T0)
        assessment = run.get("r-null", "R-NULL")
        self.assertEqual(assessment.raw_verdict, "fail")
        self.assertEqual(assessment.verdict, "fail")

    def test_full_reference_is_independent_oracle(self):
        system, v1, baseline = build_base_system()
        full = evaluate_full(v1, system.resources, system.exceptions, run_id="F1")
        self.assertEqual({a.verdict for a in full.assessments}, {"pass", "fail", "suppressed"})
        # Re-running is deterministic.
        full_again = evaluate_full(v1, system.resources, system.exceptions, run_id="F1B")
        self.assertEqual(
            [a.to_dict() for a in full.assessments],
            [a.to_dict() for a in full_again.assessments],
        )


if __name__ == "__main__":
    unittest.main()
