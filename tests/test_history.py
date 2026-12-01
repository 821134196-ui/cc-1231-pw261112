import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from helpers import build_base_system, cpu_rule, resources, T0, T1, T2

from inspection_rules.cli import run_demo
from inspection_rules.history import InspectionSystem
from inspection_rules.models import Resource
from inspection_rules.scenario import build_demo


class LifecycleTests(unittest.TestCase):
    def test_extend_disable_enable_rollback_are_append_only(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=70, severity="high")], note="tighten", created_at=T2)
        v3 = system.disable_rule("R-EXPOSURE", note="pause exposure", created_at="2026-11-25T09:00:00+00:00")
        v4 = system.enable_rule("R-EXPOSURE", note="re-enable exposure", created_at="2026-11-26T09:00:00+00:00")
        v5 = system.rollback("v1", note="rollback", created_at="2026-12-01T09:00:00+00:00")

        self.assertEqual(
            [v.version_id for v in system.versions], ["v1", "v2", "v3", "v4", "v5"]
        )
        self.assertEqual(v2.parent_id, "v1")
        self.assertEqual(v3.operation, "disable")
        self.assertEqual(v4.operation, "enable")
        self.assertTrue(v4.rule("R-EXPOSURE").enabled)
        self.assertEqual(v5.operation, "rollback")
        self.assertEqual(v5.source_version_id, "v1")
        # Rollback is a new snapshot with old content, not a pointer mutation.
        self.assertEqual(v5.rule("R-CPU").params["limit"], 80)
        self.assertEqual(v5.rule("R-CPU").severity, "medium")
        self.assertTrue(v5.rule("R-EXPOSURE").enabled)
        # Later versions remain exactly as committed.
        self.assertEqual(system.get_version("v2").rule("R-CPU").params["limit"], 70)
        self.assertFalse(system.get_version("v3").rule("R-EXPOSURE").enabled)
        self.assertTrue(system.get_version("v4").rule("R-EXPOSURE").enabled)
        self.assertEqual(system.active_version.version_id, "v5")
        self.assertEqual(len(system.versions), 5)

    def test_cannot_create_second_initial(self):
        system, _, _ = build_base_system()
        with self.assertRaises(RuntimeError):
            system.create_initial([cpu_rule()])


class HistoricalPinningTests(unittest.TestCase):
    def test_rollback_does_not_change_older_review_interpretation(self):
        demo = build_demo()
        e_v1 = demo.explain_v1_cpu_a
        e_v2 = demo.explain_v2_cpu_a

        # The v1 judgment is explained with the v1 threshold and waiver.
        self.assertEqual(e_v1["rule_as_judged"]["params"]["limit"], 80)
        self.assertEqual(e_v1["assessment"]["verdict"], "suppressed")
        self.assertEqual(e_v1["assessment"]["applied_exceptions"], ["EX-001@1"])
        self.assertFalse(e_v1["rule_definition_changed_since_judgment"])

        # The v2 judgment keeps the tightened threshold even though v4 rolled
        # the active catalogue back to v1.
        self.assertEqual(e_v2["rule_as_judged"]["params"]["limit"], 70)
        self.assertEqual(e_v2["rule_as_judged"]["severity"], "high")
        self.assertEqual(e_v2["assessment"]["verdict"], "fail")
        self.assertTrue(e_v2["rule_definition_changed_since_judgment"])
        self.assertEqual(e_v2["active_version_id"], "v4")

        # The stored v2 run itself was never rewritten.
        v2_assessment = demo.system.get_run(demo.incremental_v2_run_id).get("vm-prod-a", "R-CPU")
        self.assertEqual(v2_assessment.rule_version_id, "v2")
        self.assertEqual(v2_assessment.verdict, "fail")

        # Explanation lookup by composite assessment id works.
        again = demo.system.explain_assessment_id(e_v2["assessment_id"])
        self.assertEqual(again["rule_as_judged"]["params"]["limit"], 70)

        # A fresh run under the rolled-back v4 honours the original fingerprint
        # again -- current scans move with the active version, history does not.
        self.assertEqual(demo.full_v4_run.get("vm-prod-a", "R-CPU").verdict, "suppressed")

    def test_exception_reconfirm_appends_revision_and_keeps_old_ref(self):
        system, v1, baseline = build_base_system()
        v2 = system.extend([cpu_rule(limit=70, severity="high")], created_at=T2)
        before = system.run_full(v2.version_id, run_id="F-BEFORE-RECONFIRM", created_at=T2)
        self.assertEqual(before.get("vm-a", "R-CPU").verdict, "fail")

        rec = system.reconfirm_exception(
            "EX-1", version_id=v2.version_id, reason="waiver reissued for 70% limit", created_at=T2
        )
        self.assertEqual(rec.revision, 2)
        self.assertEqual(rec.rule_fingerprint, v2.rule("R-CPU").semantic_fingerprint())

        after = system.run_full(v2.version_id, run_id="F-AFTER-RECONFIRM", created_at=T2)
        got = after.get("vm-a", "R-CPU")
        self.assertEqual(got.verdict, "suppressed")
        self.assertEqual(got.applied_exceptions, ("EX-1@2",))

        # The original baseline assessment still names revision 1.
        explained = system.explain_assessment("BASE-V1", "vm-a", "R-CPU")
        self.assertEqual(explained["assessment"]["applied_exceptions"], ["EX-1@1"])
        self.assertEqual(len(explained["applied_exception_revisions"]), 1)
        self.assertEqual(explained["applied_exception_revisions"][0]["revision"], 1)

    def test_exception_id_containing_at_sign_is_parsed_for_explanation(self):
        system = InspectionSystem(resources=resources())
        v1 = system.create_initial([cpu_rule()], created_at=T0)
        system.add_exception(
            "R-CPU",
            exception_id="WAIVER@OPS-TEAM",
            resource_ids=["vm-a"],
            reason="id contains an at-sign",
            created_at=T0,
        )
        run = system.run_full(v1.version_id, run_id="BASE-AT", created_at=T1)
        assessment = run.get("vm-a", "R-CPU")
        self.assertEqual(assessment.applied_exceptions, ("WAIVER@OPS-TEAM@1",))

        explained = system.explain_assessment("BASE-AT", "vm-a", "R-CPU")
        revisions = explained["applied_exception_revisions"]
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["exception_id"], "WAIVER@OPS-TEAM")
        self.assertEqual(revisions[0]["revision"], 1)
        # Composite id lookup must resolve the same reference.
        again = system.explain_assessment_id(explained["assessment_id"])
        self.assertEqual(
            again["applied_exception_revisions"][0]["exception_id"], "WAIVER@OPS-TEAM"
        )

    def test_assessment_id_with_colons_in_components_resolves(self):
        system = InspectionSystem(
            resources=[
                Resource(
                    "vm:prod-a",
                    resource_type="vm",
                    tags={"env": "prod"},
                    attributes={"cpu": 95},
                )
            ]
        )
        v1 = system.create_initial([cpu_rule()], created_at=T0)
        run = system.run_full(v1.version_id, run_id="RUN:COLON:1", created_at=T1)
        self.assertEqual(run.get("vm:prod-a", "R-CPU").verdict, "fail")
        composite = "RUN:COLON:1:vm:prod-a:R-CPU"
        explained = system.explain_assessment_id(composite)
        self.assertEqual(explained["assessment_id"], composite)
        self.assertEqual(explained["rule_as_judged"]["params"]["limit"], 80)
        self.assertEqual(explained["assessment"]["resource_id"], "vm:prod-a")


class PersistenceTests(unittest.TestCase):
    def test_json_roundtrip_preserves_versions_runs_and_explanations(self):
        demo = build_demo()
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "state.json"
            demo.system.save_json(path)
            restored = InspectionSystem.load_json(path)

            self.assertEqual(
                [v.version_id for v in restored.versions],
                [v.version_id for v in demo.system.versions],
            )
            self.assertEqual(
                len(restored.exceptions.records), len(demo.system.exceptions.records)
            )
            self.assertIsNotNone(restored.get_run("RUN-BASELINE-V1"))
            explained = restored.explain_assessment("RUN-BASELINE-V1", "vm-prod-a", "R-CPU")
            self.assertEqual(explained["rule_as_judged"]["params"]["limit"], 80)
            # The report payload itself is JSON serializable.
            json.dumps(demo.to_jsonable(), ensure_ascii=False)


class ScenarioMetricsTests(unittest.TestCase):
    def test_end_to_end_scenario_metrics(self):
        demo = build_demo()
        s1 = demo.verification_v1_v2.summary()
        self.assertTrue(demo.verification_v1_v2.passed)
        self.assertEqual(s1["rescan_pair_count"], 5)
        self.assertEqual(s1["rescan_resource_count"], 3)
        self.assertEqual(s1["false_suppression_count"], 0)
        self.assertEqual(s1["mismatch_count"], 0)
        self.assertEqual(demo.preview_v1_v2.counts()["exceptions_invalidated"], 1)
        self.assertEqual(demo.preview_v1_v2.counts()["reviews_needs_rereview"], 3)

        s2 = demo.verification_v2_v3.summary()
        self.assertTrue(demo.verification_v2_v3.passed)
        self.assertEqual(s2["rescan_pair_count"], 0)
        self.assertEqual(s2["rescan_resource_count"], 0)
        self.assertEqual(demo.preview_v2_v3.counts()["reviews_dormant"], 3)


class CliTests(unittest.TestCase):
    def test_json_command_emits_parseable_report(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(["demo", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["verification_v1_v2"]["summary"]["passed"])
        self.assertEqual(
            payload["preview_v1_v2"]["summary"]["rescan_resources"], 3
        )
        self.assertEqual(
            payload["explain_v2_cpu_a"]["rule_as_judged"]["params"]["limit"], 70
        )

    def test_human_command_contains_key_sections(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(["demo"])
        self.assertEqual(rc, 0)
        text = buf.getvalue()
        self.assertIn("预览：v1 → proposal-2", text)
        self.assertIn("核对结论：通过", text)
        self.assertIn("误屏蔽=0", text)
        self.assertIn("重扫资源数=3", text)
        self.assertIn("不可被后续回滚改写", text)

    def test_version_command(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(["version"])
        self.assertEqual(rc, 0)
        self.assertIn("1.0.0", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
