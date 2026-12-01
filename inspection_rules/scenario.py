"""A deterministic end-to-end scenario used by the CLI, README and tests.

Story
-----
* v1 ships four... three rules (owner tags, CPU threshold 80, public exposure)
  and two approved exceptions.
* v2 tightens the CPU threshold to 70 (which invalidates the CPU exception),
  adds a production encryption rule, while leaving exposure unchanged.
* A preview and an incremental-vs-full verification are produced for v1->v2.
* v3 disables the exposure rule (its exception becomes dormant/invalid).
* v4 rolls back to the exact v1 content.  Historical reviews from v1 and v2
  keep their original rule interpretation even though the active version is
  the rollback.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .diff import DiffReport
from .engine import AuditRun, VerificationReport
from .history import InspectionSystem
from .models import Resource, Rule, Selector

T0 = "2026-11-01T09:00:00+00:00"
T1 = "2026-11-01T10:00:00+00:00"
T2 = "2026-11-20T09:00:00+00:00"
T3 = "2026-11-25T09:00:00+00:00"
T4 = "2026-12-01T09:00:00+00:00"


def build_resources() -> list[Resource]:
    return [
        Resource(
            "vm-prod-a",
            resource_type="vm",
            tags={"env": "prod", "owner": "platform"},
            attributes={"cpu_usage": 95, "exposure": "public", "encrypted": False},
        ),
        Resource(
            "vm-prod-b",
            resource_type="vm",
            tags={"env": "prod", "owner": "team-a"},
            attributes={"cpu_usage": 55, "exposure": "private", "encrypted": True},
        ),
        Resource(
            "db-dev-c",
            resource_type="database",
            tags={"env": "dev", "owner": "data"},
            attributes={"cpu_usage": 99, "exposure": "public", "encrypted": True},
        ),
    ]


def v1_rules() -> list[Rule]:
    return [
        Rule.create(
            "R-OWNER",
            "required_tag",
            {"tag": "owner"},
            severity="low",
            description="Every resource must carry an owner tag.",
        ),
        Rule.create(
            "R-CPU",
            "max_value",
            {"attribute": "cpu_usage", "limit": 80},
            severity="medium",
            description="CPU utilization must not exceed 80%.",
        ),
        Rule.create(
            "R-EXPOSURE",
            "forbidden_value",
            {"attribute": "exposure", "value": "public"},
            severity="high",
            description="Resources must not expose a public exposure profile.",
        ),
    ]


def v2_upserts() -> list[Rule]:
    return [
        Rule.create(
            "R-CPU",
            "max_value",
            {"attribute": "cpu_usage", "limit": 70},
            severity="high",
            description="CPU utilization must not exceed 70% after Q4 capacity review.",
        ),
        Rule.create(
            "R-ENCRYPT",
            "required_true",
            {"attribute": "encrypted"},
            selector=Selector.create(resource_types=["vm", "database"], tags={"env": "prod"}),
            severity="high",
            description="Production compute/database resources must have encryption enabled.",
        ),
    ]


@dataclass
class DemoResult:
    system: InspectionSystem
    baseline_run: AuditRun
    preview_v1_v2: DiffReport
    verification_v1_v2: VerificationReport
    v2_version_id: str
    incremental_v2_run_id: str
    preview_v2_v3: DiffReport
    verification_v2_v3: VerificationReport
    v3_version_id: str
    rollback_version: object
    explain_v1_cpu_a: dict[str, Any]
    explain_v2_cpu_a: dict[str, Any]
    full_v4_run: AuditRun

    def to_jsonable(self) -> dict[str, Any]:
        return {
            "versions": [v.to_dict() for v in self.system.versions],
            "preview_v1_v2": self.preview_v1_v2.to_dict(),
            "verification_v1_v2": self.verification_v1_v2.to_dict(),
            "preview_v2_v3": self.preview_v2_v3.to_dict(),
            "verification_v2_v3": self.verification_v2_v3.to_dict(),
            "explain_v1_cpu_a": self.explain_v1_cpu_a,
            "explain_v2_cpu_a": self.explain_v2_cpu_a,
            "full_v4_run": self.full_v4_run.to_dict(),
        }


def build_demo() -> DemoResult:
    system = InspectionSystem(resources=build_resources())

    v1 = system.create_initial(v1_rules(), note="Initial inspection rule set", created_at=T0)

    system.add_exception(
        "R-CPU",
        exception_id="EX-001",
        resource_ids=["vm-prod-a"],
        reason="Approved Q4 peak-load waiver for vm-prod-a",
        created_at=T0,
    )
    system.add_exception(
        "R-EXPOSURE",
        exception_id="EX-002",
        resource_ids=["db-dev-c"],
        reason="Dev database public exposure accepted until migration completes",
        created_at=T0,
    )

    baseline = system.run_full(v1.version_id, run_id="RUN-BASELINE-V1", created_at=T1)

    # Preview the proposed extension before it is committed.
    candidate = system.propose_extend(v2_upserts(), note="CPU threshold 70 + encryption rule")
    preview_v1_v2 = system.preview(candidate, baseline_run_id=baseline.run_id)

    # Commit the same upgrade and cross-check incremental vs full revalidation.
    v2 = system.extend(v2_upserts(), note="CPU threshold tightened; encryption check added", created_at=T2)
    verification_v1_v2 = system.verify(baseline.run_id, v2.version_id, created_at=T2)
    incremental_v2_id = verification_v1_v2.incremental_run.run_id

    # Disable R-EXPOSURE (v3) and preview/verify that lifecycle step too.
    v3 = system.disable_rule("R-EXPOSURE", note="Exposure rule disabled pending new network model", created_at=T3)
    preview_v2_v3 = system.diff_between(
        v2.version_id, v3.version_id, baseline_run_id=incremental_v2_id
    )
    verification_v2_v3 = system.verify(incremental_v2_id, v3.version_id, created_at=T3)

    # Roll back to v1 content (v4 is a new version; history is untouched).
    v4 = system.rollback(v1.version_id, note="Emergency rollback to v1 rule content", created_at=T4)

    explain_v1_cpu_a = system.explain_assessment("RUN-BASELINE-V1", "vm-prod-a", "R-CPU")
    explain_v2_cpu_a = system.explain_assessment(incremental_v2_id, "vm-prod-a", "R-CPU")
    full_v4 = system.run_full(v4.version_id, run_id="RUN-FULL-V4", created_at=T4)

    return DemoResult(
        system=system,
        baseline_run=baseline,
        preview_v1_v2=preview_v1_v2,
        verification_v1_v2=verification_v1_v2,
        v2_version_id=v2.version_id,
        incremental_v2_run_id=incremental_v2_id,
        preview_v2_v3=preview_v2_v3,
        verification_v2_v3=verification_v2_v3,
        v3_version_id=v3.version_id,
        rollback_version=v4,
        explain_v1_cpu_a=explain_v1_cpu_a,
        explain_v2_cpu_a=explain_v2_cpu_a,
        full_v4_run=full_v4,
    )
