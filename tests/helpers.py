"""Shared builders for the unittest suite (stdlib unittest only)."""

from __future__ import annotations

from inspection_rules.history import InspectionSystem
from inspection_rules.models import Resource, Rule, Selector

T0 = "2026-11-01T09:00:00+00:00"
T1 = "2026-11-01T10:00:00+00:00"
T2 = "2026-11-20T09:00:00+00:00"


def resources() -> list[Resource]:
    return [
        Resource(
            "vm-a",
            resource_type="vm",
            tags={"env": "prod", "owner": "platform"},
            attributes={"cpu": 95, "exposure": "public", "encrypted": False},
        ),
        Resource(
            "vm-b",
            resource_type="vm",
            tags={"env": "prod", "owner": "team-a"},
            attributes={"cpu": 55, "exposure": "private", "encrypted": True},
        ),
        Resource(
            "db-c",
            resource_type="database",
            tags={"env": "dev", "owner": "data"},
            attributes={"cpu": 99, "exposure": "public", "encrypted": True},
        ),
    ]


def cpu_rule(limit: int = 80, severity: str = "medium", enabled: bool = True) -> Rule:
    return Rule.create(
        "R-CPU",
        "max_value",
        {"attribute": "cpu", "limit": limit},
        severity=severity,
        enabled=enabled,
        description=f"cpu <= {limit}",
    )


def owner_rule() -> Rule:
    return Rule.create("R-OWNER", "required_tag", {"tag": "owner"}, severity="low")


def exposure_rule(enabled: bool = True) -> Rule:
    return Rule.create(
        "R-EXPOSURE",
        "forbidden_value",
        {"attribute": "exposure", "value": "public"},
        severity="high",
        enabled=enabled,
    )


def encrypt_rule() -> Rule:
    return Rule.create(
        "R-ENCRYPT",
        "required_true",
        {"attribute": "encrypted"},
        selector=Selector.create(resource_types=["vm", "database"], tags={"env": "prod"}),
        severity="high",
    )


def build_base_system(*, with_exceptions: bool = True) -> tuple[InspectionSystem, object, object]:
    """Create v1 + baseline run; return (system, v1, baseline_run)."""
    system = InspectionSystem(resources=resources())
    v1 = system.create_initial([owner_rule(), cpu_rule(), exposure_rule()], created_at=T0)
    if with_exceptions:
        system.add_exception(
            "R-CPU",
            exception_id="EX-1",
            resource_ids=["vm-a"],
            reason="cpu waiver",
            created_at=T0,
        )
        system.add_exception(
            "R-EXPOSURE",
            exception_id="EX-2",
            resource_ids=["db-c"],
            reason="dev exposure waiver",
            created_at=T0,
        )
    baseline = system.run_full(v1.version_id, run_id="BASE-V1", created_at=T1)
    return system, v1, baseline
