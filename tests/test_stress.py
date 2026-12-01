"""Seeded randomized chain test: every planned incremental run must equal the
full re-verification oracle after arbitrary extension/disable/revoke/rollback
sequences."""

import pathlib
import random
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from inspection_rules.engine import verify_incremental
from inspection_rules.history import InspectionSystem
from inspection_rules.models import Resource, Rule, Selector

STEPS = [
    ["threshold"],
    ["scope"],
    ["add_enc"],
    ["disable_exp"],
    ["enable_exp"],
    ["revoke_exc"],
    ["reconfirm_exc"],
    ["rollback"],
    ["threshold", "add_enc"],
    ["disable_exp", "threshold"],
    ["scope", "revoke_exc"],
    ["rollback", "add_enc"],
]


def make_resources(n=12):
    rng = random.Random(7)
    out = []
    for i in range(n):
        out.append(
            Resource(
                f"r{i:02d}",
                resource_type=rng.choice(["vm", "db", "container"]),
                tags={"env": rng.choice(["prod", "dev", "staging"]), "owner": f"team-{i % 4}"},
                attributes={
                    "cpu": rng.randint(10, 120),
                    "exposure": rng.choice(["public", "private", "internal"]),
                    "encrypted": rng.choice([True, False]),
                },
            )
        )
    return out


def cpu_rule(limit, severity="medium", selector=None, enabled=True):
    return Rule.create(
        "R-CPU", "max_value", {"attribute": "cpu", "limit": limit},
        selector=selector or Selector(), severity=severity, enabled=enabled,
    )


class StressChainTests(unittest.TestCase):
    def test_random_upgrade_chains_always_match_full_reference(self):
        rng = random.Random(20261201)
        failures = []
        for case in range(40):
            resources = make_resources()
            system = InspectionSystem(resources=resources)
            v1 = system.create_initial(
                [
                    Rule.create("R-OWNER", "required_tag", {"tag": "owner"}, severity="low"),
                    cpu_rule(80),
                    Rule.create("R-EXP", "forbidden_value", {"attribute": "exposure", "value": "public"},
                                severity="high"),
                ],
                created_at="2026-01-01T00:00:00+00:00",
            )
            system.add_exception(
                "R-CPU", exception_id="EX-CPU", resource_ids=["r00"],
                reason="waiver", created_at="2026-01-01T00:00:00+00:00",
            )
            baseline = system.run_full(v1.version_id, run_id="BASE", created_at="2026-01-02T00:00:00+00:00")
            current = baseline
            versions = [v1]
            for _ in range(rng.randint(1, 5)):
                step = rng.choice(STEPS)
                for kind in step:
                    day = len(versions) + 1
                    ts = f"2026-02-{day:02d}T00:00:00+00:00"
                    try:
                        if kind == "threshold":
                            version = system.extend(
                                [cpu_rule(rng.choice([60, 70, 90, 100]), rng.choice(["low", "medium", "high"]))],
                                created_at=ts,
                            )
                        elif kind == "scope":
                            sel = Selector.create(tags={"env": rng.choice(["prod", "dev", "staging"])})
                            version = system.extend([cpu_rule(80, selector=sel)], created_at=ts)
                        elif kind == "add_enc":
                            sel = Selector.create(resource_types=["vm", "db"]) if rng.random() < 0.5 else Selector()
                            version = system.extend(
                                [Rule.create("R-ENC", "required_true", {"attribute": "encrypted"},
                                             selector=sel, severity="high")],
                                created_at=ts,
                            )
                        elif kind == "disable_exp":
                            if not system.active_version.rule("R-EXP").enabled:
                                continue
                            version = system.disable_rule("R-EXP", created_at=ts)
                        elif kind == "enable_exp":
                            if system.active_version.rule("R-EXP").enabled:
                                continue
                            version = system.enable_rule("R-EXP", created_at=ts)
                        elif kind == "revoke_exc":
                            latest = system.exceptions.latest("EX-CPU")
                            if latest and latest.status == "revoked":
                                continue
                            system.revoke_exception("EX-CPU", version_id=versions[-1].version_id, created_at=ts)
                            version = system.extend([], note="revoke checkpoint", created_at=ts)
                        elif kind == "reconfirm_exc":
                            latest = system.exceptions.latest("EX-CPU")
                            if latest is None or latest.status == "revoked":
                                continue
                            system.reconfirm_exception("EX-CPU", version_id=versions[-1].version_id, created_at=ts)
                            version = system.extend([], note="reconfirm checkpoint", created_at=ts)
                        else:  # rollback
                            target = rng.choice(versions)
                            version = system.rollback(target.version_id, created_at=f"2026-03-{day:02d}T00:00:00+00:00")
                    except ValueError:
                        continue
                    versions.append(version)
                    report = verify_incremental(
                        system.get_version(current.version_id), version, resources,
                        system.exceptions, current,
                        full_run_id=f"F-{case}-{len(versions)}",
                        incremental_run_id=f"I-{case}-{len(versions)}",
                    )
                    if not report.passed:
                        failures.append((case, kind, version.version_id, [m.to_dict() for m in report.mismatches]))
                    current = report.incremental_run
        self.assertEqual(failures, [], msg=failures[:3])


if __name__ == "__main__":
    unittest.main()
