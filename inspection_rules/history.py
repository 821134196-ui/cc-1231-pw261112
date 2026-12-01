"""High-level facade tying versions, resources, exceptions and audit runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from .diff import DiffReport, diff_versions
from .engine import (
    AuditRun,
    VerificationReport,
    apply_incremental,
    build_incremental_plan,
    compare_runs,
    evaluate_full,
    verify_incremental,
)
from .exceptions import ExceptionRegistry
from .models import (
    ExceptionRecord,
    Resource,
    Rule,
    RuleSetVersion,
    utc_now_iso,
)


class UnknownVersion(KeyError):
    pass


class UnknownRun(KeyError):
    pass


class InspectionSystem:
    """Append-only rule history with immutable historical judgments."""

    def __init__(
        self,
        *,
        resources: Sequence[Resource | Mapping[str, Any]] | None = None,
        exceptions: ExceptionRegistry | Sequence[ExceptionRecord] | Mapping[str, Any] | None = None,
    ) -> None:
        self._versions: list[RuleSetVersion] = []
        if exceptions is None:
            self._exceptions = ExceptionRegistry()
        elif isinstance(exceptions, ExceptionRegistry):
            self._exceptions = exceptions
        elif isinstance(exceptions, Mapping):
            self._exceptions = ExceptionRegistry.from_dict(exceptions)
        else:
            self._exceptions = ExceptionRegistry(exceptions)
        self._resources: dict[str, Resource] = {}
        if resources:
            self.register_resources(resources)
        self._runs: dict[str, AuditRun] = {}
        self._run_seq = 0

    # ------------------------------------------------------------------ views
    @property
    def versions(self) -> tuple[RuleSetVersion, ...]:
        return tuple(self._versions)

    @property
    def active_version(self) -> RuleSetVersion:
        if not self._versions:
            raise UnknownVersion("no rule versions have been created")
        return self._versions[-1]

    @property
    def exceptions(self) -> ExceptionRegistry:
        return self._exceptions

    @property
    def resources(self) -> tuple[Resource, ...]:
        return tuple(sorted(self._resources.values(), key=lambda r: r.resource_id))

    def get_version(self, version_id: str) -> RuleSetVersion:
        for version in self._versions:
            if version.version_id == version_id:
                return version
        raise UnknownVersion(version_id)

    def get_run(self, run_id: str) -> AuditRun:
        try:
            return self._runs[run_id]
        except KeyError as exc:
            raise UnknownRun(run_id) from exc

    def latest_run(self, version_id: str | None = None, *, mode: str | None = None) -> AuditRun | None:
        candidates = list(self._runs.values())
        if version_id is not None:
            candidates = [r for r in candidates if r.version_id == version_id]
        if mode is not None:
            candidates = [r for r in candidates if r.mode == mode]
        if not candidates:
            return None
        return max(candidates, key=lambda r: r.created_at)

    def register_resources(
        self, resources: Sequence[Resource | Mapping[str, Any]], *, replace: bool = False
    ) -> None:
        if replace:
            self._resources.clear()
        for item in resources:
            resource = item if isinstance(item, Resource) else Resource.from_dict(item)
            self._resources[resource.resource_id] = resource

    def resource(self, resource_id: str) -> Resource:
        return self._resources[resource_id]

    # ------------------------------------------------------- version lifecycle
    def _next_seq(self) -> int:
        return len(self._versions) + 1

    def _commit(
        self,
        rules: Sequence[Rule],
        operation: str,
        *,
        parent_id: str | None,
        source_version_id: str | None = None,
        note: str = "",
        created_at: str | None = None,
        version_id: str | None = None,
    ) -> RuleSetVersion:
        seq = self._next_seq()
        version = RuleSetVersion(
            version_id=version_id or f"v{seq}",
            seq=seq,
            parent_id=parent_id,
            operation=operation,
            source_version_id=source_version_id,
            created_at=created_at or utc_now_iso(),
            note=note,
            rules=tuple(rules),
        )
        self._versions.append(version)
        return version

    @staticmethod
    def _coerce_rule(rule: Rule | Mapping[str, Any]) -> Rule:
        return rule if isinstance(rule, Rule) else Rule.from_dict(rule)

    def create_initial(
        self,
        rules: Sequence[Rule | Mapping[str, Any]],
        *,
        note: str = "initial rule set",
        created_at: str | None = None,
    ) -> RuleSetVersion:
        if self._versions:
            raise RuntimeError("initial version already exists; use extend/disable/rollback")
        return self._commit(
            [self._coerce_rule(r) for r in rules],
            "initial",
            parent_id=None,
            note=note,
            created_at=created_at,
        )

    def extend(
        self,
        upserts: Sequence[Rule | Mapping[str, Any]],
        *,
        note: str = "rule extension/upgrade",
        created_at: str | None = None,
        base_version_id: str | None = None,
    ) -> RuleSetVersion:
        """Add new rules and/or replace existing rule definitions.

        Rules not mentioned in ``upserts`` are copied unchanged from the base
        version.  Replacing a rule creates a new immutable snapshot version.
        """
        base = self.get_version(base_version_id) if base_version_id else self.active_version
        merged = {r.rule_id: r for r in base.rules}
        for item in upserts:
            rule = self._coerce_rule(item)
            merged[rule.rule_id] = rule
        return self._commit(
            tuple(merged.values()),
            "extend",
            parent_id=base.version_id,
            note=note,
            created_at=created_at,
        )

    def disable_rule(
        self, rule_id: str, *, note: str = "rule disabled", created_at: str | None = None
    ) -> RuleSetVersion:
        base = self.active_version
        rule = base.rule(rule_id)
        if rule is None:
            raise KeyError(f"rule {rule_id} not found in {base.version_id}")
        if not rule.enabled:
            raise ValueError(f"rule {rule_id} is already disabled in {base.version_id}")
        updated = Rule.create(
            rule_id=rule.rule_id,
            kind=rule.kind,
            params=rule.params,
            selector=rule.selector,
            severity=rule.severity,
            enabled=False,
            description=rule.description,
        )
        return self._commit(
            [updated if r.rule_id == rule_id else r for r in base.rules],
            "disable",
            parent_id=base.version_id,
            note=note,
            created_at=created_at,
        )

    def enable_rule(
        self, rule_id: str, *, note: str = "rule enabled", created_at: str | None = None
    ) -> RuleSetVersion:
        base = self.active_version
        rule = base.rule(rule_id)
        if rule is None:
            raise KeyError(f"rule {rule_id} not found in {base.version_id}")
        if rule.enabled:
            raise ValueError(f"rule {rule_id} is already enabled in {base.version_id}")
        updated = Rule.create(
            rule_id=rule.rule_id,
            kind=rule.kind,
            params=rule.params,
            selector=rule.selector,
            severity=rule.severity,
            enabled=True,
            description=rule.description,
        )
        return self._commit(
            [updated if r.rule_id == rule_id else r for r in base.rules],
            "enable",
            parent_id=base.version_id,
            note=note,
            created_at=created_at,
        )

    def rollback(
        self,
        version_id: str,
        *,
        note: str | None = None,
        created_at: str | None = None,
    ) -> RuleSetVersion:
        """Create a new active version with the exact content of ``version_id``.

        The rolled-back-to version remains in history and all judgments made
        under later versions keep their original pinned interpretation.
        """
        target = self.get_version(version_id)
        base = self.active_version
        return self._commit(
            target.rules,
            "rollback",
            parent_id=base.version_id,
            source_version_id=target.version_id,
            note=note or f"rollback to {target.version_id}",
            created_at=created_at,
        )

    # ------------------------------------------------------------- previews
    def propose_extend(
        self,
        upserts: Sequence[Rule | Mapping[str, Any]],
        *,
        note: str = "proposed extension",
        base_version_id: str | None = None,
    ) -> RuleSetVersion:
        """Build an uncommitted candidate version for a preview."""
        base = self.get_version(base_version_id) if base_version_id else self.active_version
        merged = {r.rule_id: r for r in base.rules}
        for item in upserts:
            rule = self._coerce_rule(item)
            merged[rule.rule_id] = rule
        seq = base.seq + 1
        return RuleSetVersion(
            version_id=f"proposal-{seq}",
            seq=seq,
            parent_id=base.version_id,
            operation="proposal",
            source_version_id=None,
            created_at=utc_now_iso(),
            note=note,
            rules=tuple(merged.values()),
        )

    def propose_disable(self, rule_id: str, *, base_version_id: str | None = None) -> RuleSetVersion:
        base = self.get_version(base_version_id) if base_version_id else self.active_version
        rule = base.rule(rule_id)
        if rule is None:
            raise KeyError(rule_id)
        updated = Rule.create(
            rule_id=rule.rule_id,
            kind=rule.kind,
            params=rule.params,
            selector=rule.selector,
            severity=rule.severity,
            enabled=False,
            description=rule.description,
        )
        return RuleSetVersion(
            version_id=f"proposal-{base.seq + 1}",
            seq=base.seq + 1,
            parent_id=base.version_id,
            operation="proposal",
            source_version_id=None,
            created_at=utc_now_iso(),
            note=f"proposed disable {rule_id}",
            rules=tuple(updated if r.rule_id == rule_id else r for r in base.rules),
        )

    def preview(
        self,
        candidate: RuleSetVersion,
        *,
        from_version_id: str | None = None,
        baseline_run_id: str | None = None,
        as_of: str | None = None,
    ) -> DiffReport:
        old = self.get_version(from_version_id) if from_version_id else self.active_version
        baseline: AuditRun | None
        if baseline_run_id is not None:
            baseline = self.get_run(baseline_run_id)
        else:
            baseline = self.latest_run(old.version_id, mode="full") or self.latest_run(
                old.version_id
            )
        return diff_versions(
            old,
            candidate,
            self.resources,
            self._exceptions,
            baseline,
            as_of=as_of,
        )

    def diff_between(
        self,
        from_version_id: str,
        to_version_id: str,
        *,
        baseline_run_id: str | None = None,
        as_of: str | None = None,
    ) -> DiffReport:
        old = self.get_version(from_version_id)
        new = self.get_version(to_version_id)
        baseline = self.get_run(baseline_run_id) if baseline_run_id else None
        return diff_versions(old, new, self.resources, self._exceptions, baseline, as_of=as_of)

    # --------------------------------------------------------------- runs
    def record_run(self, run: AuditRun) -> AuditRun:
        if run.run_id in self._runs:
            raise ValueError(f"run {run.run_id} already recorded")
        self._runs[run.run_id] = run
        return run

    def run_full(
        self,
        version_id: str | None = None,
        *,
        run_id: str | None = None,
        created_at: str | None = None,
        as_of: str | None = None,
    ) -> AuditRun:
        version = self.get_version(version_id) if version_id else self.active_version
        self._run_seq += 1
        run = evaluate_full(
            version,
            self.resources,
            self._exceptions,
            run_id=run_id or f"RUN-{self._run_seq:04d}-full-{version.version_id}",
            created_at=created_at,
            as_of=as_of,
        )
        self._runs[run.run_id] = run
        return run

    def run_incremental(
        self,
        baseline_run_id: str,
        new_version_id: str | None = None,
        *,
        run_id: str | None = None,
        created_at: str | None = None,
        as_of: str | None = None,
    ) -> AuditRun:
        baseline = self.get_run(baseline_run_id)
        new_version = self.get_version(new_version_id) if new_version_id else self.active_version
        old_version = self.get_version(baseline.version_id)
        plan = build_incremental_plan(
            old_version, new_version, self.resources, self._exceptions, baseline, as_of=as_of
        )
        self._run_seq += 1
        run = apply_incremental(
            plan,
            old_version,
            new_version,
            self.resources,
            self._exceptions,
            baseline,
            run_id=run_id or f"RUN-{self._run_seq:04d}-inc-{new_version.version_id}",
            created_at=created_at,
            as_of=as_of,
        )
        self._runs[run.run_id] = run
        return run

    def verify(
        self,
        baseline_run_id: str,
        new_version_id: str | None = None,
        *,
        created_at: str | None = None,
        as_of: str | None = None,
    ) -> VerificationReport:
        """Full re-verification as oracle for an incremental upgrade."""
        baseline = self.get_run(baseline_run_id)
        new_version = self.get_version(new_version_id) if new_version_id else self.active_version
        old_version = self.get_version(baseline.version_id)
        self._run_seq += 1
        full_id = f"RUN-{self._run_seq:04d}-reference-full-{new_version.version_id}"
        self._run_seq += 1
        inc_id = f"RUN-{self._run_seq:04d}-reference-inc-{new_version.version_id}"
        report = verify_incremental(
            old_version,
            new_version,
            self.resources,
            self._exceptions,
            baseline,
            full_run_id=full_id,
            incremental_run_id=inc_id,
            created_at=created_at,
            as_of=as_of,
        )
        self._runs[report.full_run.run_id] = report.full_run
        self._runs[report.incremental_run.run_id] = report.incremental_run
        return report

    def compare(self, full_run_id: str, incremental_run_id: str, baseline_run_id: str | None = None):
        full = self.get_run(full_run_id)
        inc = self.get_run(incremental_run_id)
        baseline = self.get_run(baseline_run_id) if baseline_run_id else None
        plan = None
        if baseline is not None:
            old = self.get_version(baseline.version_id)
            new = self.get_version(full.version_id)
            plan = build_incremental_plan(old, new, self.resources, self._exceptions, baseline)
        return compare_runs(full, inc, baseline, plan)

    # ----------------------------------------------------------- exceptions
    def add_exception(
        self,
        rule_id: str,
        *,
        reason: str,
        selector: Mapping[str, Any] | None = None,
        resource_ids: Sequence[str] | None = None,
        exception_id: str | None = None,
        expires_at: str | None = None,
        version_id: str | None = None,
        created_at: str | None = None,
    ) -> ExceptionRecord:
        version = self.get_version(version_id) if version_id else self.active_version
        rule = version.rule(rule_id)
        if rule is None:
            raise KeyError(f"rule {rule_id} not found in {version.version_id}")
        return self._exceptions.add(
            rule,
            version,
            selector=selector,
            resource_ids=resource_ids,
            reason=reason,
            exception_id=exception_id,
            expires_at=expires_at,
            created_at=created_at,
        )

    def reconfirm_exception(
        self,
        exception_id: str,
        *,
        version_id: str | None = None,
        reason: str | None = None,
        expires_at: str | None = None,
        created_at: str | None = None,
    ) -> ExceptionRecord:
        version = self.get_version(version_id) if version_id else self.active_version
        current = self._exceptions.latest(exception_id)
        if current is None:
            raise KeyError(exception_id)
        rule = version.rule(current.rule_id)
        if rule is None:
            raise KeyError(f"rule {current.rule_id} no longer exists in {version.version_id}")
        return self._exceptions.reconfirm(
            exception_id, rule, version, reason=reason, expires_at=expires_at, created_at=created_at
        )

    def revoke_exception(
        self,
        exception_id: str,
        *,
        version_id: str | None = None,
        reason: str = "revoked",
        created_at: str | None = None,
    ) -> ExceptionRecord:
        version = self.get_version(version_id) if version_id else self.active_version
        return self._exceptions.revoke(exception_id, version, reason=reason, created_at=created_at)

    # --------------------------------------------------------- historical
    def explain_assessment(self, run_id: str, resource_id: str, rule_id: str) -> dict[str, Any]:
        """Explain one historical review using the rule version it was judged by.

        Later extensions, disables or rollbacks never change this explanation:
        the returned rule snapshot comes from the immutable pinned version.
        """
        run = self.get_run(run_id)
        assessment = run.get(resource_id, rule_id)
        if assessment is None:
            raise KeyError(f"assessment {run_id}:{resource_id}:{rule_id} not found")
        pinned = self.get_version(assessment.rule_version_id)
        rule = pinned.rule(rule_id)
        if rule is None:
            raise KeyError(
                f"rule {rule_id} absent from pinned version {pinned.version_id}; "
                "history must retain every version"
            )
        current = self.active_version.rule(rule_id)
        applied_records: list[dict[str, Any]] = []
        for ref in assessment.applied_exceptions:
            # Refs are ``<exception_id>@<revision>``; exception ids may contain
            # '@', so split on the *last* '@' (the revision suffix).
            exc_id, _, rev_text = ref.rpartition("@")
            try:
                revision = int(rev_text)
            except ValueError as exc:
                raise ValueError(f"malformed exception reference {ref!r}") from exc
            match = next(
                (r for r in self._exceptions.history(exc_id) if r.revision == revision),
                None,
            )
            if match is not None:
                applied_records.append(match.to_dict())
        interpretation = (
            f"This review was judged under rule set {pinned.version_id} "
            f"({pinned.operation}"
            + (f", rolled back from {pinned.source_version_id}" if pinned.source_version_id else "")
            + "). The explanation below is that pinned definition and is not "
            "rewritten by later upgrades or rollbacks."
        )
        return {
            "assessment": assessment.to_dict(),
            "assessment_id": f"{run.run_id}:{resource_id}:{rule_id}",
            "run": run.to_dict(),
            "pinned_version": pinned.to_dict(),
            "rule_as_judged": rule.to_dict(),
            "applied_exception_revisions": applied_records,
            "active_version_id": self.active_version.version_id,
            "current_rule": current.to_dict() if current is not None else None,
            "rule_definition_changed_since_judgment": (
                current is None or current.definition_fingerprint() != rule.definition_fingerprint()
            ),
            "interpretation": interpretation,
        }

    def explain_assessment_id(self, assessment_id: str) -> dict[str, Any]:
        """Explain by composite ``<run_id>:<resource_id>:<rule_id>``.

        ID components are allowed to contain ``':'``, so first resolve the
        exact composite against recorded runs; only fall back to a positional
        split when no stored composite matches.
        """
        for run in self._runs.values():
            for assessment in run.assessments:
                composite = f"{run.run_id}:{assessment.resource_id}:{assessment.rule_id}"
                if composite == assessment_id:
                    return self.explain_assessment(
                        run.run_id, assessment.resource_id, assessment.rule_id
                    )
        run_id, resource_id, rule_id = assessment_id.split(":", 2)
        return self.explain_assessment(run_id, resource_id, rule_id)

    # ----------------------------------------------------------- persistence
    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "inspection-rules-system/1",
            "run_seq": self._run_seq,
            "versions": [v.to_dict() for v in self._versions],
            "exceptions": self._exceptions.to_dict(),
            "resources": [r.to_dict() for r in self.resources],
            "runs": [r.to_dict() for r in self._runs.values()],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "InspectionSystem":
        system = cls(resources=data.get("resources", []), exceptions=data.get("exceptions"))
        system._versions = [RuleSetVersion.from_dict(v) for v in data.get("versions", [])]
        system._runs = {r["run_id"]: AuditRun.from_dict(r) for r in data.get("runs", [])}
        system._run_seq = int(data.get("run_seq", len(system._runs)))
        return system

    def save_json(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
        return path

    @classmethod
    def load_json(cls, path: str | Path) -> "InspectionSystem":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)
