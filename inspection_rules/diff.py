"""Rule diff and affected-resource / historical-review calculator.

The output answers the upgrade-preview questions directly:

* ``rule_deltas``            -- added / removed / modified / disabled / enabled
                                rules and which fields changed.
* ``exception_deltas``       -- which old waivers stay valid and which become
                                invalid (rule removed, disabled, semantic
                                change, revoked or expired).
* ``historical_reviews``     -- past assessments that must be re-reviewed and
                                why, pinned to the run's original version.
* ``affected_resources``     -- every resource touched by the upgrade with the
                                exact reasons (rule scope, waiver loss, ...).
* ``plan``                   -- the exact incremental rescan set shared with
                                the executor and the full-reference check.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from .engine import (
    IncrementalPlan,
    build_incremental_plan,
)
from .exceptions import ExceptionRegistry, exception_valid_in_version
from .models import (
    AuditRun,
    ExceptionRecord,
    Resource,
    Rule,
    RuleSetVersion,
    utc_now_iso,
)

# Rule delta statuses.
ADDED = "added"
REMOVED = "removed"
DISABLED = "disabled"
ENABLED = "enabled"
MODIFIED = "modified"
SEVERITY_CHANGED = "severity_changed"
UNCHANGED = "unchanged"

# Exception delta statuses.
EXC_STILL_VALID = "still_valid"
EXC_INVALIDATED = "invalidated"
EXC_NEWLY_VALID = "newly_valid"
EXC_STILL_INVALID = "still_invalid"
EXC_REVOKED = "revoked"

# Historical review statuses.
REVIEW_UNCHANGED = "unchanged"
REVIEW_NEEDS = "needs_rereview"
REVIEW_DORMANT = "dormant"
REVIEW_OBSOLETE = "obsolete"


@dataclass(frozen=True)
class RuleDelta:
    rule_id: str
    status: str
    old: Rule | None
    new: Rule | None
    changed_fields: tuple[str, ...]
    semantic_changed: bool
    severity_changed: bool
    enabled_changed: bool
    rescan_required: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "status": self.status,
            "changed_fields": list(self.changed_fields),
            "semantic_changed": self.semantic_changed,
            "severity_changed": self.severity_changed,
            "enabled_changed": self.enabled_changed,
            "rescan_required": self.rescan_required,
            "old": self.old.to_dict() if self.old else None,
            "new": self.new.to_dict() if self.new else None,
        }


@dataclass(frozen=True)
class ExceptionDelta:
    exception_id: str
    revision_before: int | None
    revision_after: int | None
    rule_id: str
    status: str
    valid_before: bool
    valid_after: bool
    invalid_reason: str | None
    reason: str
    matched_resources_before: int
    matched_resources_after: int
    affected_resource_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "exception_id": self.exception_id,
            "revision_before": self.revision_before,
            "revision_after": self.revision_after,
            "rule_id": self.rule_id,
            "status": self.status,
            "valid_before": self.valid_before,
            "valid_after": self.valid_after,
            "invalid_reason": self.invalid_reason,
            "reason": self.reason,
            "matched_resources_before": self.matched_resources_before,
            "matched_resources_after": self.matched_resources_after,
            "affected_resource_ids": list(self.affected_resource_ids),
        }


@dataclass(frozen=True)
class HistoricalReviewItem:
    resource_id: str
    rule_id: str
    assessment_id: str
    pinned_version_id: str
    run_id: str
    previous_verdict: str
    previous_raw_verdict: str
    previous_severity: str
    status: str
    reasons: tuple[str, ...]
    rescan_required: bool
    current_severity: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "rule_id": self.rule_id,
            "assessment_id": self.assessment_id,
            "run_id": self.run_id,
            "pinned_version_id": self.pinned_version_id,
            "previous_verdict": self.previous_verdict,
            "previous_raw_verdict": self.previous_raw_verdict,
            "previous_severity": self.previous_severity,
            "status": self.status,
            "reasons": list(self.reasons),
            "rescan_required": self.rescan_required,
            "current_severity": self.current_severity,
        }


@dataclass(frozen=True)
class AffectedResource:
    resource_id: str
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"resource_id": self.resource_id, "reasons": list(self.reasons)}


@dataclass(frozen=True)
class DiffReport:
    from_version_id: str
    to_version_id: str
    generated_at: str
    rule_deltas: tuple[RuleDelta, ...]
    exception_deltas: tuple[ExceptionDelta, ...]
    historical_reviews: tuple[HistoricalReviewItem, ...]
    affected_resources: tuple[AffectedResource, ...]
    plan: IncrementalPlan

    # -- convenience views -------------------------------------------------
    @property
    def added_rules(self) -> tuple[RuleDelta, ...]:
        return tuple(d for d in self.rule_deltas if d.status == ADDED)

    @property
    def removed_rules(self) -> tuple[RuleDelta, ...]:
        return tuple(d for d in self.rule_deltas if d.status == REMOVED)

    @property
    def modified_rules(self) -> tuple[RuleDelta, ...]:
        return tuple(
            d
            for d in self.rule_deltas
            if d.status in (MODIFIED, SEVERITY_CHANGED, DISABLED, ENABLED)
        )

    @property
    def invalidated_exceptions(self) -> tuple[ExceptionDelta, ...]:
        return tuple(e for e in self.exception_deltas if e.status == EXC_INVALIDATED)

    @property
    def reviews_needing_rereview(self) -> tuple[HistoricalReviewItem, ...]:
        return tuple(h for h in self.historical_reviews if h.status == REVIEW_NEEDS)

    @property
    def rescan_resource_count(self) -> int:
        return len(self.plan.rescan_resources)

    @property
    def rescan_pair_count(self) -> int:
        return len(self.plan.rescan_pairs)

    def counts(self) -> dict[str, int]:
        review_counts: dict[str, int] = {}
        for item in self.historical_reviews:
            review_counts[item.status] = review_counts.get(item.status, 0) + 1
        exc_counts: dict[str, int] = {}
        for item in self.exception_deltas:
            exc_counts[item.status] = exc_counts.get(item.status, 0) + 1
        rule_counts: dict[str, int] = {}
        for item in self.rule_deltas:
            rule_counts[item.status] = rule_counts.get(item.status, 0) + 1
        return {
            "rules_total_delta": len(self.rule_deltas),
            "rules_added": len(self.added_rules),
            "rules_removed": len(self.removed_rules),
            "rules_disabled": sum(1 for d in self.rule_deltas if d.status == DISABLED),
            "rules_enabled": sum(1 for d in self.rule_deltas if d.status == ENABLED),
            "rules_modified_semantically": sum(
                1
                for d in self.rule_deltas
                if d.semantic_changed and d.old is not None and d.new is not None
            ),
            "rules_severity_changed": sum(1 for d in self.rule_deltas if d.severity_changed),
            "rules_severity_only": sum(1 for d in self.rule_deltas if d.status == SEVERITY_CHANGED),
            "exceptions_total": len(self.exception_deltas),
            "exceptions_invalidated": len(self.invalidated_exceptions),
            "exceptions_still_valid": exc_counts.get(EXC_STILL_VALID, 0),
            "exceptions_still_invalid": exc_counts.get(EXC_STILL_INVALID, 0),
            "exceptions_newly_valid": exc_counts.get(EXC_NEWLY_VALID, 0),
            "exceptions_revoked": exc_counts.get(EXC_REVOKED, 0),
            "historical_reviews_total": len(self.historical_reviews),
            "reviews_needs_rereview": len(self.reviews_needing_rereview),
            "reviews_dormant": review_counts.get(REVIEW_DORMANT, 0),
            "reviews_obsolete": review_counts.get(REVIEW_OBSOLETE, 0),
            "reviews_unchanged": review_counts.get(REVIEW_UNCHANGED, 0),
            "affected_resources": len(self.affected_resources),
            "rescan_pairs": self.rescan_pair_count,
            "rescan_resources": self.rescan_resource_count,
        }

    def summary(self) -> dict[str, Any]:
        return {
            "from_version_id": self.from_version_id,
            "to_version_id": self.to_version_id,
            "generated_at": self.generated_at,
            **self.counts(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "rule_deltas": [d.to_dict() for d in self.rule_deltas],
            "exception_deltas": [e.to_dict() for e in self.exception_deltas],
            "historical_reviews": [h.to_dict() for h in self.historical_reviews],
            "affected_resources": [a.to_dict() for a in self.affected_resources],
            "plan": self.plan.to_dict(),
        }


# ---------------------------------------------------------------------------
# Diff construction
# ---------------------------------------------------------------------------


def diff_rule_versions(old: RuleSetVersion, new: RuleSetVersion) -> tuple[RuleDelta, ...]:
    deltas: list[RuleDelta] = []
    for rule_id in sorted(set(old.rules_by_id) | set(new.rules_by_id)):
        old_rule = old.rule(rule_id)
        new_rule = new.rule(rule_id)
        if old_rule is None:
            deltas.append(
                RuleDelta(
                    rule_id=rule_id,
                    status=ADDED,
                    old=None,
                    new=new_rule,
                    changed_fields=("rule",),
                    semantic_changed=True,
                    severity_changed=bool(new_rule and new_rule.severity != old_rule.severity if old_rule else False),
                    enabled_changed=True,
                    rescan_required=bool(new_rule and new_rule.enabled),
                )
            )
            continue
        if new_rule is None:
            deltas.append(
                RuleDelta(
                    rule_id=rule_id,
                    status=REMOVED,
                    old=old_rule,
                    new=None,
                    changed_fields=("rule",),
                    semantic_changed=True,
                    severity_changed=False,
                    enabled_changed=True,
                    rescan_required=False,
                )
            )
            continue

        changed: list[str] = []
        if old_rule.kind != new_rule.kind:
            changed.append("kind")
        if old_rule.params != new_rule.params:
            changed.append("params")
        if old_rule.selector.to_dict() != new_rule.selector.to_dict():
            changed.append("selector")
        if old_rule.severity != new_rule.severity:
            changed.append("severity")
        if old_rule.enabled != new_rule.enabled:
            changed.append("enabled")
        if old_rule.description != new_rule.description:
            changed.append("description")

        semantic_changed = any(f in changed for f in ("kind", "params", "selector"))
        severity_changed = "severity" in changed
        enabled_changed = "enabled" in changed

        if not changed:
            status = UNCHANGED
        elif enabled_changed and old_rule.enabled and not new_rule.enabled:
            status = DISABLED
        elif enabled_changed and not old_rule.enabled and new_rule.enabled:
            status = ENABLED
        elif semantic_changed:
            status = MODIFIED
        elif severity_changed:
            status = SEVERITY_CHANGED
        else:
            status = MODIFIED

        rescan_required = bool(
            new_rule.enabled
            and (
                old_rule.enabled is False
                or semantic_changed
            )
        )
        deltas.append(
            RuleDelta(
                rule_id=rule_id,
                status=status,
                old=old_rule,
                new=new_rule,
                changed_fields=tuple(changed),
                semantic_changed=semantic_changed,
                severity_changed=severity_changed,
                enabled_changed=enabled_changed,
                rescan_required=rescan_required,
            )
        )
    return tuple(deltas)


def _exception_delta(
    exc_id: str,
    old_record: ExceptionRecord | None,
    new_record: ExceptionRecord | None,
    old_version: RuleSetVersion,
    new_version: RuleSetVersion,
    resources: Sequence[Resource],
    as_of: str | None,
) -> ExceptionDelta:
    record_for_status = new_record or old_record  # type: ignore[assignment]
    assert record_for_status is not None

    def validity(record: ExceptionRecord | None, version: RuleSetVersion):
        if record is None:
            return False, "missing"
        return exception_valid_in_version(record, version, as_of=as_of)

    valid_before, reason_before = validity(old_record, old_version)
    valid_after, reason_after = validity(new_record, new_version)

    if new_record is not None and new_record.status == "revoked":
        status = EXC_REVOKED
        invalid_reason = "revoked"
    elif valid_before and not valid_after:
        status = EXC_INVALIDATED
        invalid_reason = reason_after
    elif not valid_before and valid_after:
        status = EXC_NEWLY_VALID
        invalid_reason = None
    elif valid_before and valid_after:
        status = EXC_STILL_VALID
        invalid_reason = None
    else:
        status = EXC_STILL_INVALID
        invalid_reason = reason_after or reason_before

    def matched(
        record: ExceptionRecord | None, version: RuleSetVersion, valid: bool
    ) -> tuple[int, tuple[str, ...]]:
        if record is None or not valid:
            return 0, ()
        rule = version.rule(record.rule_id)
        ids: list[str] = []
        for resource in resources:
            if rule is not None and rule.enabled and rule.selector.matches(resource) and record.scope_matches(resource):
                ids.append(resource.resource_id)
        return len(ids), tuple(sorted(ids))

    before_count, before_ids = matched(old_record, old_version, valid_before)
    after_count, after_ids = matched(new_record, new_version, valid_after)

    # Resources whose waiver footprint changed are the union of before/after
    # matches; for an invalidated waiver the after set is usually empty.
    affected_ids = tuple(sorted(set(before_ids) | set(after_ids)))
    reason_text = (new_record or old_record).reason  # type: ignore[union-attr]
    return ExceptionDelta(
        exception_id=exc_id,
        revision_before=old_record.revision if old_record else None,
        revision_after=new_record.revision if new_record else None,
        rule_id=record_for_status.rule_id,
        status=status,
        valid_before=valid_before,
        valid_after=valid_after,
        invalid_reason=invalid_reason,
        reason=reason_text,
        matched_resources_before=before_count,
        matched_resources_after=after_count,
        affected_resource_ids=affected_ids,
    )


def diff_versions(
    old_version: RuleSetVersion,
    new_version: RuleSetVersion,
    resources: Sequence[Resource] = (),
    registry: ExceptionRegistry | None = None,
    baseline_run: AuditRun | None = None,
    *,
    as_of: str | None = None,
    generated_at: str | None = None,
) -> DiffReport:
    """Compute the complete upgrade preview.

    ``baseline_run`` should be the latest audit run pinned to ``old_version``.
    Without it the report still calculates rule/exception/resource impact, but
    cannot enumerate concrete historical review rows.
    """
    if baseline_run is not None and baseline_run.version_id != old_version.version_id:
        raise ValueError(
            f"baseline run {baseline_run.run_id} is pinned to {baseline_run.version_id}, "
            f"not the from-version {old_version.version_id}; historical review would be misaligned"
        )

    resources = tuple(resources)
    resource_by_id = {r.resource_id: r for r in resources}
    rule_deltas = diff_rule_versions(old_version, new_version)
    delta_by_rule = {d.rule_id: d for d in rule_deltas}

    # Exception deltas use the revision visible at each version sequence, so
    # an exception revoked as part of the upgrade is compared correctly.
    exception_deltas: list[ExceptionDelta] = []
    if registry is not None:
        old_visible = registry.records_at(old_version.seq)
        new_visible = registry.records_at(new_version.seq)
        for exc_id in sorted(set(old_visible) | set(new_visible)):
            exception_deltas.append(
                _exception_delta(
                    exc_id,
                    old_visible.get(exc_id),
                    new_visible.get(exc_id),
                    old_version,
                    new_version,
                    resources,
                    as_of,
                )
            )

    plan = build_incremental_plan(
        old_version, new_version, resources, registry, baseline_run, as_of=as_of
    )
    rescan_map = {p.pair: p.reasons for p in plan.rescanned}

    # --- Historical review items -----------------------------------------
    reviews: list[HistoricalReviewItem] = []
    if baseline_run is not None:
        for assessment in baseline_run.assessments:
            pair = assessment.pair
            delta = delta_by_rule.get(assessment.rule_id)
            current_rule = new_version.rule(assessment.rule_id)
            scan_reasons = rescan_map.get(pair, ())
            drop_reason = plan.drop_reason_for(pair)

            reasons: list[str] = []
            if drop_reason == "rule_removed":
                status = REVIEW_OBSOLETE
                reasons.append("rule_removed")
            elif drop_reason == "rule_disabled":
                status = REVIEW_DORMANT
                reasons.append("rule_disabled")
            elif drop_reason in ("out_of_scope", "resource_missing"):
                status = REVIEW_OBSOLETE
                reasons.append(drop_reason)
            elif scan_reasons:
                status = REVIEW_NEEDS
                reasons.extend(scan_reasons)
                if delta is not None and delta.severity_changed and "severity_changed" not in reasons:
                    reasons.append("severity_changed")
            else:
                if delta is not None and delta.severity_changed:
                    status = REVIEW_NEEDS
                    reasons.append("severity_changed")
                elif delta is not None and delta.status in (ENABLED,):
                    status = REVIEW_NEEDS
                    reasons.append("rule_enabled")
                else:
                    status = REVIEW_UNCHANGED

            reviews.append(
                HistoricalReviewItem(
                    resource_id=assessment.resource_id,
                    rule_id=assessment.rule_id,
                    assessment_id=f"{baseline_run.run_id}:{assessment.resource_id}:{assessment.rule_id}",
                    run_id=baseline_run.run_id,
                    pinned_version_id=assessment.rule_version_id,
                    previous_verdict=assessment.verdict,
                    previous_raw_verdict=assessment.raw_verdict,
                    previous_severity=assessment.severity,
                    status=status,
                    reasons=tuple(dict.fromkeys(reasons)),
                    rescan_required=bool(scan_reasons),
                    current_severity=current_rule.severity if current_rule else None,
                )
            )
        reviews.sort(key=lambda h: (h.resource_id, h.rule_id))

    # --- Affected resources with auditable reasons ------------------------
    affected: dict[str, set[str]] = {}

    def add_resource(rid: str, reason: str) -> None:
        if rid in resource_by_id:
            affected.setdefault(rid, set()).add(reason)

    def add_rule_scope(rule: Rule | None, reason_prefix: str) -> None:
        if rule is None:
            return
        for resource in resources:
            if rule.selector.matches(resource):
                add_resource(resource.resource_id, f"{reason_prefix}:{rule.rule_id}")

    for delta in rule_deltas:
        if delta.status == ADDED:
            add_rule_scope(delta.new, "rule_added")
        elif delta.status == REMOVED:
            add_rule_scope(delta.old, "rule_removed")
        elif delta.status == DISABLED:
            add_rule_scope(delta.old, "rule_disabled")
        elif delta.status == ENABLED:
            add_rule_scope(delta.new, "rule_enabled")
        elif delta.semantic_changed:
            add_rule_scope(delta.old, "rule_modified_old_scope")
            add_rule_scope(delta.new, "rule_modified_new_scope")
        elif delta.severity_changed:
            add_rule_scope(delta.new or delta.old, "rule_severity_changed")

    for exc in exception_deltas:
        for rid in exc.affected_resource_ids:
            if exc.status == EXC_INVALIDATED:
                add_resource(rid, f"exception_invalidated:{exc.exception_id}")
            elif exc.status == EXC_REVOKED:
                add_resource(rid, f"exception_revoked:{exc.exception_id}")
            elif exc.status == EXC_NEWLY_VALID:
                add_resource(rid, f"exception_newly_valid:{exc.exception_id}")

    for rid, rule_id in plan.rescan_pairs:
        add_resource(rid, f"rescan:{rule_id}")

    for item in reviews:
        if item.status != REVIEW_UNCHANGED:
            add_resource(item.resource_id, f"historical_review:{item.rule_id}")

    affected_resources = tuple(
        AffectedResource(resource_id=rid, reasons=tuple(sorted(reasons)))
        for rid, reasons in sorted(affected.items())
    )

    return DiffReport(
        from_version_id=old_version.version_id,
        to_version_id=new_version.version_id,
        generated_at=generated_at or utc_now_iso(),
        rule_deltas=tuple(rule_deltas),
        exception_deltas=tuple(exception_deltas),
        historical_reviews=tuple(reviews),
        affected_resources=affected_resources,
        plan=plan,
    )
