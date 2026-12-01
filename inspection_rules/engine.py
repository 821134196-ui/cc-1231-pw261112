"""Deterministic evaluation, incremental planning and reference verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from .exceptions import ExceptionRegistry, exception_valid_in_version
from .models import (
    Assessment,
    AuditRun,
    ExceptionRecord,
    Resource,
    Rule,
    RuleSetVersion,
    canonical_date,
    utc_now_iso,
)

Pair = tuple[str, str]

# Plan reason codes.
RULE_ADDED = "rule_added"
RULE_ENABLED = "rule_enabled"
RULE_CHANGED = "rule_changed"
NEW_PAIR = "new_pair"
EXCEPTION_NO_LONGER_APPLIES = "exception_no_longer_applies"
EXCEPTION_NOW_APPLIES = "exception_now_applies"
EXCEPTION_INVALIDATED = "exception_invalidated"


@dataclass(frozen=True)
class PairReasons:
    resource_id: str
    rule_id: str
    reasons: tuple[str, ...]

    @property
    def pair(self) -> Pair:
        return (self.resource_id, self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        return {"resource_id": self.resource_id, "rule_id": self.rule_id, "reasons": list(self.reasons)}


@dataclass(frozen=True)
class IncrementalPlan:
    old_version_id: str
    new_version_id: str
    baseline_run_id: str | None
    rescanned: tuple[PairReasons, ...]
    dropped: tuple[PairReasons, ...]
    carried: tuple[Pair, ...]

    @property
    def rescan_pairs(self) -> tuple[Pair, ...]:
        return tuple(p.pair for p in self.rescanned)

    @property
    def drop_pairs(self) -> tuple[Pair, ...]:
        return tuple(p.pair for p in self.dropped)

    @property
    def rescan_set(self) -> frozenset[Pair]:
        return frozenset(self.rescan_pairs)

    @property
    def drop_set(self) -> frozenset[Pair]:
        return frozenset(self.drop_pairs)

    @property
    def rescan_resources(self) -> tuple[str, ...]:
        return tuple(sorted({rid for rid, _ in self.rescan_pairs}))

    def reasons_for(self, pair: Pair) -> tuple[str, ...]:
        for item in self.rescanned:
            if item.pair == pair:
                return item.reasons
        return ()

    def drop_reason_for(self, pair: Pair) -> str | None:
        for item in self.dropped:
            if item.pair == pair:
                return item.reasons[0]
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_version_id": self.old_version_id,
            "new_version_id": self.new_version_id,
            "baseline_run_id": self.baseline_run_id,
            "rescan_pair_count": len(self.rescan_pairs),
            "rescan_resource_count": len(self.rescan_resources),
            "rescan_resources": list(self.rescan_resources),
            "dropped_pair_count": len(self.drop_pairs),
            "carried_pair_count": len(self.carried),
            "rescanned": [p.to_dict() for p in self.rescanned],
            "dropped": [p.to_dict() for p in self.dropped],
            "carried": [{"resource_id": r, "rule_id": q} for r, q in self.carried],
        }


@dataclass(frozen=True)
class PairMismatch:
    resource_id: str
    rule_id: str
    kind: str
    incremental_verdict: str | None
    full_verdict: str | None
    incremental_raw: str | None
    full_raw: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "rule_id": self.rule_id,
            "kind": self.kind,
            "incremental_verdict": self.incremental_verdict,
            "full_verdict": self.full_verdict,
            "incremental_raw_verdict": self.incremental_raw,
            "full_raw_verdict": self.full_raw,
        }


@dataclass(frozen=True)
class VerificationReport:
    old_version_id: str
    new_version_id: str
    baseline_run_id: str | None
    plan: IncrementalPlan
    incremental_run: AuditRun
    full_run: AuditRun
    mismatches: tuple[PairMismatch, ...]
    false_suppressions: tuple[PairMismatch, ...]
    missed_suppressions: tuple[PairMismatch, ...]
    changed_pairs: tuple[Pair, ...]
    unhandled_changed_pairs: tuple[Pair, ...]
    unnecessary_rescans: tuple[Pair, ...]

    @property
    def passed(self) -> bool:
        return not self.mismatches and not self.false_suppressions and not self.missed_suppressions

    @property
    def rescan_pair_count(self) -> int:
        return len(self.plan.rescan_pairs)

    @property
    def rescan_resource_count(self) -> int:
        return len(self.plan.rescan_resources)

    @property
    def changed_pair_count(self) -> int:
        return len(self.changed_pairs)

    @property
    def changed_resource_count(self) -> int:
        return len({rid for rid, _ in self.changed_pairs})

    def summary(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "old_version_id": self.old_version_id,
            "new_version_id": self.new_version_id,
            "baseline_run_id": self.baseline_run_id,
            "full_reference_pair_count": len(self.full_run.assessments),
            "incremental_pair_count": len(self.incremental_run.assessments),
            "rescan_pair_count": self.rescan_pair_count,
            "rescan_resource_count": self.rescan_resource_count,
            "changed_pair_count_vs_baseline": self.changed_pair_count,
            "changed_resource_count_vs_baseline": self.changed_resource_count,
            "mismatch_count": len(self.mismatches),
            "false_suppression_count": len(self.false_suppressions),
            "missed_suppression_count": len(self.missed_suppressions),
            "unhandled_changed_pair_count": len(self.unhandled_changed_pairs),
            "unnecessary_rescan_pair_count": len(self.unnecessary_rescans),
            "carried_pair_count": len(self.plan.carried),
            "dropped_pair_count": len(self.plan.drop_pairs),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "mismatches": [m.to_dict() for m in self.mismatches],
            "false_suppressions": [m.to_dict() for m in self.false_suppressions],
            "missed_suppressions": [m.to_dict() for m in self.missed_suppressions],
            "changed_pairs": [{"resource_id": r, "rule_id": q} for r, q in self.changed_pairs],
            "unhandled_changed_pairs": [
                {"resource_id": r, "rule_id": q} for r, q in self.unhandled_changed_pairs
            ],
            "unnecessary_rescans": [
                {"resource_id": r, "rule_id": q} for r, q in self.unnecessary_rescans
            ],
            "plan": self.plan.to_dict(),
            "incremental_run": self.incremental_run.to_dict(),
            "full_reference_run": self.full_run.to_dict(),
        }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def evaluate_rule(rule: Rule, resource: Resource) -> tuple[str, str]:
    """Return ``(raw_verdict, human_readable_detail)`` for one rule/resource."""
    p = rule.params
    if rule.kind == "required_tag":
        tag = p["tag"]
        value = resource.tags.get(tag)
        if isinstance(value, str) and value.strip():
            return "pass", f"tag {tag!r} present ({value!r})"
        return "fail", f"required tag {tag!r} is missing or empty"

    if rule.kind in ("max_value", "min_value"):
        attr = p["attribute"]
        limit = p["limit"]
        actual = resource.attributes.get(attr)
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return "fail", f"attribute {attr!r} is missing or not numeric (got {actual!r})"
        if rule.kind == "max_value":
            ok = actual <= limit
            detail = f"{attr}={actual} <= limit {limit}" if ok else f"{attr}={actual} exceeds limit {limit}"
        else:
            ok = actual >= limit
            detail = f"{attr}={actual} >= minimum {limit}" if ok else f"{attr}={actual} below minimum {limit}"
        return ("pass" if ok else "fail"), detail

    if rule.kind == "forbidden_value":
        attr = p["attribute"]
        forbidden = p["value"]
        if attr not in resource.attributes:
            return "pass", f"attribute {attr!r} absent; forbidden value {forbidden!r} not present"
        actual = resource.attributes.get(attr)
        if actual == forbidden:
            return "fail", f"{attr}={actual!r} matches forbidden value {forbidden!r}"
        return "pass", f"{attr}={actual!r} is not forbidden value {forbidden!r}"

    if rule.kind == "required_true":
        attr = p["attribute"]
        actual = resource.attributes.get(attr)
        if actual is True:
            return "pass", f"{attr!r} is true"
        return "fail", f"required boolean {attr!r} is not true (got {actual!r})"

    if rule.kind == "exists":
        attr = p["attribute"]
        present = attr in resource.attributes and resource.attributes.get(attr) is not None
        return ("pass" if present else "fail"), f"attribute {attr!r} {'present' if present else 'missing'}"

    if rule.kind == "allowed_values":
        attr = p["attribute"]
        allowed = tuple(p["values"])
        actual = resource.attributes.get(attr)
        if actual is None or attr not in resource.attributes:
            return "fail", f"attribute {attr!r} missing; allowed values are {list(allowed)!r}"
        if actual in allowed:
            return "pass", f"{attr}={actual!r} is allowed"
        return "fail", f"{attr}={actual!r} not in allowed values {list(allowed)!r}"

    raise ValueError(f"unimplemented rule kind {rule.kind!r}")  # pragma: no cover


def applicable_exceptions(
    rule: Rule,
    resource: Resource,
    records: Sequence[ExceptionRecord],
    *,
    as_of: str | None = None,
) -> tuple[ExceptionRecord, ...]:
    """Active waiver revisions that genuinely suppress this pair."""
    out: list[ExceptionRecord] = []
    for rec in records:
        if rec.status != "active":
            continue
        if rec.rule_id != rule.rule_id:
            continue
        if rule.semantic_fingerprint() != rec.rule_fingerprint:
            continue
        if rec.expires_at is not None:
            cutoff = canonical_date(as_of) if as_of else None
            if cutoff is not None and cutoff > rec.expires_at:
                continue
        if not rec.scope_matches(resource):
            continue
        out.append(rec)
    return tuple(sorted(out, key=lambda r: (r.exception_id, r.revision)))


def assess_pair(
    rule: Rule,
    resource: Resource,
    version_id: str,
    records: Sequence[ExceptionRecord],
    *,
    as_of: str | None = None,
    detail_prefix: str = "",
) -> Assessment:
    raw, detail = evaluate_rule(rule, resource)
    excs = applicable_exceptions(rule, resource, records, as_of=as_of) if raw == "fail" else ()
    if excs:
        return Assessment(
            resource_id=resource.resource_id,
            rule_id=rule.rule_id,
            rule_version_id=version_id,
            verdict="suppressed",
            raw_verdict="fail",
            severity=rule.severity,
            detail=f"{detail_prefix}{detail}; suppressed by {', '.join(e.ref for e in excs)}",
            applied_exceptions=tuple(e.ref for e in excs),
        )
    return Assessment(
        resource_id=resource.resource_id,
        rule_id=rule.rule_id,
        rule_version_id=version_id,
        verdict=raw,
        raw_verdict=raw,
        severity=rule.severity,
        detail=detail_prefix + detail,
    )


def evaluate_full(
    version: RuleSetVersion,
    resources: Sequence[Resource],
    registry: ExceptionRegistry | None = None,
    *,
    run_id: str | None = None,
    created_at: str | None = None,
    mode: str = "full",
    baseline_run_id: str | None = None,
    as_of: str | None = None,
) -> AuditRun:
    """Re-evaluate every applicable resource/rule pair under ``version``."""
    if mode not in ("full", "incremental"):
        raise ValueError("evaluate_full is for full reference runs")
    resource_list = sorted(resources, key=lambda r: r.resource_id)
    effective_as_of = as_of or version.created_at
    records = registry.active_at(version.seq) if registry is not None else ()
    assessments: list[Assessment] = []
    for rule in version.rules:
        if not rule.enabled:
            continue
        for resource in resource_list:
            if not rule.selector.matches(resource):
                continue
            assessments.append(
                assess_pair(rule, resource, version.version_id, records, as_of=effective_as_of)
            )
    return AuditRun(
        run_id=run_id or f"{version.version_id}:{mode}",
        version_id=version.version_id,
        mode=mode,
        created_at=created_at or utc_now_iso(),
        assessments=tuple(assessments),
        baseline_run_id=baseline_run_id,
    )


# ---------------------------------------------------------------------------
# Incremental planning
# ---------------------------------------------------------------------------


def build_incremental_plan(
    old_version: RuleSetVersion,
    new_version: RuleSetVersion,
    resources: Sequence[Resource],
    registry: ExceptionRegistry | None = None,
    baseline: AuditRun | None = None,
    *,
    as_of: str | None = None,
) -> IncrementalPlan:
    """Decide exactly which pairs must be rescanned.

    The planner is the single source of truth shared by the preview/diff
    calculator and the incremental executor, so the preview counts cannot
    drift from what the incremental run does.
    """
    resource_list = tuple(resources)
    resource_by_id = {r.resource_id: r for r in resource_list}
    if as_of is None:
        as_of = new_version.created_at
    new_records = registry.active_at(new_version.seq) if registry is not None else ()
    baseline_map = baseline.by_pair if baseline is not None else {}

    rescan_reasons: dict[Pair, set[str]] = {}
    drop_reasons: dict[Pair, str] = {}
    carried: set[Pair] = set()

    def mark_rescan(pair: Pair, reason: str) -> None:
        rescan_reasons.setdefault(pair, set()).add(reason)
        drop_reasons.pop(pair, None)
        carried.discard(pair)

    def mark_drop(pair: Pair, reason: str) -> None:
        drop_reasons[pair] = reason
        rescan_reasons.pop(pair, None)
        carried.discard(pair)

    rule_ids = set(old_version.rules_by_id) | set(new_version.rules_by_id)
    rule_ids.update(a.rule_id for a in baseline_map.values())

    for rule_id in sorted(rule_ids):
        old_rule = old_version.rule(rule_id)
        new_rule = new_version.rule(rule_id)

        new_match = {
            r.resource_id
            for r in resource_list
            if new_rule is not None and new_rule.enabled and new_rule.selector.matches(r)
        }
        old_match = {
            r.resource_id
            for r in resource_list
            if old_rule is not None and old_rule.enabled and old_rule.selector.matches(r)
        }
        baseline_pairs = [p for p in baseline_map if p[1] == rule_id]

        # Rule-level structural changes force all currently applicable pairs
        # to be re-evaluated.
        if new_rule is not None and new_rule.enabled:
            if old_rule is None:
                for rid in sorted(new_match):
                    mark_rescan((rid, rule_id), RULE_ADDED)
            elif not old_rule.enabled:
                for rid in sorted(new_match):
                    mark_rescan((rid, rule_id), RULE_ENABLED)
            elif not old_rule.semantic_equal(new_rule):
                for rid in sorted(new_match):
                    mark_rescan((rid, rule_id), RULE_CHANGED)

        # Carry or invalidate historical pairs.
        for pair in baseline_pairs:
            rid = pair[0]
            if pair in rescan_reasons:
                continue
            resource = resource_by_id.get(rid)
            if resource is None:
                mark_drop(pair, "resource_missing")
                continue
            if not (new_rule is not None and new_rule.enabled and rid in new_match):
                if new_rule is None:
                    mark_drop(pair, "rule_removed")
                elif not new_rule.enabled:
                    mark_drop(pair, "rule_disabled")
                else:
                    mark_drop(pair, "out_of_scope")
                continue

            assessment = baseline_map[pair]
            current_excs = applicable_exceptions(new_rule, resource, new_records, as_of=as_of)
            if assessment.verdict == "suppressed":
                if current_excs:
                    carried.add(pair)
                else:
                    mark_rescan(pair, EXCEPTION_NO_LONGER_APPLIES)
            elif assessment.raw_verdict == "fail" and current_excs:
                # A waiver now covers a previously exposed failure.
                mark_rescan(pair, EXCEPTION_NOW_APPLIES)
            else:
                carried.add(pair)

        # Pairs inside the new scope that the baseline never recorded (new
        # resources, or a baseline that did not cover them).  Only relevant
        # when a baseline exists; without one, unchanged rules are not part of
        # the affected set at all.
        if baseline is not None:
            for rid in sorted(new_match):
                pair = (rid, rule_id)
                if pair not in baseline_map and pair not in rescan_reasons:
                    mark_rescan(pair, NEW_PAIR)

    # Without a baseline there is no stored verdict to target exception
    # churn.  Conservatively schedule the pairs whose waiver coverage changed.
    if baseline is None and registry is not None:
        old_visible = registry.records_at(old_version.seq)
        new_visible = registry.records_at(new_version.seq)
        for exc_id, old_rec in old_visible.items():
            new_rec = new_visible.get(exc_id, old_rec)
            valid_old, _ = exception_valid_in_version(old_rec, old_version, as_of=as_of)
            valid_new, _ = exception_valid_in_version(new_rec, new_version, as_of=as_of)
            new_rule = new_version.rule(old_rec.rule_id)
            if new_rule is None or not new_rule.enabled:
                continue
            for resource in resource_list:
                pair = (resource.resource_id, old_rec.rule_id)
                in_new_scope = new_rule.selector.matches(resource)
                if not in_new_scope:
                    continue
                if valid_old and not valid_new and old_rec.scope_matches(resource):
                    mark_rescan(pair, EXCEPTION_INVALIDATED)
                elif not valid_old and valid_new and new_rec.scope_matches(resource):
                    mark_rescan(pair, EXCEPTION_NOW_APPLIES)

    rescanned = tuple(
        PairReasons(rid, rule_id, tuple(sorted(reasons)))
        for (rid, rule_id), reasons in sorted(rescan_reasons.items())
    )
    dropped = tuple(
        PairReasons(rid, rule_id, (reason,))
        for (rid, rule_id), reason in sorted(drop_reasons.items())
    )
    carried_pairs = tuple(sorted(carried))
    return IncrementalPlan(
        old_version_id=old_version.version_id,
        new_version_id=new_version.version_id,
        baseline_run_id=baseline.run_id if baseline is not None else None,
        rescanned=rescanned,
        dropped=dropped,
        carried=carried_pairs,
    )


def apply_incremental(
    plan: IncrementalPlan,
    old_version: RuleSetVersion,
    new_version: RuleSetVersion,
    resources: Sequence[Resource],
    registry: ExceptionRegistry | None,
    baseline: AuditRun,
    *,
    run_id: str,
    created_at: str | None = None,
    as_of: str | None = None,
) -> AuditRun:
    """Build the new run by rescanning planned pairs and carrying the rest."""
    resource_by_id = {r.resource_id: r for r in resources}
    effective_as_of = as_of or new_version.created_at
    records = registry.active_at(new_version.seq) if registry is not None else ()
    assessments: list[Assessment] = []

    rescan_set = plan.rescan_set
    for pair in plan.rescan_pairs:
        rid, rule_id = pair
        rule = new_version.rule(rule_id)
        resource = resource_by_id[rid]
        if rule is None or not rule.enabled:
            # Planner only schedules pairs that are applicable under the new
            # version; this is a defensive guard.
            continue
        assessments.append(
            assess_pair(rule, resource, new_version.version_id, records, as_of=effective_as_of)
        )

    for pair in plan.carried:
        rid, rule_id = pair
        old_assessment = baseline.get(rid, rule_id)
        rule = new_version.rule(rule_id)
        if old_assessment is None or rule is None or not rule.enabled:
            continue
        resource = resource_by_id.get(rid)
        applied: tuple[str, ...] = ()
        if old_assessment.verdict == "suppressed" and resource is not None:
            current = applicable_exceptions(rule, resource, records, as_of=effective_as_of)
            applied = tuple(e.ref for e in current)
        assessments.append(
            Assessment(
                resource_id=rid,
                rule_id=rule_id,
                rule_version_id=new_version.version_id,
                verdict=old_assessment.verdict,
                raw_verdict=old_assessment.raw_verdict,
                severity=rule.severity,
                detail=f"carried from {baseline.run_id}: {old_assessment.detail}",
                applied_exceptions=applied,
            )
        )

    return AuditRun(
        run_id=run_id,
        version_id=new_version.version_id,
        mode="incremental",
        created_at=created_at or utc_now_iso(),
        assessments=tuple(assessments),
        baseline_run_id=baseline.run_id,
    )


# ---------------------------------------------------------------------------
# Reference comparison
# ---------------------------------------------------------------------------


def compare_runs(
    full_run: AuditRun,
    incremental_run: AuditRun,
    baseline: AuditRun | None = None,
    plan: IncrementalPlan | None = None,
) -> VerificationReport:
    """Compare an incremental result against the full re-verification oracle."""
    full_map = full_run.by_pair
    inc_map = incremental_run.by_pair
    baseline_map = baseline.by_pair if baseline is not None else {}

    keys = sorted(set(full_map) | set(inc_map))
    mismatches: list[PairMismatch] = []
    false_suppressions: list[PairMismatch] = []
    missed_suppressions: list[PairMismatch] = []

    for key in keys:
        f = full_map.get(key)
        i = inc_map.get(key)
        if f is None or i is None or f.verdict != i.verdict or f.raw_verdict != i.raw_verdict:
            if i is None:
                kind = "missing_in_incremental"
            elif f is None:
                kind = "missing_in_full"
            else:
                kind = "verdict_mismatch"
            mismatch = PairMismatch(
                resource_id=key[0],
                rule_id=key[1],
                kind=kind,
                incremental_verdict=i.verdict if i else None,
                full_verdict=f.verdict if f else None,
                incremental_raw=i.raw_verdict if i else None,
                full_raw=f.raw_verdict if f else None,
            )
            mismatches.append(mismatch)
            if i is not None and f is not None and i.verdict == "suppressed" and f.verdict == "fail":
                false_suppressions.append(mismatch)
            if i is not None and f is not None and i.verdict == "fail" and f.verdict == "suppressed":
                missed_suppressions.append(mismatch)

    all_baseline_keys = set(baseline_map) | set(full_map)
    changed_pairs: list[Pair] = []
    for key in sorted(all_baseline_keys):
        b = baseline_map.get(key)
        f = full_map.get(key)
        if b is None or f is None or b.verdict != f.verdict or b.raw_verdict != f.raw_verdict:
            changed_pairs.append(key)

    handled = (plan.rescan_set | plan.drop_set) if plan is not None else set()
    unhandled = tuple(k for k in changed_pairs if k not in handled)

    unnecessary: list[Pair] = []
    if plan is not None and baseline is not None:
        for key in plan.rescan_pairs:
            b = baseline_map.get(key)
            f = full_map.get(key)
            if b is not None and f is not None and b.verdict == f.verdict and b.raw_verdict == f.raw_verdict:
                unnecessary.append(key)

    return VerificationReport(
        old_version_id=baseline.version_id if baseline is not None else "unknown",
        new_version_id=full_run.version_id,
        baseline_run_id=baseline.run_id if baseline is not None else None,
        plan=plan or IncrementalPlan(
            old_version_id="unknown",
            new_version_id=full_run.version_id,
            baseline_run_id=None,
            rescanned=(),
            dropped=(),
            carried=(),
        ),
        incremental_run=incremental_run,
        full_run=full_run,
        mismatches=tuple(mismatches),
        false_suppressions=tuple(false_suppressions),
        missed_suppressions=tuple(missed_suppressions),
        changed_pairs=tuple(changed_pairs),
        unhandled_changed_pairs=unhandled,
        unnecessary_rescans=tuple(sorted(unnecessary)),
    )


def verify_incremental(
    old_version: RuleSetVersion,
    new_version: RuleSetVersion,
    resources: Sequence[Resource],
    registry: ExceptionRegistry | None,
    baseline: AuditRun,
    *,
    full_run_id: str | None = None,
    incremental_run_id: str | None = None,
    created_at: str | None = None,
    as_of: str | None = None,
) -> VerificationReport:
    """Run the full oracle and the planned incremental scan, then compare."""
    plan = build_incremental_plan(old_version, new_version, resources, registry, baseline, as_of=as_of)
    full_run = evaluate_full(
        new_version,
        resources,
        registry,
        run_id=full_run_id or f"reference-full:{new_version.version_id}",
        created_at=created_at,
        as_of=as_of,
    )
    inc_run = apply_incremental(
        plan,
        old_version,
        new_version,
        resources,
        registry,
        baseline,
        run_id=incremental_run_id or f"incremental:{new_version.version_id}",
        created_at=created_at,
        as_of=as_of,
    )
    return compare_runs(full_run, inc_run, baseline, plan)
