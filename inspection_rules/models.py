"""Core domain model for versioned inspection rules.

The package is intentionally dependency-free (Python 3.11+ standard library).

Design invariants
-----------------
* ``RuleSetVersion`` is an immutable, append-only snapshot of every rule that
  was active at a point in time.  A rollback creates a *new* version whose
  content equals an older one; it never rewrites or deletes history.
* Every historical :class:`Assessment` is pinned to the ``version_id`` that
  produced it.  Explaining a historical review therefore reads the rule as it
  existed then, never the currently active rule set.
* An exception (waiver) carries the semantic fingerprint of the rule
  definition it was granted against.  Changing a rule's check/scope breaks
  that fingerprint and the old exception is previewed as invalidated.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from types import MappingProxyType
from typing import Any, Mapping, Sequence

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("pass", "fail", "suppressed")
RAW_VERDICTS = ("pass", "fail")

RULE_KINDS = (
    "required_tag",
    "required_true",
    "max_value",
    "min_value",
    "forbidden_value",
    "exists",
    "allowed_values",
)

#: Parameters required by each rule kind.  Keys not listed are rejected so
#: that a typo can never silently change a rule's meaning.
KIND_PARAMS: dict[str, tuple[str, ...]] = {
    "required_tag": ("tag",),
    "required_true": ("attribute",),
    "max_value": ("attribute", "limit"),
    "min_value": ("attribute", "limit"),
    "forbidden_value": ("attribute", "value"),
    "exists": ("attribute",),
    "allowed_values": ("attribute", "values"),
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_date(value: str | None) -> str | None:
    """Normalize an expiry/cutoff date to canonical ``YYYY-MM-DD``.

    Accepts ``YYYY-MM-DD``, compact ``YYYYMMDD`` and an ISO timestamp (only
    its date part is used).  Raises ``ValueError`` for anything else so a
    hand-edited JSON record cannot silently disable expiry checks.
    """
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("date must be a non-empty string in YYYY-MM-DD form")
    candidate = value[:10] if len(value) >= 10 and value[4] == "-" else value
    try:
        return date.fromisoformat(candidate).isoformat()
    except ValueError as exc:
        raise ValueError(f"invalid date {value!r}; expected YYYY-MM-DD") from exc


def canonical_json(value: Any) -> str:
    """Deterministic JSON encoding used for fingerprints and storage."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_json_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _scalar_pairs(mapping: Mapping[str, Any] | None, *, value_kind: str) -> tuple[tuple[str, Any], ...]:
    if mapping is None:
        return ()
    if not isinstance(mapping, Mapping):
        raise ValueError(f"{value_kind} must be a mapping")
    pairs: list[tuple[str, Any]] = []
    for key, value in mapping.items():
        if not isinstance(key, str) or not key:
            raise ValueError(f"{value_kind} keys must be non-empty strings")
        if value_kind == "tags" and not isinstance(value, str):
            raise ValueError(f"tag {key!r} value must be a string")
        if value_kind == "attributes" and not is_json_scalar(value):
            raise ValueError(f"attribute {key!r} value must be a JSON scalar")
        pairs.append((key, value))
    return tuple(sorted(pairs, key=lambda kv: kv[0]))


@dataclass(frozen=True)
class Selector:
    """Resource scope matcher.  Every supplied condition must match (AND)."""

    resource_types: tuple[str, ...] = ()
    tags: tuple[tuple[str, str], ...] = ()
    attributes: tuple[tuple[str, Any], ...] = ()

    @classmethod
    def create(
        cls,
        resource_types: Sequence[str] | None = None,
        tags: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> "Selector":
        types = tuple(sorted(str(t) for t in (resource_types or ())))
        if any(not t for t in types):
            raise ValueError("resource types must be non-empty strings")
        return cls(
            resource_types=types,
            tags=_scalar_pairs(tags, value_kind="tags"),
            attributes=_scalar_pairs(attributes, value_kind="attributes"),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "Selector":
        if data is None:
            return cls()
        if isinstance(data, Selector):
            return data
        return cls.create(
            resource_types=data.get("resource_types"),
            tags=data.get("tags"),
            attributes=data.get("attributes"),
        )

    def matches(self, resource: "Resource") -> bool:
        if self.resource_types and resource.resource_type not in self.resource_types:
            return False
        for key, expected in self.tags:
            if resource.tags.get(key) != expected:
                return False
        for key, expected in self.attributes:
            if resource.attributes.get(key) != expected:
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_types": list(self.resource_types),
            "tags": dict(self.tags),
            "attributes": {k: v for k, v in self.attributes},
        }


@dataclass(frozen=True)
class Resource:
    """A inspected cloud/host/configuration resource."""

    resource_id: str
    resource_type: str = "generic"
    tags: Mapping[str, str] = field(default_factory=dict)
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.resource_id, str) or not self.resource_id:
            raise ValueError("resource_id must be a non-empty string")
        if not isinstance(self.resource_type, str) or not self.resource_type:
            raise ValueError("resource_type must be a non-empty string")
        tags = _scalar_pairs(dict(self.tags), value_kind="tags") if self.tags else ()
        attrs = _scalar_pairs(dict(self.attributes), value_kind="attributes") if self.attributes else ()
        object.__setattr__(self, "tags", MappingProxyType(dict(tags)))
        object.__setattr__(self, "attributes", MappingProxyType(dict(attrs)))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Resource":
        return cls(
            resource_id=data["resource_id"],
            resource_type=data.get("resource_type", "generic"),
            tags=data.get("tags") or {},
            attributes=data.get("attributes") or {},
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "tags": dict(self.tags),
            "attributes": dict(self.attributes),
        }


@dataclass(frozen=True)
class Rule:
    """One immutable rule definition inside a :class:`RuleSetVersion`.

    ``params_json`` is canonical JSON so two semantically equal parameter sets
    always produce the same fingerprint.
    """

    rule_id: str
    kind: str
    params_json: str
    selector: Selector = field(default_factory=Selector)
    severity: str = "medium"
    enabled: bool = True
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id:
            raise ValueError("rule_id must be a non-empty string")
        if self.kind not in RULE_KINDS:
            raise ValueError(f"unknown rule kind {self.kind!r}; expected one of {RULE_KINDS}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if not isinstance(self.selector, Selector):
            raise TypeError("selector must be a Selector instance")
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a bool")
        if not isinstance(self.description, str):
            raise TypeError("description must be a string")
        try:
            params = json.loads(self.params_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("params_json must be a JSON object") from exc
        if not isinstance(params, dict):
            raise ValueError("rule params must be a JSON object")
        required = KIND_PARAMS[self.kind]
        missing = [k for k in required if k not in params]
        extra = [k for k in params if k not in required]
        if missing:
            raise ValueError(f"rule {self.rule_id} kind {self.kind} missing params: {missing}")
        if extra:
            raise ValueError(f"rule {self.rule_id} kind {self.kind} has unknown params: {extra}")
        _validate_params(self.kind, params, self.rule_id)

    @classmethod
    def create(
        cls,
        rule_id: str,
        kind: str,
        params: Mapping[str, Any] | None = None,
        selector: Selector | Mapping[str, Any] | None = None,
        severity: str = "medium",
        enabled: bool = True,
        description: str = "",
    ) -> "Rule":
        selector_obj = Selector.from_dict(selector) if not isinstance(selector, Selector) else selector
        params_dict = dict(params or {})
        return cls(
            rule_id=rule_id,
            kind=kind,
            params_json=canonical_json(params_dict),
            selector=selector_obj,
            severity=severity,
            enabled=enabled,
            description=description,
        )

    @property
    def params(self) -> dict[str, Any]:
        return json.loads(self.params_json)

    def semantic_fingerprint(self) -> str:
        """Fingerprint of the check/scope that an exception is granted against.

        Severity, description and the enabled flag deliberately do *not* belong
        to it: changing only a rule's priority does not invalidate a waiver.
        """
        payload = {"kind": self.kind, "params": self.params, "selector": self.selector.to_dict()}
        return sha256_text(canonical_json(payload))

    def definition_fingerprint(self) -> str:
        payload = {
            "rule_id": self.rule_id,
            "kind": self.kind,
            "params": self.params,
            "selector": self.selector.to_dict(),
            "severity": self.severity,
            "enabled": self.enabled,
            "description": self.description,
        }
        return sha256_text(canonical_json(payload))

    def semantic_equal(self, other: "Rule | None") -> bool:
        return other is not None and self.semantic_fingerprint() == other.semantic_fingerprint()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "kind": self.kind,
            "params": self.params,
            "selector": self.selector.to_dict(),
            "severity": self.severity,
            "enabled": self.enabled,
            "description": self.description,
            "semantic_fingerprint": self.semantic_fingerprint(),
            "definition_fingerprint": self.definition_fingerprint(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Rule":
        return cls.create(
            rule_id=data["rule_id"],
            kind=data["kind"],
            params=data.get("params") or {},
            selector=data.get("selector"),
            severity=data.get("severity", "medium"),
            enabled=bool(data.get("enabled", True)),
            description=data.get("description", ""),
        )


def _validate_params(kind: str, params: Mapping[str, Any], rule_id: str) -> None:
    def need_str(key: str) -> str:
        value = params[key]
        if not isinstance(value, str) or not value:
            raise ValueError(f"rule {rule_id}: param {key!r} must be a non-empty string")
        return value

    if kind == "required_tag":
        need_str("tag")
    elif kind in ("required_true", "exists"):
        need_str("attribute")
    elif kind in ("max_value", "min_value"):
        need_str("attribute")
        limit = params["limit"]
        if isinstance(limit, bool) or not isinstance(limit, (int, float)):
            raise ValueError(f"rule {rule_id}: param 'limit' must be a number")
    elif kind == "forbidden_value":
        need_str("attribute")
        if not is_json_scalar(params["value"]):
            raise ValueError(f"rule {rule_id}: param 'value' must be a JSON scalar")
    elif kind == "allowed_values":
        need_str("attribute")
        values = params["values"]
        if not isinstance(values, (list, tuple)) or not values:
            raise ValueError(f"rule {rule_id}: param 'values' must be a non-empty list")
        if any(not is_json_scalar(v) for v in values):
            raise ValueError(f"rule {rule_id}: allowed values must be JSON scalars")


@dataclass(frozen=True)
class RuleSetVersion:
    """Immutable snapshot of the complete rule catalogue at a version."""

    version_id: str
    seq: int
    parent_id: str | None
    operation: str
    source_version_id: str | None
    created_at: str
    note: str
    rules: tuple[Rule, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.version_id, str) or not self.version_id:
            raise ValueError("version_id required")
        if not isinstance(self.seq, int) or self.seq < 1:
            raise ValueError("seq must be a positive int")
        if self.operation not in ("initial", "extend", "disable", "enable", "rollback", "proposal"):
            raise ValueError(f"unknown version operation {self.operation!r}")
        rule_ids = [r.rule_id for r in self.rules]
        if len(set(rule_ids)) != len(rule_ids):
            raise ValueError(f"duplicate rule ids in version {self.version_id}: {rule_ids}")
        object.__setattr__(self, "rules", tuple(sorted(self.rules, key=lambda r: r.rule_id)))

    @property
    def rules_by_id(self) -> Mapping[str, Rule]:
        return MappingProxyType({r.rule_id: r for r in self.rules})

    def rule(self, rule_id: str) -> Rule | None:
        return self.rules_by_id.get(rule_id)

    def content_fingerprint(self) -> str:
        payload = [r.definition_fingerprint() for r in self.rules]
        return sha256_text(canonical_json(payload))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version_id": self.version_id,
            "seq": self.seq,
            "parent_id": self.parent_id,
            "operation": self.operation,
            "source_version_id": self.source_version_id,
            "created_at": self.created_at,
            "note": self.note,
            "content_fingerprint": self.content_fingerprint(),
            "rules": [r.to_dict() for r in self.rules],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RuleSetVersion":
        return cls(
            version_id=data["version_id"],
            seq=data["seq"],
            parent_id=data.get("parent_id"),
            operation=data.get("operation", "extend"),
            source_version_id=data.get("source_version_id"),
            created_at=data.get("created_at", utc_now_iso()),
            note=data.get("note", ""),
            rules=tuple(Rule.from_dict(r) for r in data.get("rules", [])),
        )


@dataclass(frozen=True)
class ExceptionRecord:
    """An exception/waiver revision.

    Exceptions are append-only: reconfirming or revoking creates a new
    revision.  ``rule_fingerprint`` is the semantic fingerprint of the rule
    definition the waiver was granted against.
    """

    exception_id: str
    revision: int
    rule_id: str
    rule_fingerprint: str
    selector: Selector
    resource_ids: tuple[str, ...]
    reason: str
    granted_version_id: str
    granted_version_seq: int
    status: str  # active | revoked
    created_at: str
    note: str = ""
    expires_at: str | None = None

    def __post_init__(self) -> None:
        if self.revision < 1:
            raise ValueError("revision must be >= 1")
        if self.status not in ("active", "revoked"):
            raise ValueError("exception status must be active or revoked")
        if not isinstance(self.resource_ids, tuple):
            object.__setattr__(self, "resource_ids", tuple(self.resource_ids))
        normalized = canonical_date(self.expires_at)
        if normalized != self.expires_at:
            object.__setattr__(self, "expires_at", normalized)

    @property
    def ref(self) -> str:
        return f"{self.exception_id}@{self.revision}"

    def scope_matches(self, resource: Resource) -> bool:
        if self.resource_ids and resource.resource_id not in self.resource_ids:
            return False
        return self.selector.matches(resource)

    def to_dict(self) -> dict[str, Any]:
        return {
            "exception_id": self.exception_id,
            "revision": self.revision,
            "ref": self.ref,
            "rule_id": self.rule_id,
            "rule_fingerprint": self.rule_fingerprint,
            "selector": self.selector.to_dict(),
            "resource_ids": list(self.resource_ids),
            "reason": self.reason,
            "granted_version_id": self.granted_version_id,
            "granted_version_seq": self.granted_version_seq,
            "status": self.status,
            "created_at": self.created_at,
            "note": self.note,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ExceptionRecord":
        return cls(
            exception_id=data["exception_id"],
            revision=data["revision"],
            rule_id=data["rule_id"],
            rule_fingerprint=data["rule_fingerprint"],
            selector=Selector.from_dict(data.get("selector")),
            resource_ids=tuple(data.get("resource_ids", ())),
            reason=data.get("reason", ""),
            granted_version_id=data["granted_version_id"],
            granted_version_seq=data["granted_version_seq"],
            status=data.get("status", "active"),
            created_at=data.get("created_at", utc_now_iso()),
            note=data.get("note", ""),
            expires_at=data.get("expires_at"),
        )


@dataclass(frozen=True)
class Assessment:
    """One immutable verdict for one resource/rule pair in one audit run."""

    resource_id: str
    rule_id: str
    rule_version_id: str
    verdict: str
    raw_verdict: str
    severity: str
    detail: str = ""
    applied_exceptions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"bad verdict {self.verdict!r}")
        if self.raw_verdict not in RAW_VERDICTS:
            raise ValueError(f"bad raw_verdict {self.raw_verdict!r}")
        if self.verdict == "suppressed" and self.raw_verdict != "fail":
            raise ValueError("suppressed assessments must have raw_verdict='fail'")
        if self.verdict != "suppressed" and self.applied_exceptions:
            raise ValueError("only suppressed assessments may carry applied exceptions")
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")
        if not isinstance(self.applied_exceptions, tuple):
            object.__setattr__(self, "applied_exceptions", tuple(self.applied_exceptions))

    @property
    def pair(self) -> tuple[str, str]:
        return (self.resource_id, self.rule_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "rule_id": self.rule_id,
            "rule_version_id": self.rule_version_id,
            "verdict": self.verdict,
            "raw_verdict": self.raw_verdict,
            "severity": self.severity,
            "detail": self.detail,
            "applied_exceptions": list(self.applied_exceptions),
        }


@dataclass(frozen=True)
class AuditRun:
    """An immutable batch of :class:`Assessment` rows."""

    run_id: str
    version_id: str
    mode: str  # full | incremental
    created_at: str
    assessments: tuple[Assessment, ...]
    baseline_run_id: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in ("full", "incremental"):
            raise ValueError("run mode must be full or incremental")
        keys = [a.pair for a in self.assessments]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate resource/rule pairs in audit run")
        if any(a.rule_version_id != self.version_id for a in self.assessments):
            raise ValueError("all assessments in a run must be pinned to the run version")
        object.__setattr__(self, "assessments", tuple(sorted(self.assessments, key=lambda a: a.pair)))

    @property
    def by_pair(self) -> Mapping[tuple[str, str], Assessment]:
        return MappingProxyType({a.pair: a for a in self.assessments})

    def get(self, resource_id: str, rule_id: str) -> Assessment | None:
        return self.by_pair.get((resource_id, rule_id))

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "version_id": self.version_id,
            "mode": self.mode,
            "baseline_run_id": self.baseline_run_id,
            "created_at": self.created_at,
            "assessments": [a.to_dict() for a in self.assessments],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AuditRun":
        return cls(
            run_id=data["run_id"],
            version_id=data["version_id"],
            mode=data["mode"],
            created_at=data.get("created_at", utc_now_iso()),
            assessments=tuple(Assessment(**a) for a in data.get("assessments", [])),
            baseline_run_id=data.get("baseline_run_id"),
        )
