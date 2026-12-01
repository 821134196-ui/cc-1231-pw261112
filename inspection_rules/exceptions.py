"""Append-only exception (waiver) registry."""

from __future__ import annotations

from dataclasses import replace
from typing import Iterable, Sequence

from .models import ExceptionRecord, Rule, RuleSetVersion, canonical_date, utc_now_iso


class ExceptionRegistry:
    """Stores exception revisions and resolves the revision visible at a seq.

    The registry never mutates a :class:`ExceptionRecord`.  Reconfirming or
    revoking appends a new revision, which lets old audit rows name an exact
    ``exception_id@revision`` and still be explained later.
    """

    def __init__(self, records: Iterable[ExceptionRecord] | None = None) -> None:
        self._records: list[ExceptionRecord] = list(records or ())
        self._next_id = self._max_exception_number() + 1

    def _max_exception_number(self) -> int:
        best = 0
        for rec in self._records:
            prefix = "EX-"
            if rec.exception_id.startswith(prefix):
                try:
                    best = max(best, int(rec.exception_id[len(prefix):]))
                except ValueError:
                    pass
        return best

    @property
    def records(self) -> tuple[ExceptionRecord, ...]:
        return tuple(self._records)

    def history(self, exception_id: str) -> tuple[ExceptionRecord, ...]:
        return tuple(r for r in self._records if r.exception_id == exception_id)

    def latest(self, exception_id: str) -> ExceptionRecord | None:
        revisions = self.history(exception_id)
        return max(revisions, key=lambda r: r.revision) if revisions else None

    def latest_all(self) -> dict[str, ExceptionRecord]:
        out: dict[str, ExceptionRecord] = {}
        for rec in self._records:
            cur = out.get(rec.exception_id)
            if cur is None or rec.revision > cur.revision:
                out[rec.exception_id] = rec
        return dict(sorted(out.items()))

    def records_at(self, version_seq: int) -> dict[str, ExceptionRecord]:
        """Latest revision of each exception granted at or before ``seq``."""
        out: dict[str, ExceptionRecord] = {}
        for rec in self._records:
            if rec.granted_version_seq > version_seq:
                continue
            cur = out.get(rec.exception_id)
            if cur is None or rec.revision > cur.revision:
                out[rec.exception_id] = rec
        return dict(sorted(out.items()))

    def active_at(self, version_seq: int) -> tuple[ExceptionRecord, ...]:
        return tuple(r for r in self.records_at(version_seq).values() if r.status == "active")

    def add(
        self,
        rule: Rule,
        version: RuleSetVersion,
        *,
        selector=None,
        resource_ids: Sequence[str] | None = None,
        reason: str,
        exception_id: str | None = None,
        expires_at: str | None = None,
        created_at: str | None = None,
        note: str = "",
    ) -> ExceptionRecord:
        if not reason or not reason.strip():
            raise ValueError("exception reason is required")
        if expires_at is not None and not _valid_date(expires_at):
            raise ValueError("expires_at must be YYYY-MM-DD")
        exc_id = exception_id or f"EX-{self._next_id:03d}"
        if self.latest(exc_id) is not None:
            raise ValueError(f"exception {exc_id} already exists; use reconfirm/revoke")
        self._next_id = max(self._next_id, _number(exc_id) + 1)
        record = ExceptionRecord(
            exception_id=exc_id,
            revision=1,
            rule_id=rule.rule_id,
            rule_fingerprint=rule.semantic_fingerprint(),
            selector=_selector_or_default(selector),
            resource_ids=tuple(resource_ids or ()),
            reason=reason.strip(),
            granted_version_id=version.version_id,
            granted_version_seq=version.seq,
            status="active",
            created_at=created_at or utc_now_iso(),
            note=note,
            expires_at=expires_at,
        )
        self._records.append(record)
        return record

    def reconfirm(
        self,
        exception_id: str,
        rule: Rule,
        version: RuleSetVersion,
        *,
        reason: str | None = None,
        expires_at: str | None = None,
        created_at: str | None = None,
        note: str = "",
    ) -> ExceptionRecord:
        current = self.latest(exception_id)
        if current is None:
            raise KeyError(f"unknown exception {exception_id}")
        if current.status != "active":
            raise ValueError(f"exception {exception_id} is revoked; create a new exception instead")
        if expires_at is not None and not _valid_date(expires_at):
            raise ValueError("expires_at must be YYYY-MM-DD")
        record = replace(
            current,
            revision=current.revision + 1,
            rule_id=rule.rule_id,
            rule_fingerprint=rule.semantic_fingerprint(),
            reason=(reason or current.reason).strip(),
            granted_version_id=version.version_id,
            granted_version_seq=version.seq,
            status="active",
            created_at=created_at or utc_now_iso(),
            note=note or current.note,
            expires_at=expires_at if expires_at is not None else current.expires_at,
        )
        self._records.append(record)
        return record

    def revoke(
        self,
        exception_id: str,
        version: RuleSetVersion,
        *,
        reason: str = "revoked",
        created_at: str | None = None,
        note: str = "",
    ) -> ExceptionRecord:
        current = self.latest(exception_id)
        if current is None:
            raise KeyError(f"unknown exception {exception_id}")
        if current.status == "revoked":
            raise ValueError(f"exception {exception_id} already revoked")
        record = replace(
            current,
            revision=current.revision + 1,
            status="revoked",
            reason=reason.strip() or "revoked",
            granted_version_id=version.version_id,
            granted_version_seq=version.seq,
            created_at=created_at or utc_now_iso(),
            note=note,
        )
        self._records.append(record)
        return record

    def to_dict(self) -> dict:
        return {"records": [r.to_dict() for r in self._records]}

    @classmethod
    def from_dict(cls, data) -> "ExceptionRegistry":
        if isinstance(data, ExceptionRegistry):
            return data
        records = [ExceptionRecord.from_dict(r) for r in data.get("records", [])]
        return cls(records)


def _selector_or_default(selector):
    from .models import Selector

    if selector is None:
        return Selector()
    if isinstance(selector, Selector):
        return selector
    return Selector.from_dict(selector)


def _number(exception_id: str) -> int:
    try:
        return int(exception_id.split("-", 1)[1])
    except (IndexError, ValueError):
        return 0


def _valid_date(value: str) -> bool:
    try:
        canonical_date(value)
        return True
    except ValueError:
        return False


def exception_valid_in_version(
    record: ExceptionRecord,
    version: RuleSetVersion,
    *,
    as_of: str | None = None,
) -> tuple[bool, str | None]:
    """Return whether the waiver is honored for ``version``.

    This checks rule existence/enabled state and the semantic fingerprint, but
    not whether the waiver scope matches a particular resource.
    """
    if record.status != "active":
        return False, "revoked"
    rule = version.rule(record.rule_id)
    if rule is None:
        return False, "rule_removed"
    if not rule.enabled:
        return False, "rule_disabled"
    if rule.semantic_fingerprint() != record.rule_fingerprint:
        return False, "rule_changed"
    if record.expires_at is not None:
        cutoff = canonical_date(as_of or version.created_at)
        if cutoff is not None and cutoff > record.expires_at:
            return False, "expired"
    return True, None
