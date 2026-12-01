"""Versioned inspection-rule diff and affected-resource calculator.

Public entry points::

    from inspection_rules import (
        InspectionSystem, Rule, Selector, Resource,
        diff_versions, verify_incremental,
    )

The package implements rule extension, disabling and rollback with append-only
rule versions, exception invalidation preview, historical re-review lists,
incremental rescanning and full re-verification cross-checks.  Historical
judgments always keep the rule version they were made under.
"""

from .diff import DiffReport, HistoricalReviewItem, RuleDelta, ExceptionDelta, diff_versions
from .engine import (
    AuditRun,
    Assessment,
    IncrementalPlan,
    VerificationReport,
    apply_incremental,
    build_incremental_plan,
    compare_runs,
    evaluate_full,
    verify_incremental,
)
from .exceptions import ExceptionRegistry, ExceptionRecord
from .history import InspectionSystem
from .models import Resource, Rule, RuleSetVersion, Selector

__version__ = "1.0.0"

__all__ = [
    "InspectionSystem",
    "Rule",
    "RuleSetVersion",
    "Selector",
    "Resource",
    "ExceptionRegistry",
    "ExceptionRecord",
    "Assessment",
    "AuditRun",
    "DiffReport",
    "RuleDelta",
    "ExceptionDelta",
    "HistoricalReviewItem",
    "IncrementalPlan",
    "VerificationReport",
    "diff_versions",
    "evaluate_full",
    "build_incremental_plan",
    "apply_incremental",
    "compare_runs",
    "verify_incremental",
    "__version__",
]
