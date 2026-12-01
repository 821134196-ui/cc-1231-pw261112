"""Command line interface for the rule-diff calculator."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .scenario import build_demo


def _line(char: str = "-", width: int = 78) -> str:
    return char * width


def _render_preview(title: str, report) -> list[str]:
    c = report.counts()
    lines: list[str] = []
    lines.append(_line("="))
    lines.append(f"预览：{report.from_version_id} → {report.to_version_id}  {title}")
    lines.append(_line("="))
    lines.append(
        f"规则差异：新增 {c['rules_added']} / 删除 {c['rules_removed']} / "
        f"禁用 {c['rules_disabled']} / 启用 {c['rules_enabled']} / "
        f"语义修改 {c['rules_modified_semantically']} / "
        f"严重度变化 {c['rules_severity_changed']}（其中仅严重度 {c['rules_severity_only']}）"
    )
    for d in report.rule_deltas:
        if d.status == "unchanged":
            continue
        fields = ",".join(d.changed_fields) or d.status
        lines.append(
            f"  [{d.status:<17}] {d.rule_id:<11} 字段={fields} "
            f"需重扫={str(d.rescan_required).lower()}"
        )
    lines.append("")
    lines.append(
        f"旧例外：共 {c['exceptions_total']}，本次失效 {c['exceptions_invalidated']}，"
        f"仍有效 {c['exceptions_still_valid']}，仍无效 {c['exceptions_still_invalid']}，"
        f"恢复有效 {c['exceptions_newly_valid']}，已撤销 {c['exceptions_revoked']}"
    )
    for e in report.exception_deltas:
        marker = {
            "invalidated": "失效",
            "still_valid": "有效",
            "newly_valid": "恢复",
            "still_invalid": "仍无效",
            "revoked": "已撤销",
        }[e.status]
        reason = f"（{e.invalid_reason}）" if e.invalid_reason else ""
        lines.append(
            f"  [{marker:<4}] {e.exception_id} -> {e.rule_id} "
            f"修订 {e.revision_before}→{e.revision_after}{reason} "
            f"命中资源 {e.matched_resources_before}→{e.matched_resources_after}"
        )
    lines.append("")
    lines.append(
        f"历史结果：共 {c['historical_reviews_total']} 条，需重审 {c['reviews_needs_rereview']}，"
        f"休眠 {c['reviews_dormant']}，过时 {c['reviews_obsolete']}，不变 {c['reviews_unchanged']}"
    )
    for h in report.historical_reviews:
        if h.status == "unchanged":
            continue
        lines.append(
            f"  [{h.status:<13}] {h.resource_id:<12} {h.rule_id:<11} "
            f"{h.previous_verdict:<10}@{h.pinned_version_id} → 原因={','.join(h.reasons)} "
            f"重扫={str(h.rescan_required).lower()}"
        )
    lines.append("")
    lines.append(f"受影响资源：{c['affected_resources']} 个；增量重扫 pair={c['rescan_pairs']}，资源={c['rescan_resources']}")
    for a in report.affected_resources:
        lines.append(f"  - {a.resource_id}: {'; '.join(a.reasons)}")
    return lines


def _render_verification(title: str, report) -> list[str]:
    s = report.summary()
    lines = [""]
    lines.append(_line("="))
    lines.append(f"全量重验核对：{title}")
    lines.append(_line("="))
    verdict = "通过 ✅" if report.passed else "不一致 ❌"
    lines.append(f"核对结论：{verdict}")
    lines.append(
        f"全量参考 pair={s['full_reference_pair_count']}，增量 pair={s['incremental_pair_count']}；"
        f"重扫 pair={s['rescan_pair_count']}，重扫资源数={s['rescan_resource_count']}"
    )
    lines.append(
        f"相对基线实际变化 pair={s['changed_pair_count_vs_baseline']} "
        f"（资源 {s['changed_resource_count_vs_baseline']}）；"
        f"承载 pair={s['carried_pair_count']}，丢弃 pair={s['dropped_pair_count']}"
    )
    lines.append(
        f"不一致={s['mismatch_count']}；误屏蔽={s['false_suppression_count']}；"
        f"漏屏蔽={s['missed_suppression_count']}；未覆盖变化={s['unhandled_changed_pair_count']}；"
        f"冗余重扫 pair={s['unnecessary_rescan_pair_count']}"
    )
    for m in report.mismatches[:20]:
        lines.append(
            f"  MISMATCH {m.resource_id}/{m.rule_id} {m.kind}: "
            f"incremental={m.incremental_verdict} full={m.full_verdict}"
        )
    for f in report.false_suppressions[:20]:
        lines.append(f"  FALSE-SUPPRESSION {f.resource_id}/{f.rule_id}: 增量屏蔽但全量判定 fail")
    return lines


def _render_explain(title: str, explanation: dict) -> list[str]:
    a = explanation["assessment"]
    r = explanation["rule_as_judged"]
    lines = [""]
    lines.append(_line("="))
    lines.append(f"历史审查解释（不可被后续回滚改写）：{title}")
    lines.append(_line("="))
    lines.append(f"  assessment={explanation['assessment_id']}")
    lines.append(f"  当时判定：{a['verdict']} (raw={a['raw_verdict']}, severity={a['severity']})")
    lines.append(f"  固定规则版本：{explanation['pinned_version']['version_id']} "
                 f"operation={explanation['pinned_version']['operation']} "
                 f"created_at={explanation['pinned_version']['created_at']}")
    lines.append(f"  当时规则：{r['rule_id']} {r['kind']} params={json.dumps(r['params'], ensure_ascii=False)} "
                 f"severity={r['severity']} enabled={r['enabled']}")
    if a["applied_exceptions"]:
        lines.append(f"  当时适用例外修订：{', '.join(a['applied_exceptions'])}")
    lines.append(f"  当前活动版本：{explanation['active_version_id']}；"
                 f"规则自判定后是否变化：{explanation['rule_definition_changed_since_judgment']}")
    lines.append(f"  说明：{explanation['interpretation']}")
    return lines


def run_demo(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m inspection_rules",
        description="巡检规则差异与受影响资源计算器（扩展/禁用/回退 + 版本固化 + 全量核对）",
    )
    sub = parser.add_subparsers(dest="command")

    demo_p = sub.add_parser("demo", help="运行内置端到端场景并打印预览/核对/历史解释")
    demo_p.add_argument("--json", action="store_true", help="输出完整 JSON 报告")
    demo_p.add_argument("--save", metavar="PATH", help="把完整 JSON 报告写入文件")

    sub.add_parser("version", help="打印版本")

    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"inspection-rules {__version__}")
        return 0
    if args.command in (None, "demo"):
        result = build_demo()
        if args.json:
            payload = json.dumps(result.to_jsonable(), ensure_ascii=False, indent=2, default=str)
            if args.save:
                from pathlib import Path

                Path(args.save).write_text(payload, encoding="utf-8")
                print(f"JSON report written to {args.save}", file=sys.stderr)
            print(payload)
            return 0
        if args.save:
            payload = json.dumps(result.to_jsonable(), ensure_ascii=False, indent=2, default=str)
            from pathlib import Path

            Path(args.save).write_text(payload, encoding="utf-8")
            print(f"JSON report written to {args.save}")
            return 0
        lines: list[str] = []
        lines.append("巡检规则升级预览 / 增量核对 / 回滚与历史版本固化 —— 内置场景")
        lines.append(_line("="))
        lines.append("场景：v1 基础规则+2 条例外 → v2 收紧 CPU 阈值并新增加密规则 → "
                     "v3 禁用暴露规则 → v4 回滚到 v1 内容")
        lines.extend(_render_preview("规则扩展（CPU 收紧 + 新增加密检查）", result.preview_v1_v2))
        lines.extend(_render_verification("v1 基线 → v2 增量 vs 全量", result.verification_v1_v2))
        lines.extend(_render_preview("禁用 R-EXPOSURE", result.preview_v2_v3))
        lines.extend(_render_verification("v2 增量基线 → v3 禁用后增量 vs 全量", result.verification_v2_v3))
        lines.extend(_render_explain("v1 当时的 CPU 例外屏蔽（vm-prod-a）", result.explain_v1_cpu_a))
        lines.extend(_render_explain("v2 当时的 CPU 判定（阈值 70，例外已失效）", result.explain_v2_cpu_a))
        lines.append("")
        lines.append(_line("="))
        lines.append(
            f"回滚后当前活动版本 {result.system.active_version.version_id}（内容等同 v1，来源 "
            f"{result.system.active_version.source_version_id}）；"
            f"回滚后全量复跑中 vm-prod-a/R-CPU 判定="
            f"{result.full_v4_run.get('vm-prod-a', 'R-CPU').verdict}（例外指纹重新匹配），"
            "但 v2 历史审查仍按 v2 的 limit=70 解释，未被回滚改写。"
        )
        print("\n".join(lines))
        return 0
    parser.print_help()
    return 2


def main() -> None:
    raise SystemExit(run_demo())


if __name__ == "__main__":
    main()
