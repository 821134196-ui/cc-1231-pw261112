# 巡检规则差异与受影响资源计算器

面向巡检规则升级的**预览 — 计算 — 核对 — 留痕**工具库（纯 Python 标准库，Python ≥ 3.11，无第三方依赖）。

它回答四个问题：

1. 规则升级后，**哪部分旧例外（豁免）会失效**？
2. **哪些历史审查结果需要重审**？
3. 增量重扫到底要扫**哪些资源 / 多少 pair**？
4. 用**全量重验作为参考**核对增量结果，抓出**误屏蔽**和计划漏扫；并且**同一条历史审查的解释不会因为后来的回滚而改变**。

内置一条完整端到端场景：`v1 基础规则 + 2 条例外 → v2 收紧阈值并新增加密规则 → v3 禁用暴露规则 → v4 回滚到 v1 内容`。

## 快速运行

```bash
# 内置场景：打印升级预览、增量 vs 全量核对、回滚后的历史解释
python3 -m inspection_rules demo

# 输出完整 JSON 报告（可落盘）
python3 -m inspection_rules demo --json --save /tmp/rule-diff-report.json

# 运行全部测试（unittest，37 个用例，含 40 条随机升级链压力核对）
python3 -m unittest discover -s tests -v
```

也可以安装为命令（可选）：

```bash
pip install -e .
inspection-rules demo
```

## 核心设计：版本固化与不可变历史

| 对象 | 语义 |
| --- | --- |
| `Rule` | 单条规则的不可变定义：`kind + params + selector + severity + enabled`。 |
| `RuleSetVersion` | 某一时刻**完整规则目录的不可变快照**，带 `version_id/seq/parent_id/operation/source_version_id`。扩展、禁用、启用、回滚都**新增版本**；回滚是“复制旧版本内容生成新版本”，绝不删除或改写旧版本。 |
| `ExceptionRecord` | 例外（豁免）的**追加式修订**（`EX-001@1`、`EX-001@2`…）。例外记录授权时所针对规则的**语义指纹**（`kind/params/selector`）。规则的检查逻辑或作用域变化后，旧指纹失配，该例外在新版本中被预览为失效。 |
| `Resource` | 被巡检资源：类型、标签、属性。`Selector` 用 AND 条件匹配资源范围。 |
| `Assessment` / `AuditRun` | 一次审查中每个 `资源×规则` 的判定（`pass/fail/suppressed`），**强制钉在 `rule_version_id` 上**；`suppressed` 一定带 `raw_verdict=fail` 和实际生效的例外修订引用。 |

关键不变量：

- 解释历史审查时，读取的是该判定当时钉住的 `RuleSetVersion` 与规则快照，而不是当前活动版本。
- 后续升级、禁用、回滚只产生新快照 / 新审查，不会改写旧 `AuditRun` 的结论与解释。
- 回滚后当前扫描可能重新命中旧例外（因为规则语义指纹重新匹配），但这属于**新的一次判定**；v2 等中间版本的历史解释保持原样。

## 规则类型（内置安全求值器，不使用 `eval`）

| kind | 参数 | 判定为 fail 的条件 |
| --- | --- | --- |
| `required_tag` | `tag` | 资源缺少该非空标签 |
| `required_true` | `attribute` | 布尔属性不是严格的 `True`（如 `encrypted=false`） |
| `max_value` | `attribute, limit` | 数值属性 > `limit`（缺失/非数值也算 fail） |
| `min_value` | `attribute, limit` | 数值属性 < `limit` |
| `forbidden_value` | `attribute, value` | 属性值等于禁止值（支持布尔/字符串/数值/`None` 标量；属性显式为 `null` 也能命中） |
| `exists` | `attribute` | 属性不存在或为 `None` |
| `allowed_values` | `attribute, values` | 属性值不在允许列表中 |

参数严格校验：缺少参数、未知参数、错误类型都会在构造规则时直接报错，避免拼写错误静默改变规则含义。

## 预览计算：`diff_versions` / `InspectionSystem.preview`

差异报告 `DiffReport` 包含四部分。

### 1. 规则差异 `rule_deltas`

每条规则给出状态与字段级变化：

- `added` / `removed`
- `disabled` / `enabled`（`enabled` 位翻转）
- `modified`：`kind/params/selector` 任一**语义字段**变化（触发重扫）
- `severity_changed`：仅严重度/描述变化（结论通常不变，但历史结果需按新优先级人工重审）
- `unchanged`

`semantic_changed` 与 `rescan_required` 单独暴露，预览计数与实际计划共用同一套判定。

### 2. 旧例外失效 `exception_deltas`

对每个例外解析“旧版本可见修订 → 新版本可见修订”，状态包括：

- `still_valid`：规则仍存在、启用、语义指纹一致、未过期；
- `invalidated`：旧版本有效、新版本失效，`invalid_reason` 为
  `rule_removed` / `rule_disabled` / `rule_changed` / `expired` / `revoked`；
- `newly_valid`：例如回滚恢复旧规则语义后，旧例外指纹重新匹配；
- `still_invalid` / `revoked`。

同时给出例外在两个版本下的实际命中资源数和受影响资源 id 并集。

> 仅严重度变化不会使例外失效：压制的是“违规是否发生”，优先级变化不改变这一点。

例外的 `expires_at` 接受 `YYYY-MM-DD` 与紧凑 `YYYYMMDD`（入库时统一规范化为 `YYYY-MM-DD`），非法日期在创建/修订时直接报错；到期判定按版本时间或显式 `as_of` 的规范日期比较。例外 ID 可包含 `@` 等字符，判定引用始终以最后一个 `@` 后的修订号解析（如 `WAIVER@OPS@2` = 例外 `WAIVER@OPS` 的修订 2）。

### 3. 历史结果重审 `historical_reviews`

传入钉在 `from_version` 的基线 `AuditRun`（版本不匹配会直接报错，防止错配），逐条历史判定给出：

- `needs_rereview`：规则语义变化、严重度变化、原 `suppressed` 所依赖的例外不再适用、或新例外覆盖了原失败；`rescan_required=true` 表示必须机器重扫；
- `dormant`：规则被禁用（历史结论保留为休眠，不再参与当前判定）；
- `obsolete`：规则被删除，或资源因 selector 收缩不再在范围内；
- `unchanged`。

### 4. 受影响资源与增量计划 `affected_resources` / `plan`

每个受影响资源附带可审计的原因集合，例如：

```text
vm-prod-a:
  exception_invalidated:EX-001
  historical_review:R-CPU
  rescan:R-CPU
  rescan:R-ENCRYPT
  rule_added:R-ENCRYPT
  rule_modified_old_scope:R-CPU
  rule_modified_new_scope:R-CPU
```

`IncrementalPlan` 是预览与执行的**唯一事实来源**，精确列出：

- `rescanned`：必须重新求值的 `(resource, rule)` pair 及原因；
- `dropped`：新规则集下不再适用的旧 pair（删除/禁用/移出范围）；
- `carried`：可原样承载的历史 pair；
- `rescan_resources`：去重后的重扫资源数。

计划规则要点：

- 新增规则 / 重新启用 / 语义变化：对新 selector 命中的全部资源重扫（语义变化还覆盖旧 scope 与新 scope 的并集用于影响面分析）；
- 仅严重度变化：不重扫，只标记人工重审；
- 基线中 `suppressed` 但新规则集下没有任何有效例外 → 重扫（防止例外失效造成**误屏蔽**）；
- 基线中 `fail` 且新出现有效例外 → 重扫（正确转为 `suppressed`）；
- 基线未覆盖的新 pair（新资源等）→ 重扫；
- 无基线时，仅按规则结构变化和例外覆盖变化保守估计重扫集。

## 全量重验核对：`verify_incremental`

全量重验在目标版本上对**所有适用 pair** 重新求值，作为独立参考预言机；增量执行只重扫计划内 pair，其余承载基线。随后 `compare_runs` 输出 `VerificationReport`：

| 指标 | 含义 |
| --- | --- |
| `passed` | 增量与全量在 verdict/raw verdict 上完全一致，且无误屏蔽/漏屏蔽 |
| `mismatches` | 逐 pair 不一致（`verdict_mismatch` / `missing_in_incremental` / `missing_in_full`） |
| `false_suppressions` | **误屏蔽**：增量判 `suppressed`，全量参考判 `fail`（最危险，单独列出） |
| `missed_suppressions` | 反向：增量判 `fail`，全量判 `suppressed` |
| `changed_pairs_vs_baseline` | 相对基线真实发生变化（含新增/消失 pair）的数量 |
| `unhandled_changed_pairs` | 变化了但既不在重扫集也不在丢弃集的 pair（计划漏项） |
| `unnecessary_rescans` | 重扫后结论与基线相同的 pair（效率指标，不影响正确性） |
| `rescan_pair_count` / `rescan_resource_count` | **重扫 pair 数 / 重扫资源数**，用于与全量成本核对 |

测试中专门构造了“增量引擎错误地继续携带已撤销例外的 `suppressed` 结论”的场景，确认全量核对会产出 1 条 `false_suppression` 并使 `passed=False`。

## API 示例

```python
from inspection_rules import InspectionSystem, Rule, Selector, Resource

system = InspectionSystem(resources=[
    Resource("vm-a", "vm", tags={"env": "prod"},
             attributes={"cpu": 95, "encrypted": False}),
])

v1 = system.create_initial([
    Rule.create("R-CPU", "max_value", {"attribute": "cpu", "limit": 80}, severity="medium"),
    Rule.create("R-ENC", "required_true", {"attribute": "encrypted"},
                selector=Selector.create(tags={"env": "prod"}), severity="high"),
])
system.add_exception("R-CPU", exception_id="EX-1", resource_ids=["vm-a"],
                     reason="peak load waiver")
baseline = system.run_full(v1.version_id, run_id="BASE-V1")

# 1) 升级前预览：先构造候选版本（不提交）
candidate = system.propose_extend([
    Rule.create("R-CPU", "max_value", {"attribute": "cpu", "limit": 70}, severity="high"),
])
preview = system.preview(candidate, baseline_run_id=baseline.run_id)
print(preview.summary())          # 失效例外、需重审历史数、受影响资源、重扫资源数
print([e.exception_id for e in preview.invalidated_exceptions])  # ["EX-1"]

# 2) 提交升级，并用全量重验核对增量结果
v2 = system.extend([candidate.rules_by_id["R-CPU"]], note="tighten CPU")
report = system.verify(baseline.run_id, v2.version_id)
assert report.passed
print(report.summary())
# -> rescan_pair_count=1, rescan_resource_count=1, false_suppression_count=0 ...

# 3) 禁用 / 回退
system.disable_rule("R-ENC")
system.rollback("v1")             # 生成 v4，内容等同 v1

# 4) 解释任意历史审查：永远使用判定当时的规则版本
explanation = system.explain_assessment("BASE-V1", "vm-a", "R-CPU")
print(explanation["rule_as_judged"]["params"])   # {'attribute': 'cpu', 'limit': 80}
print(explanation["active_version_id"])          # 最新回滚版本（如 v4）
```

状态持久化（版本、例外修订、资源、审查运行均可 JSON 往返）：

```python
system.save_json("state.json")
restored = InspectionSystem.load_json("state.json")
```

## 命令行输出

`python3 -m inspection_rules demo` 依次打印：

- `预览：v1 → proposal-2`：规则差异、旧例外失效表、历史重审清单、受影响资源原因与重扫计数；
- `全量重验核对`：通过/不一致、重扫 pair/资源数、真实变化数、**误屏蔽数**、未覆盖变化数、冗余重扫数；
- `预览：v2 → v3`：禁用 `R-EXPOSURE` 后例外 `EX-002` 以 `rule_disabled` 失效、3 条历史转为 `dormant`、重扫数为 0；
- 两段 `历史审查解释`：同一条 `vm-prod-a/R-CPU` 在 v1（limit=80，例外 `EX-001@1` 屏蔽）与 v2（limit=70，例外指纹失配，判 `fail`）下的解释；回滚到 v4 后活动规则恢复 80，但 v2 解释仍固定为 70。

## 项目结构

```
inspection_rules/
  models.py      # Rule / RuleSetVersion / Selector / Resource / Assessment / AuditRun
  exceptions.py  # 追加式例外修订注册表与有效性判定
  engine.py      # 安全求值、增量计划、增量执行、全量参考与核对报告
  diff.py        # 规则差异、例外差异、历史重审、受影响资源计算器
  history.py     # InspectionSystem 门面：版本生命周期、运行、解释、JSON 持久化
  scenario.py    # 确定性端到端场景
  cli.py         # `python -m inspection_rules demo [--json] [--save]`
  __main__.py
tests/           # 37 个 unittest 用例（模型/引擎/差异/历史/CLI/随机压力链）
```

## 已验证的保证

- 37 个单元/集成测试全部通过；
- 40 条 seeded 随机升级链（阈值/作用域/新增规则/禁用/启用/撤销/重新确认/回滚组合）中，自研增量结果与全量参考**逐 pair 一致**；
- 专门测试验证全量核对能捕获人为注入的误屏蔽；
- 回滚后旧版本与中间版本的历史解释均保持不变，JSON 持久化往返后仍可按原版本解释。
