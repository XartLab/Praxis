---
name: praxis
description: 面向 Praxis（PX 0.5）规范编写、实机观测绑定、独立复核（praxis-core）、语义变更比对（praxis diff）与去专业化交还（handback）的精简高密度代理技能。
---

# Praxis（PX 0.5）代理操作手册

Praxis 是**先立基本关系、后绑定实证、再交还人类拍板**的实践核验内核，不是普通测试脚本，也不是定理证明器。你的职责是如实暴露“哪些关系保住了、在什么范围内保住、哪些受阻或留白、哪些必须由委托人拍板”，**绝不替人宣告完成，绝不造假绿灯**。

## 1. 精确工作环与退出码契约

按以下固定闭环推进（严禁跳步或凭印象口头汇报）：

1. **立约与锁定**：先写 `tobe`、`relation`（必含 `cancel`，尽量标注 `source`、`depends`、`determinacy`）与 `subject`，经委托人认可后执行 `praxis pin <file.px>` 生成 `<file.px>.pins`。
2. **真机观测**：对每个有可执行命令的 `subject` 运行 `praxis observe <file.px> --subject <id> --rev <rev>`，生成并校验 SHA-256 哈希链 `<file.px>.obs.jsonl`。
3. **密码学绑定**：把 `observe` 输出的 12 位 `hash` 写入对应 `claim` 的 `obs_hash="<prefix>"`。
4. **严格核验 + 独立复核**：
   - `praxis check <file.px> --strict-jargon --require-obs-log`
   - `praxis-core <file.px> --require-obs-log --out-axioms <file.verdict.axioms>`
5. **交还与演进比对**：
   - 面向委托人输出 `praxis handback <file.px> --strict-jargon --require-obs-log`（须过 `The Net` 回读校验）；
   - 修改已有 `.px` 后跑 `praxis diff --base HEAD <file.px> --fail-on breaking` 检查是否悄悄弱化或破坏关系。

| 退出码 | 含义 | 代理必须如何处置 |
|---|---|---|
| `0` | 内核语法与硬约束通过（仍需检查 `clean=true` 与 `verdict.axioms` 中是否存在 `†` 项） | 若 `clean=false`，必须在回报中显式说明哪个 `TrustedAdmission` 被触发 |
| `1` | 解析失败、硬性内核违背（`E_*`）、黑话泄漏、`The Net` 失配或 `diff --fail-on` 触发 | 查 `references/errors.md` 修复真实缺口，禁止改松约束消红 |
| `3` | **篡改告警**：`.pins` 漂移或 `.obs.jsonl` 哈希链字节损坏 | **立即停手并汇报人类**；绝不私自重跑 `praxis pin` 或加 `--allow-spec-edit` 掩盖 |

## 2. 完整可运行单文件范例（Worked Example）

下列范例由 `./devloop.sh` 自动抽取并执行 `praxis check --strict-jargon` 与 `praxis-core` 机检保活：

<!-- WORKED_EXAMPLE_START -->
```px
# 最小完整实践闭环：含依赖链、真实证据边界、诚实留白与待人拍板
tobe g_export "让财务导出的月度对账单金额准确且可追溯" by=owner

relation r_parse "原始账单读取时不丢失小数分位" {
    under=g_export,
    cancel="分位被截断导致账目总计偏差",
    source="财务对账制度"
}

relation r_sum "汇总表总金额与逐笔明细之和一致" {
    under=g_export,
    cancel="汇总金额与明细对不上账",
    depends=[r_parse],
    source="财务对账制度"
}

relation r_currency "多币种折算规则满足委托人预期" {
    under=g_export,
    cancel="汇率口径与委托人预期不符",
    determinacy=vague,
    source="待确认边界"
}

subject s_parse { kind=cases, run="cargo test parse_cents" }
subject s_sum { kind=property, run="cargo test sum_invariant" }

claim c_parse for r_parse { modality=cases, subject=s_parse, outcome=green, rev="v1" }
claim c_sum for r_sum { modality=general, subject=s_sum, outcome=green, rev="v1" }
claim c_currency for r_currency { modality=sorry, verdict=sorry, detail="折算时点尚未由财务拍板" }

ask a_currency "多币种折算应按交易当日汇率还是月末统一汇率？" {
    under=g_export,
    relation=r_currency,
    options="按交易当日汇率 | 按月末统一汇率",
    why="涉及财务记账口径，只能由委托人拍板"
}
```
<!-- WORKED_EXAMPLE_END -->

> 说明：离线单文件未配 `.obs.jsonl` 时，上述范例在 `praxis-core` 下返回 `kernel_checked: true, clean: false`（记录 `UNLOGGED_PAPER_GREEN†` 提醒）；生产交付前必须运行 `praxis observe` 并补充 `obs_hash` 后通过 `--require-obs-log`，使 `clean: true`。

## 3. 跨体系坏习惯纠偏表（Habits to drop）

| 常见外部习惯 | 为什么在 Praxis 里错 | 正确做法 |
|---|---|---|
| 像写 pytest 那样先写命令再凑说明，或用 `true`/`echo ok` 占位 | 触发 `E_NO_RELATION` / `E_EMPTY_CHECK` | 先用业务语言写 `relation` 与 `cancel`，再绑定真实检查命令 |
| 把单元测试标成 `modality=general` 或 `necessary` | 触发 `E_MODALITY_OVERCLAIM` | `cases` 最高只配 `modality=cases`；`property` 才配 `general`；形式证明才配 `necessary` |
| 遇未实现或无法验证的项随手标 `outcome=green` 蒙混 | 违反诚实分层，触发 `E_UNVERIFIED_CLAIM_LOG` 或 `†` 污染 | 诚实写 `modality=sorry, verdict=sorry` 并附 `detail` |
| 像 Lean/代码评审那样在 `tobe`/`relation`/`ask` 塞黑话（`MUS`/`单测`/`覆盖率`/`返回码`/`JSON`） | 被中英双语黑话防火墙与 `The Net` 拦截 | 改写为委托人日常活动语言；确属业务本身词库才用 `allow "<term>" because "..."` |
| 遇模糊需求擅自替人猜定一个方案并标绿 | 替委托人越权做决策 | 标 `determinacy=vague` + 写 `ask`，交人用 `decide` 拍板后自动解锁 |
| 上游关系破了（`broke`/反例），仍把下游关系算成“已保住” | 隐瞒级联失效 | 在下游 `relation` 显式写 `depends=[上游id]`，由门禁 BFS 自动隔离并附根因链 |
| 改了 `.px` 碰到退出码 `3`，顺手加 `--allow-spec-edit` 绕过 | 触发 `SPEC_EDIT_BYPASS†` 且 `clean=false`，破坏防篡改契约 | 停下请人类复核，确认后再由人类决定是否 `praxis pin` |

## 4. 静默误导陷阱与“故意破坏自测”纪律

1. **故意破坏自测（必做）**：写完一条 `relation` 与 `subject` 后，不要看到绿灯就停——**故意破坏一次被测产物、命令或前提（如临时让脚本非零退出、或临时改坏测试文件），确认 `praxis observe` 确实产出 `red`、`praxis check` 确实检出 `E_STALE_OBSERVATION` 或 `Violated`**，再恢复现场重新 `observe`。连坏情况都拦不住的绿灯属于空虚契约。
2. **绝不信任纸面绿灯**：没过 `--require-obs-log` 的绿灯最高只能算 `BoundedOrAttention`，且 `verdict.axioms` 必带 `UNLOGGED_PAPER_GREEN†` 与 `clean: false`。
3. **不吞 `The Net` 告警**：`handback` 渲染后自动经 `verify_handback_net` 回读，若出现 `E_HANDBACK_NET_MISMATCH`（漏列未保住关系、漏 `ask`、出现“任务已完成/100%通过”或泄漏双语黑话），必须修复模板或文本，不可绕开。

## 5. 命令与原语速查表

| 目标 | 命令 / 原语 | 参考范例 |
|---|---|---|
| 严格核验 + 产出信任账本 | `praxis check f.px --strict-jargon --require-obs-log --verdict-axioms f.axioms` | `praxis.px` |
| 独立极小复核器验真 | `praxis-core f.px --require-obs-log --out-axioms f.verdict.axioms` | `praxis.px` |
| 生成委托人交还文本 | `praxis handback f.px --strict-jargon --require-obs-log`（`--full` 附账本） | `examples/v05/delegated_release.px` |
| 锁定 / 真机观测 / 回放 | `praxis pin f.px` / `praxis observe f.px --subject s1` / `praxis replay f.px --exec` | `examples/v05/delegated_release.px` |
| 语义精化演进比对 | `praxis diff --base HEAD f.px --fail-on breaking`（或 `weakening`） | `tests/hardening_rattle_ssot.rs` |
| 目标变更与现实破损 | `tobe g changed "..." because "..." by=owner`、`broke b1 on r1 "..." by=ops` | `examples/v05/historicity_and_broke.px` |
| 冲突核与最小区分探针 | `world` + `use` + `observe` + `praxis inquire f.px --use u1` | `examples/v05/tdx_conflict_grounded.px` |
| 拍板解锁 `vague` 关系 | `decide d1 on a1 by owner "拍板结论"` | `tests/hardening_rattle_ssot.rs` |

## 6. 常见报错码一对一速查（全表见 `references/errors.md`）

| 报错码 | 根因 | 最小修复 |
|---|---|---|
| `E_UNVERIFIED_CLAIM_LOG` | `--require-obs-log` 下绿灯未绑定有效 `.obs.jsonl` 或 `obs_hash` 不匹配 | 跑 `praxis observe` 并将真实 12 位 `record_hash` 写入 `obs_hash` |
| `E_STALE_OBSERVATION` | 观测后改动了 `subject.run` 或磁盘 `artifact` 字节 | 重新运行 `praxis observe` 更新日志并绑定新 `obs_hash` |
| `E_MODALITY_OVERCLAIM` | 模态高于工具合法上限（如 `cases` 宣称 `general`） | 将 `modality` 降回工具允许等级或换更高强度工具 |
| `E_NO_SEEN_GREEN` | `red` 拦截无同版本正常 `seen_green` 基线（防假红） | 在同 `rev` 下先提供正常基线的 `green` 记录 |
| `E_DEPENDENCY_CYCLE` / `E_UNKNOWN_DEPENDENCY` | `depends=[...]` 成环或指向不存在关系 | 打破环路或更正上游关系 ID |
| `E_EMPTY_CHECK` / `E_LEAN_SORRY` | 空命令（`true`/`echo ok`）或 Lean 文件含未注释 `sorry` | 改为实质检验命令或补完证明（未完改标 `modality=sorry`） |
| `E_HANDBACK_NET_MISMATCH` | `The Net` 发现交还漏项、越权宣告完成或黑话泄漏 | 修正漏项/黑话，不可跳过 `The Net` |

## 7. 防投机红线（不可违背）

- **禁止**为消红而弱化 `relation` 语句、删除 `cancel`、移除 `depends` 或删掉 `broke` 记录；
- **禁止**手写伪造 `outcome=green` 或手工伪造 `.obs.jsonl`；
- **禁止**未经人类书面同意使用 `--allow-spec-edit` 或重跑 `praxis pin` 覆盖漂移；
- **禁止**把 `sorry`、`VagueUndecided`、`Blocked` 或仅靠 `SampledEquivalent` 包装成“已完成/完全证明”。

## 8. 按节检索索引（Where to read more）

需要深查细节时先用 `rg -n '^#' <doc>` 定位章节，再按行号读取对应小节：
- `docs/KERNEL_SPEC.md`：全部原语语法、模态格、四态诚实分层与 `praxis-core` 规格
- `docs/THREAT_MODEL.md`：Praxis 保证什么、信任什么、哪些 `†` 假设可被代理利用
- `docs/SOUNDNESS_RECORD.md`：I1–I12 内核不变量、对抗测试矩阵与 8/8 突变测试实测记录
- `docs/DEBUG_ONLY_CHECKS.md`：全仓 `debug_assert!` / `cfg(debug_assertions)` 登记表
- `docs/THEORY.md`：实践论基石、P1–P6 公理与四项可证伪门槛
