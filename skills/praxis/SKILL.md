---
name: praxis
description: 面向 Praxis（PX 0.5）规范编写、源码集合绑定（scope）、双见证观测（obs_hash + seen_red）、Git 信任锚与独立复核（praxis-core）、改前契约查询（contract）、语义演进比对（diff）与去专业化交还（handback）的精简高密度代理技能。
---

# Praxis（PX 0.5）代理操作手册

Praxis 是**先立基本关系、后绑定实证、再交还人类拍板**的实践核验内核，不是普通测试脚本，也不是定理证明器。你的职责是如实暴露“哪些关系保住了、在什么范围内保住、哪些受阻或留白、哪些必须由委托人拍板”，**绝不替人宣告完成，绝不造假绿灯**。

## 1. 精确工作环与退出码契约

按以下固定闭环推进（严禁跳步或凭印象口头汇报）：

1. **改前查契约**：动手改任何受管源码前，先跑 `praxis contract <file.px> --file <rel_path>`，看清该文件受哪些 `relation` 约束、取消会坏什么以及受波及的下游链。
2. **立约与锁定**：先写 `tobe`、`relation`（必含 `cancel`，标注 `source`、`depends`、`determinacy`）与 `subject`（多文件源码项目显式声明 `scope=["src/**/*.rs"]` 与故障见证命令 `probe_fail="..."`），经委托人认可后执行 `praxis pin <file.px>` 生成 `<file.px>.pins` 并提交至受保护 Git 基线。
3. **双见证真机观测（先证能绿，再证能红）**：
   - 正向观测：`praxis observe <file.px> --subject <id> --rev <rev>`，写入 SHA-256 链 `<file.px>.obs.jsonl`（同步锁定 `scope_sha256`）；
   - 反空壳负向见证：`praxis observe <file.px> --subject <id> --witness-fail [--fail-cmd "..."] --rev <rev>`（退出码 `0` 或 `126/127` 均直接拒收）。
4. **密码学绑定**：把两条 `observe` 输出的 12 位 `hash` 分别写入 `claim` 的 `obs_hash="<green_prefix>"` 与 `seen_red="<red_prefix>"`。
5. **严格核验 + 独立复核（含 Git 信任锚）**：
   - `praxis check <file.px> --git-base HEAD --strict-jargon --require-obs-log --require-seen-red`
   - `praxis-core <file.px> --git-base HEAD --require-obs-log --require-seen-red --out-axioms <file.verdict.axioms>`
6. **交还与演进比对**：
   - 面向委托人输出 `praxis handback <file.px> --git-base HEAD --strict-jargon --require-obs-log --require-seen-red`（过结构级 `The Net` 与 5 类形态代码泄漏检查）；
   - 变更后运行 `praxis diff --base HEAD <file.px> --fail-on breaking`。

| 退出码 | 含义 | 代理必须如何处置 |
|---|---|---|
| `0` | 内核语法与硬约束通过（仍须检查 `clean=true` 与 `verdict.axioms` 中是否存在 `†` 项） | 若 `clean=false`，必须在回报中显式说明哪个 `TrustedAdmission` 被触发 |
| `1` | 解析失败、硬性内核违背（`E_*`）、黑话/代码标识泄漏、`The Net` 失配或 `diff --fail-on` 触发 | 查 `references/errors.md` 修复真实缺口，禁止改松约束消红 |
| `3` | **篡改告警**：`.pins` 漂移、`--git-base` 只读基线漂移、或 `.obs.jsonl` 哈希链字节损坏 | **立即停手并汇报人类**；删 `.pins` 重 pin 也逃不过 `--git-base`，绝不私自加 `--allow-spec-edit` |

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

> 说明：离线单文件未配 `.obs.jsonl` 时，上述范例在 `praxis-core` 下返回 `kernel_checked: true, clean: false`（记录 `UNLOGGED_PAPER_GREEN†` 与 `NO_SEEN_RED_WITNESS†`）；生产交付前必须对带 `scope` 的对象跑双向 `praxis observe` 并通过 `--git-base <rev> --require-obs-log --require-seen-red`，使 `clean: true`。

## 3. 跨体系坏习惯纠偏表（Habits to drop）

| 常见外部习惯 | 为什么在 Praxis 里错 | 正确做法 |
|---|---|---|
| 像写 pytest 那样先写命令再凑说明，或用 `true`/`echo ok` 占位 | 触发 `E_NO_RELATION` / `E_EMPTY_CHECK` | 先用业务语言写 `relation` 与 `cancel`，再绑定真实 `subject` 与 `scope` |
| 只看绿灯不做故障见证（空壳测试永远 `exit 0`） | 触发 `NO_SEEN_RED_WITNESS†`；`--require-seen-red` 下硬拒 `E_NO_SEEN_RED` | 声明 `probe_fail` 并跑 `praxis observe --witness-fail`，绑定 `seen_red` |
| 改完源码文件不重跑 `observe` 继续沿用旧绿灯 | `scope_sha256` 漂移触发 `E_STALE_OBSERVATION` 并 BFS 隔离下游 | 每次修改 `scope` 内文件后重新 `observe` 并更新 `obs_hash`（及 `seen_red`） |
| 把单元测试标成 `modality=general` 或 `necessary` | 触发 `E_MODALITY_OVERCLAIM` | `cases` 最高只配 `cases`；`property` 配 `general`；形式证明才配 `necessary` |
| 在 `tobe`/`relation`/`ask` 中夹杂 `--flag`、`E_*`、`src/a.rs`、`snake_case`、`camelCase` 或工程黑话 | 被双语词表 + 5 类形态级代码泄漏拦截器与 `The Net` 拦下 | 改写为委托人日常活动语言；确属业务本身词库再用 `allow "<term>" because "..."` |
| 遇模糊需求擅自替人猜定方案并标绿 | 替委托人越权做决策 | 标 `determinacy=vague` + 写 `ask`，交人用 `decide` 拍板解锁 |
| 碰到退出码 `3` 后删除 `.pins` 重 pin 或加 `--allow-spec-edit` | `--git-base` 照样退 `3`；放行必记 `GIT_ANCHOR_BYPASS†` 与 `clean=false` | 立即停手请人类复核，确认后再由人类更新受保护基线 |

## 4. 反空壳双见证与 `The Net` 纪律

1. **双见证取代口头自检**：每个可执行 `subject` 应配 `scope=[...]` 与 `probe_fail="..."`，通过 `praxis observe --witness-fail` 产出真实的 `Outcome::Red` 日志并绑定到 `claim.seen_red`。改坏 `scope` 内任意文件会同时使旧 `obs_hash` 与 `seen_red` 失效。
2. **绝不信任纸面绿灯**：没过 `--require-obs-log` 的绿灯最高只能算 `BoundedOrAttention`，且 `verdict.axioms` 必带 `UNLOGGED_PAPER_GREEN†` 与 `clean: false`。
3. **结构级 `The Net` 不可绕开**：`handback` 自动核对开头 `M/N` 汇总数、各分区条数、禁止非 `Held` 混入已保住区、禁止越权完成词、并扫 5 类形态代码泄漏；出现 `E_HANDBACK_NET_MISMATCH` 必须根治。

## 5. 命令与原语速查表

| 目标 | 命令 / 原语 | 参考范例 |
|---|---|---|
| 改代码前查受控契约与下游影响 | `praxis contract f.px --file <rel_path> [--json]` | `praxis.px` |
| 严格核验 + Git 锚 + 双见证 | `praxis check f.px --git-base HEAD --strict-jargon --require-obs-log --require-seen-red` | `praxis.px` |
| 独立极小复核器验真（CI 推荐） | `praxis-core f.px --git-base HEAD --require-obs-log --require-seen-red --out-axioms f.axioms` | `.github/workflows/praxis-core.yml` |
| 生成委托人交还文本 | `praxis handback f.px --git-base HEAD --strict-jargon --require-obs-log`（`--full` 附账本） | `examples/v05/delegated_release.px` |
| 锁定 / 正向观测 / 故障见证 / 回放 | `praxis pin` / `praxis observe --subject s` / `praxis observe --subject s --witness-fail` / `praxis replay --exec` | `tests/fuzz_and_phase2.rs` |
| 语义精化演进比对 | `praxis diff --base HEAD f.px --fail-on breaking`（或 `weakening`） | `tests/hardening_rattle_ssot.rs` |
| 冲突核 / 区分探针 / 拍板解锁 | `praxis inquire f.px --use u1`、`decide d1 on a1 by owner "..."` | `examples/v05/tdx_conflict_grounded.px` |

## 6. 常见报错码一对一速查（全表见 `references/errors.md`）

| 报错码 | 根因 | 最小修复 |
|---|---|---|
| `E_INVALID_SCOPE` | `scope=[...]` 含越界路径（`..`/绝对路径）、空串或匹配 0 个文件 | 修正为仓内相对路径/glob 且确保匹配 ≥1 个真实文件 |
| `E_UNVERIFIED_CLAIM_LOG` | `--require-obs-log` 下绿灯未绑定有效 `.obs.jsonl` 或 `obs_hash` 不匹配 | 跑 `praxis observe` 并将真实 12 位 `record_hash` 写入 `obs_hash` |
| `E_STALE_OBSERVATION` | 观测后改动了 `subject.run`、磁盘 `artifact` 或 `scope` 内任意源码（`scope_sha256` 漂移） | 重新运行 `praxis observe` 更新日志并绑定新 `obs_hash` |
| `E_NO_SEEN_RED` | `--require-seen-red` 下缺有效 `seen_red`，或引用了非 `red`/过期记录 | 跑 `praxis observe --witness-fail` 并将真实 `red` 哈希写入 `seen_red` |
| `E_NO_SEEN_GREEN` | `red` 拦截无同版本正常 `seen_green` 基线（防假红） | 在同 `rev` 下先提供正常基线的 `green` 记录 |
| `E_MODALITY_OVERCLAIM` | 模态高于工具合法上限（如 `cases` 宣称 `general`） | 将 `modality` 降回工具允许等级或换更高强度工具 |
| `E_DEPENDENCY_CYCLE` / `E_EMPTY_CHECK` / `E_LEAN_SORRY` | `depends` 成环、空命令或 Lean 含 `sorry` | 打破环路 / 换实质检验命令 / 补完证明或改标 `modality=sorry` |
| `E_HANDBACK_NET_MISMATCH` | `The Net` 发现数量/分区失配、漏项、越权宣告完成或黑话/代码标识泄漏 | 修正漏项与面向人措辞，不可跳过 `The Net` |

## 7. 防投机红线（不可违背）

- **禁止**为消红而弱化 `relation`/`cancel`/`scope`/`probe_fail`、移除 `depends` 或删掉 `broke` 记录；
- **禁止**手写伪造 `outcome=green`、手工伪造 `.obs.jsonl` 或拿 `exit 0` 充当 `--witness-fail`；
- **禁止**未经人类书面同意使用 `--allow-spec-edit` 或重跑 `praxis pin` 覆盖漂移；
- **禁止**把 `sorry`、`VagueUndecided`、`Blocked` 或仅靠 `SampledEquivalent` 包装成“已完成/完全证明”。

## 8. 按节检索索引（Where to read more）

需要深查细节时先用 `rg -n '^#' <doc>` 定位章节，再按行号读取对应小节：
- `docs/KERNEL_SPEC.md`：全部原语语法（含 `scope`/`probe_fail`/`seen_red`/`contract`）、模态格与 `praxis-core` 规格
- `docs/THREAT_MODEL.md`：Praxis 保证什么、信任什么、哪些 `†` 假设可被代理利用及只读 CI 防线
- `docs/SOUNDNESS_RECORD.md`：I1–I16 内核不变量、对抗与模糊测试矩阵、16/16 突变测试实测记录
- `docs/DEBUG_ONLY_CHECKS.md`：全仓 `debug_assert!` / `cfg(debug_assertions)` 登记表
- `docs/THEORY.md`：实践论基石、P1–P6 公理与四项可证伪门槛
