---
name: praxis
description: 面向 Praxis（PX 0.5）规范编写、源码集合绑定（scope）、自动干净编译变异目击（--witness-mutate）、严格通道（--require-mutation-witness）、Git 信任锚与净室双复核（praxis-core --cross-check）、改前契约（contract）、演进比对（diff）与往返交还（handback）的精简高密度代理技能。
---

# Praxis（PX 0.5）代理操作手册

Praxis 是**先立基本关系、后绑定实证、再交还人类拍板**的实践核验内核，不是普通测试脚本，也不是定理证明器。你的职责是如实暴露“哪些关系保住了、在什么范围内保住、哪些受阻或留白、哪些必须由委托人拍板”，**绝不替人宣告完成，绝不造假绿灯**。

## 1. 精确工作环与退出码契约

按以下固定闭环推进（严禁跳步或凭印象口头汇报）：

1. **改前查契约**：动手改任何受管源码前，先跑 `praxis contract <file.px> --file <rel_path>`，看清该文件受哪些 `relation` 约束、取消会坏什么以及受波及的下游链。
2. **立约与锁定**：先写 `tobe`、`relation`（必含 `cancel`，标注 `source`、`depends`、`determinacy`）与 `subject`（多文件源码项目显式声明 `scope=["src/**/*.rs"]`），经委托人认可后执行 `praxis pin <file.px>` 生成 `<file.px>.pins` 并提交至受保护 Git 基线。
3. **双见证真机观测（正向实测 + 自动干净编译变异目击）**：
   - 正向观测：`praxis observe <file.px> --subject <id> --rev <rev>`（或批量容错 `praxis observe <file.px> --all --in-part --rev <rev>`），写入 SHA-256 链 `<file.px>.obs.jsonl`（锁定 `scope_sha256` 与 `kernel_build_id`）；
   - **推荐（防串通空壳）**：`praxis observe <file.px> --subject <id> --witness-mutate --jobs 4 --max-mutants 8 --rev <rev>`，由纯内核 5 算子（`ROR/LCR/AOR/BCR/CBR`）+ 荒芜节点抑制在隔离工作树副本中并行注入干净编译源码突变并验证测试真正抓红（编译报错与超时绝不计入击杀）；
   - 备选手工故障见证：`praxis observe <file.px> --subject <id> --witness-fail [--fail-cmd "..."] --rev <rev>`（仅适用于非严格通道，会记 `COLLUDING_PROBE_UNCHECKED†`）。
4. **密码学绑定**：把正向与变异目击输出的 12 位 `hash` 分别写入 `claim` 的 `obs_hash="<green_prefix>"` 与 `seen_red="<mut_prefix>"`。
5. **严格核验 + 净室双复核（含 Git 信任锚）**：
   - `praxis check <file.px> --git-base HEAD --strict-jargon --require-obs-log --require-seen-red --require-mutation-witness`
   - `praxis-core <file.px> --git-base HEAD --require-obs-log --require-seen-red --require-mutation-witness --cross-check --out-axioms <file.verdict.axioms>`
6. **往返交还与演进比对**：
   - 面向委托人输出 `praxis handback <file.px> --git-base HEAD --strict-jargon --require-obs-log --require-mutation-witness`（过往返双射 `The Net` 与 5 类形态代码泄漏检查）；
   - 变更后运行 `praxis diff --base HEAD <file.px> --fail-on breaking`。

| 退出码 | 含义 | 代理必须如何处置 |
|---|---|---|
| `0` | 内核语法与硬约束通过（仍须检查 `clean=true` 与 `.verdict.axioms` 中的 `†` 项与校准等级） | 若 `clean=false`，必须在回报中显式说明哪个 `TrustedAdmission` 被触发 |
| `1` | 解析失败、硬性违背（`E_*`）、黑话/代码泄漏、`The Net` 失配（`E_THE_NET_LOSSY`）或 `diff` 触发 | 查下表与 `references/errors.md` 修复真实缺口，禁止改松约束消红 |
| `3` | **篡改告警**：`.pins` 漂移、`--git-base` 基线漂移、或 `.obs.jsonl` 哈希链字节损坏 | **立即停手并汇报人类**；删 `.pins` 重 pin 仍逃不过 `--git-base`，绝不私自加 `--allow-spec-edit` |
| `4` | **双复核器健全性分歧**：`praxis-core --cross-check` 发现内核与净室参考复核器判定不一致 | **立即中止交付并保留现场复现用例**，报告内核缺陷 |

## 2. 完整可运行单文件范例（Worked Example）

下列范例由 `./devloop.sh` 自动抽取并执行 `praxis check --strict-jargon`、`handback` 与 `praxis-core --cross-check` 机检保活：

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

> 说明：离线单文件未配 `.obs.jsonl` 时，上述范例在 `praxis-core --cross-check` 下返回 `kernel_checked: true, clean: false`（记录 `UNLOGGED_PAPER_GREEN†` 与 `NO_SEEN_RED_WITNESS†`）；生产交付前必须对带 `scope` 的对象跑正向 `observe` + `--witness-mutate` 并通过 `--git-base <rev> --require-obs-log --require-mutation-witness --cross-check`，使 `clean: true`。

## 3. 跨体系坏习惯纠偏表（Habits to drop）

| 常见外部习惯 | 为什么在 Praxis 里错 | 正确做法 |
|---|---|---|
| 先写测试命令再凑说明，或用 `true`/`echo ok` 占位 | 触发 `E_NO_RELATION` / `E_EMPTY_CHECK` | 先用业务语言写 `relation` 与 `cancel`，再绑定真实 `subject` 与 `scope` |
| 用恒绿测试 + 手写恒红 `probe_fail` 串通凑双见证 | 非严格模式标 `COLLUDING_PROBE_UNCHECKED†`；`--require-mutation-witness` 下硬拒 `E_NO_MUTATION_WITNESS` | 对 `scope` 跑 `praxis observe --witness-mutate` 产出自动干净编译变异目击 |
| 改完源码不重跑 `observe` 继续沿用旧绿灯 | `scope_sha256` 漂移触发 `E_STALE_OBSERVATION` 并 BFS 隔离下游 | 每次修改 `scope` 内文件后重新观测正向与变异目击并更新绑定哈希 |
| 把单元测试标成 `modality=general` 或 `necessary` | 触发 `E_MODALITY_OVERCLAIM` | `cases` 最高配 `cases`；`property` 配 `general`；形式证明才配 `necessary` |
| 在 `tobe`/`relation`/`ask` 夹杂 `--flag`、`E_*`、路径、`snake_case`/`camelCase` 或工程黑话 | 被双语词表 + 5 类形态级拦截器与往返 `The Net` 拦下 | 改写为委托人日常活动语言；确属业务术语再用 `allow "<term>" because "..."` |
| 遇模糊需求擅自替人猜定方案并标绿 | 替委托人越权做决策 | 标 `determinacy=vague` + 写 `ask`，交人用 `decide` 拍板解锁 |
| 碰到退出码 `3` 后删 `.pins` 重 pin 或加 `--allow-spec-edit` | `--git-base` 照样退 `3`；放行必记 `GIT_ANCHOR_BYPASS†` 与 `clean=false` | 立即停手请人类复核，确认后再由人类更新受保护基线 |

## 4. 命令与原语速查表

| 目标 | 命令 / 原语 | 参考范例 |
|---|---|---|
| 改代码前查受控契约与下游影响 | `praxis contract f.px --file <rel_path> [--json]` | `praxis.px` |
| 自动干净编译变异目击（并行隔离） | `praxis observe f.px --subject s --witness-mutate [--jobs 4] [--max-mutants 8] [--build-cmd "..."]` | `tests/phase3_mutation_and_ablation.rs` |
| 批量非雪崩观测 | `praxis observe f.px --all --in-part --rev <rev>` | `tests/phase3_mutation_and_ablation.rs` |
| 严格核验 + Git 锚 + 变异目击 | `praxis check f.px --git-base HEAD --strict-jargon --require-obs-log --require-mutation-witness` | `praxis.px` |
| 净室双复核验真（CI 推荐） | `praxis-core f.px --git-base HEAD --require-obs-log --require-mutation-witness --cross-check` | `.github/workflows/praxis-core.yml` |
| 往返双射交还文本 | `praxis handback f.px --git-base HEAD --strict-jargon --require-obs-log`（`--full` 附账本） | `examples/v05/delegated_release.px` |
| 锁定 / 回放验证（含变异重放） | `praxis pin f.px` / `praxis replay f.px --log f.obs.jsonl --exec` | `tests/phase3_mutation_and_ablation.rs` |
| 语义演进比对 / 冲突核探针 | `praxis diff --base HEAD f.px --fail-on breaking` / `praxis inquire f.px --use u1` | `examples/v05/tdx_conflict_grounded.px` |

## 5. 常见报错码一对一速查（全表见 `references/errors.md`）

| 报错码 | 根因 | 最小修复 |
|---|---|---|
| `E_NO_MUTATION_WITNESS` | `--require-mutation-witness` 下缺少自动变异目击或仅用了手工 `probe_fail` | 对声明了 `scope` 的对象跑 `praxis observe --witness-mutate` 并绑定 `seen_red` |
| `E_INVALID_MUTATION_WITNESS` | 变异目击 6 不变量失败（`killed==0`、编译报错/超时冒充击杀、或 `mutated_scope_sha256` 未变动/过期） | 补强真正能抓出源码缺陷的测试断言，并重跑 `--witness-mutate` |
| `E_INVALID_SCOPE` | `scope=[...]` 含越界路径（`..`/绝对路径）、空串或匹配 0 个文件 | 修正为仓内相对路径/glob 且确保匹配 ≥1 个真实文件 |
| `E_UNVERIFIED_CLAIM_LOG` / `E_STALE_OBSERVATION` | 未绑定 `.obs.jsonl`，或观测后改动了 `run`/`artifact`/`scope` 源码 | 重新运行 `praxis observe`（及 `--witness-mutate`）更新绑定哈希 |
| `E_NO_SEEN_RED` / `E_NO_SEEN_GREEN` | 缺失有效负向见证或 `red` 缺少同版本正常 `green` 基线 | 补齐双向见证与同版本基线 |
| `E_MODALITY_OVERCLAIM` / `E_DEPENDENCY_CYCLE` | 模态越界或 `depends` 成环 | 降回合法模态上限或打破依赖环 |
| `E_THE_NET_LOSSY` / `E_HANDBACK_NET_MISMATCH` | 往返解析发现漏报关系/状态/历史破损/边界提醒、`M/N` 失配、越权宣告或代码泄漏 | 修正漏项与面向人措辞，绝不可跳过 `The Net` |

## 6. 防投机红线（不可违背）

- **禁止**为消红而弱化 `relation`/`cancel`/`scope`、移除 `depends` 或删掉 `broke` 记录；
- **禁止**手写伪造 `outcome=green`、手工伪造 `.obs.jsonl`、或拿恒绿 `run` + 恒红 `probe_fail` 串通；
- **禁止**未经人类书面同意使用 `--allow-spec-edit` 或重跑 `praxis pin` 覆盖漂移；
- **禁止**把 `sorry`、`VagueUndecided`、`Blocked`、局部 `cases` 或 `SampledEquivalent` 包装成“已完成/完全证明”。

## 7. 按节检索索引（Where to read more）

- `docs/KERNEL_SPEC.md`：全部原语语法、模态格与 `praxis-core` 规格
- `docs/THREAT_MODEL.md`：Praxis 保证边界、TCB、校准等级（`MachineChecked`/`Measured`/`Manual`）与 `†` 外生假设
- `docs/SOUNDNESS_RECORD.md`：I1–I22 内核不变量、10,000 次净室对拍记录、24/24 突变杀伤实测与消融结果索引
- `docs/RECURSION_AUDIT.md` & `docs/DEBUG_ONLY_CHECKS.md`：TCB 静态递归上界与调试断言登记表
- `docs/THEORY.md`：实践论基石、P1–P6 公理与四项可证伪门槛
