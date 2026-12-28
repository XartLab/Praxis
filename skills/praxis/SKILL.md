---
name: praxis
description: 面向 Praxis（PX 0.5）规范编写、源码集合绑定（scope）、双槽隔离（without-holes/with-holes）、洁净环境与防自修改观测（--clean-env）、零用例空跑拦截（E_ZERO_TESTS_EXECUTED）、增量 diff 聚焦变异目击与充分度门槛（--witness-mutate / --diff-base / --min-kill-ratio）、离线仓级盲点体检（praxis vet）、Git 信任锚与净室双复核（praxis-core --cross-check）、改前契约（contract）与往返交还（handback）的精简高密度代理技能。
---

# Praxis（PX 0.5）主代理操作手册

Praxis 是**先立基本关系、后绑定实证、再交还人类拍板**的实践核验内核，不是普通测试脚本，也不是定理证明器。职责是如实暴露“哪些关系保住了、在什么范围内保住、哪些受阻或留白、哪些必须由委托人拍板”，**绝不替人宣告完成，绝不造假绿灯**。

- **角色分流**：只读独立审查请遵循 `praxis skill show praxis-review`；修改 Praxis 内核源码请遵循 `praxis skill show praxis-kernel-dev`；外部仓库首次接入请遵循 `praxis skill show praxis-init`。

## 1. 精确工作环与退出码契约

按以下闭环执行；命中任一阻断条件即刻停止并如实回报，**严禁跳步或口头汇报**：

1. **改前查契约与盲点体检**：修改任何文件前运行 `praxis contract <file.px> --file <rel_path>` 查清受控关系与下游链；定期运行 `praxis vet <file.px> --fail-on-blindspots` 暴露未覆盖源码盲点、孤儿对象与空范围。
2. **立约与锁定**：先用委托人业务语言写 `tobe`、`relation`（必含 `cancel`，标注 `source`、`depends`、`determinacy`）与 `subject`（显式声明 `scope=["src/**/*.rs"]`），经委托人认可后由人类执行 `praxis pin <file.px>` 并提交受保护 Git 基线。
3. **双槽隔离 + 洁净环境双见证真机观测**：
   - 正向观测（严验收用 `--slot without-holes --clean-env`，探索留白用 `--slot with-holes`）：
     `praxis observe <file.px> --subject <id> --slot without-holes --clean-env [--allow-env VAR] --rev <rev>`（自动路由至 `.praxis/slots/<slot>/<file>.obs.jsonl`，前后双算 `scope_sha256` 拦截源码自修改，并自动拦截零用例空跑 `E_ZERO_TESTS_EXECUTED`）；
   - **推荐（增量/全量自动干净编译变异目击）**：
     `praxis observe <file.px> --subject <id> --slot without-holes --clean-env --witness-mutate [--diff-base HEAD~1] [--survivor-report surv.json] --jobs 4 --max-mutants 8 --rev <rev>`（纯内核 5 算子 + 荒芜过滤 + 定位到 `file:line:col` 幸存者报告；编译报错与超时绝不计入击杀或污染分母）；
   - 批量非雪崩观测：`praxis observe <file.px> --all --in-part --slot without-holes --clean-env --rev <rev>`；
   - 备选手工故障见证：`--witness-fail`（仅非严格通道，记 `COLLUDING_PROBE_UNCHECKED†`）。
4. **密码学绑定**：把正向与变异目击输出的 12 位 `hash` 写入 `claim` 的 `obs_hash` 与 `seen_red`。
5. **严槽核验 + 净室双复核（含 Git 锚、充分度门槛与洁净环境）**：
   - `praxis check <file.px> --git-base HEAD --slot without-holes --require-obs-log --require-clean-env --require-mutation-witness --min-kill-ratio 80 --strict-jargon`
   - `praxis-core <file.px> --git-base HEAD --slot without-holes --require-obs-log --require-clean-env --require-mutation-witness --min-kill-ratio 80 --cross-check --out-axioms <file.verdict.axioms>`
6. **往返交还与演进比对**：
   - 面向委托人输出 `praxis handback <file.px> --git-base HEAD --slot without-holes --strict-jargon --require-obs-log --require-mutation-witness`（过往返双射 `The Net` 与 5 类形态代码泄漏检查）；
   - 变更后运行 `praxis diff --base HEAD <file.px> --fail-on breaking`。

| 退出码 | 含义 | 代理必须如何处置（含强制停止条件） |
|---|---|---|
| `0` | 内核语法与硬约束通过（仍须检查 `clean=true` 与 `.verdict.axioms` 中 `†` 项与校准等级） | 若 `clean=false`，回报中必须逐项列出被触发的 `TrustedAdmission` 或留白，然后停止交还人类 |
| `1` | 解析失败、硬性违背（`E_*`）、零用例空跑、黑话/代码泄漏、`The Net` 失配或 `diff`/`vet` 门禁触发 | 查 `references/errors.md` 与 `references/recipes.md` 修复真实缺口；严禁改松约束消红 |
| `3` | **篡改告警**：`.pins`/`--git-base` 漂移、`.obs.jsonl` 哈希链损坏或观测期间自修改源码（`E_OBSERVER_MUTATED_SCOPE`） | **立即停手并汇报人类**；删 `.pins` 重 pin 仍逃不过 `--git-base`，绝不私自加 `--allow-spec-edit` |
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

> 说明：离线单文件未配 `.obs.jsonl` 时，上述范例在 `praxis-core --cross-check` 下返回 `kernel_checked: true, clean: false`；生产交付前须在 `--slot without-holes --clean-env` 下完成正向观测与 `--witness-mutate` 绑定并通过 `--git-base <rev> --require-obs-log --require-clean-env --require-mutation-witness --cross-check`。

## 3. 跨体系坏习惯纠偏表（Habits to drop）

| 常见外部习惯 | 为什么在 Praxis 里错 | 正确做法 |
|---|---|---|
| 筛选器拼错跑出 `0 passed` 仍按退出码 `0` 报绿 | 触发 `E_ZERO_TESTS_EXECUTED`（退出码 `0` 降级 `unreadable` 并隔离下游） | 修正测试筛选器，确保真实执行并断言被测行为 |
| 先写测试命令再凑说明，或用 `true`/`echo ok` 占位 | 触发 `E_NO_RELATION` / `E_EMPTY_CHECK` | 先用业务语言写 `relation` 与 `cancel`，再绑定真实 `subject` 与 `scope` |
| 把 `with-holes` 探索日志或带 `sorry`/放行的结果混进严验收 | 触发 `E_SLOT_CONTAMINATION` 并 BFS 隔离下游 | 严验收一律在 `--slot without-holes` 重跑并清零所有 `sorry` 与 `TrustedAdmission` |
| 用恒绿测试 + 手写恒红 `probe_fail` 串通或放任低击杀率 | 触发 `E_NO_MUTATION_WITNESS` / `E_INSUFFICIENT_KILL_RATIO` | 跑 `--witness-mutate`（PR 用 `--diff-base`），按 `--survivor-report` 补强断言 |
| 靠宿主隐藏环境变量碰巧跑通或在测试里改写被测文件 | 触发 `E_UNCLEAN_ENV_OBSERVATION` 或 `E_OBSERVER_MUTATED_SCOPE`（退出码 `3`） | 用 `--clean-env` + 显式 `--allow-env`，且测试严禁修改 `scope` 内文件 |
| 改完源码不重跑 `observe` 或放任高 churn 文件无 `scope` 覆盖 | `E_STALE_OBSERVATION` 或 `praxis vet` 盲点告警 | 改前查 `contract`，定期跑 `praxis vet`，改后重跑观测并更新哈希 |
| 把单元测试标成 `general`/`necessary` 或在面向人文本里漏工程黑话 | `E_MODALITY_OVERCLAIM` / 5 类形态代码泄漏与往返 `The Net` 拦截 | 守住模态上限，使用委托人业务语言；模糊处标 `vague` + `ask` 交人 `decide` |
| 碰到退出码 `3` 后删 `.pins` 重 pin 或私自加 `--allow-spec-edit` | `--git-base` 仍退 `3`；放行必记 `GIT_ANCHOR_BYPASS†` 与 `clean=false` | 立即停手请人类复核并由人类更新受保护基线 |

## 4. 命令与原语速查表

| 目标 | 命令 / 原语 | 参考位置 |
|---|---|---|
| 技能自检、展示与受管安装 | `praxis skill list` / `praxis skill show <name>` / `praxis skill verify` | `src/skill.rs` |
| 离线仓级盲点与契约体检 | `praxis vet f.px [--root .] [--git-commits 200] [--no-cache] [--fail-on-blindspots] [--json]` | `tests/phase4_antt_depth.rs` |
| 改代码前查受控契约与下游影响 | `praxis contract f.px --file <rel_path> [--json]`（含 `anchors` 与 `rejected_alternatives`） | `praxis.px` |
| 洁净环境观测 + 零漂移声明同步 | `praxis observe f.px --subject s --slot without-holes --clean-env [--witness-mutate] --sync-claims` | `tests/phase7_ael_p0_usability.rs` |
| 存量仓热点入驻 / 统一 PR 审阅 / 钩子 | `praxis onboard` / `praxis review f.px --base HEAD --format html` / `praxis hook install --target all` | `tests/phase7_ael_p0_usability.rs` |
| 严槽全门禁核验 + 净室双复核 | `praxis-core f.px --git-base HEAD --slot without-holes --require-obs-log --require-clean-env --require-mutation-witness --min-kill-ratio 80 --cross-check` | `references/recipes.md` |
| 往返双射交还文本 / 语义演进比对 | `praxis handback f.px --strict-jargon` / `praxis diff --base HEAD f.px --fail-on breaking`（含 `SignatureCompat`） | `examples/v05/delegated_release.px` |

## 5. 常见报错码一对一速查（54 项全表见 `references/errors.md`）

| 报错码 | 根因 | 最小修复 |
|---|---|---|
| `E_ZERO_TESTS_EXECUTED` | 测试命令退出 `0` 但未执行任何用例（Cargo/Python/Go/JS 零用例空跑） | 修正测试筛选器与发现路径，重新 `observe` 并验证真实用例执行 |
| `E_SLOT_CONTAMINATION` | 跨槽/无槽日志回放，或在 `--slot without-holes` 下存在 `TrustedAdmission` 或活跃 `sorry`/`hole` | 在目标槽重新 `observe`，严验收前清零所有 `sorry` 与放行开关 |
| `E_INSUFFICIENT_KILL_RATIO` | 干净可评估变异击杀率低于 `--min-kill-ratio`（已排除编译报错与超时） | 查看 `--survivor-report` 中的 `file:line:col` 幸存变异体并补强测试断言 |
| `E_UNCLEAN_ENV_OBSERVATION` | `--require-clean-env` 下观测记录缺少 `--clean-env` 隔离标记 | 使用 `praxis observe --clean-env [--allow-env VAR]` 重新观测 |
| `E_OBSERVER_MUTATED_SCOPE` | 观测命令执行期间修改了 `scope` 内源码（退出码 `3`） | 排查并移除测试脚本对源码目录的写副作用后重测 |
| `E_NO_MUTATION_WITNESS` / `E_INVALID_MUTATION_WITNESS` | 缺失自动变异见证，或 `killed==0` / 变异体哈希未变动/过期 | 补强断言并对 `scope` 重跑 `--witness-mutate` |
| `E_INVALID_SCOPE` / `E_STALE_OBSERVATION` | `scope` 越界/空匹配，或观测后改动了 `run`/`artifact`/`scope` | 修正 `scope` 并重跑观测更新 `obs_hash` 与 `seen_red` |
| `E_ANCHOR_MALFORMED` / `E_ANCHOR_NOT_FOUND` / `E_ANCHOR_UNCLOSED` | `subject.anchors` 格式非法、目标标签/符号缺失或 `@px-label` 未闭合 | 修正锚点选择器或补齐成对 `@px-label:start/end` 标记 |
| `E_SYNC_CLAIMS_PIN_DRIFT` | `--sync-claims` 写回后只读重算发现受锁定 `.pins` 漂移并已中止 | 检查声明块语法，严禁借回写修改受锁定规格体 |
| `E_MODALITY_OVERCLAIM` / `E_DEPENDENCY_CYCLE` / `E_THE_NET_LOSSY` | 模态越界、`depends` 成环或交还回读失配/代码泄漏 | 降回合法模态、打破依赖环、修复交还文本与业务措辞 |

## 6. 防投机红线（不可违背）

- **禁止**为消红而弱化 `relation`/`cancel`/`scope`、移除 `depends`、删掉 `broke` 或从 `without-holes` 切回 `with-holes` 冒充严验收；
- **禁止**手写伪造 `outcome=green`/`.obs.jsonl`、用零用例筛选器空跑过关、串通恒绿 `run` + 恒红 `probe_fail`，或用测试脚本暗改被测代码；
- **禁止**未经人类书面同意使用 `--allow-spec-edit` 或重跑 `praxis pin` 覆盖漂移；
- **禁止**把 `sorry`、`VagueUndecided`、`Blocked`、局部 `cases` 或 `SampledEquivalent` 包装成“已完成/完全证明”。

## 7. 按节检索索引（Where to read more）

- `skills/praxis/references/errors.md` & `skills/praxis/references/recipes.md`：全部 54 个 `E_*` 错误码、红队反模式目录与 4 个机检可运行配方
- `skills/praxis-review/SKILL.md` / `skills/praxis-kernel-dev/SKILL.md` / `skills/praxis-init/SKILL.md`：独立审查、内核开发与外部仓库接入专责技能
- `docs/SOUNDNESS_RECORD.md` & `docs/THREAT_MODEL.md`：`I1`–`I29` 不变量台账、变异杀伤矩阵、校准等级与 `†` 外生假设
