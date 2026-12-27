# Praxis (`PX 0.5.0`)

**一种以实践性、历史性与人的生存方式为根基的最小可信内核（纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`）——用于 AI 高度委托时代，防止人丧失对自己所做之事的真实把握。**

> 核心问题不是“怎么写更好的工程规范或测试脚本”，而是：**当思考与实施被大量委托给 AI Agent 后，委托人如何不必读完所有代码与过程流水账，仍能一眼看清“为了什么、哪条基本关系保住了、哪条没保住、哪些只能由人拍板”——并结构性地堵死 Agent 的空跑伪绿、源码漂移、空壳测试、伪红、模态越界、循环论证、跨槽污染、暗渡黑话豁免与篡改规格。**

---

## 三 Crate 物理隔离与核心文档导航

- **`crates/praxis-kernel/`** — **零 I/O 纯净可信内核（TCB）**：`#![forbid(unsafe_code)]`、零外部 crate、零 `std::fs`/`std::process`/`std::net`；承载 `PX 0.5` 语法（含 `import` 模块化规格、`glossary` 人类锁定词表、`forbids` 架构边界）、模态格、加密 `.obs.jsonl` 哈希链 + 多文件 `scope_sha256`、`I29` 跨生态 0 测试空跑防线、双槽 `without-holes`/`with-holes` 隔离、自动源码变异引擎（Rust / Python / TypeScript / JavaScript / Go 五语言 + `--diff-base` 增量变异）、单点 `TrustedAdmission`（全仓 4 处白名单）、迭代堆栈 `AdmittedProgram` + BFS 污点隔离、双向回读 `The Net`、离线深度体检 `vet`（未覆盖盲点 / 未入范围局部 import / 历史共变盲点 / `forbids` 越界）与 SARIF 2.1.0 导出。
- **`crates/praxis-core/`** — **独立最小复核器二进制 `praxis-core`**：编译期仅依赖 `praxis-kernel`，含零共享参照裁决器 `ref_oracle`（`--cross-check` 分歧强制退出码 `4`），独立核验单/多文件 `.px`、`.pins`、只读 `--git-base` 信任锚、`scope` 源码快照、双槽 `.obs.jsonl` 双见证与变异击杀率门槛，并原子输出 `.verdict.axioms`。
- **`AGENTS.md` + `skills/`（4 套零漂移内嵌 Skill）** — `praxis`、`praxis-review`、`praxis-kernel-dev`、`praxis-init`，通过 `praxis init` / `praxis doctor` 自动部署与 SHA-256 漂移巡检，且 `skills/praxis/references/errors.md` 与生产代码全量 `E_*` 诊断码由 `./devloop.sh` Gate 7 强制双向同步。
- **`docs/THEORY.md`** — 理论总纲（实践性、历史性、人的生存方式与四项可证伪门槛）。
- **`docs/KERNEL_SPEC.md`** — `PX 0.5` 三 Crate 架构、原语语法与 CLI 规范。
- **`docs/THREAT_MODEL.md`** — 诚实威胁模型（保证什么、信任什么、哪些 `†` 假设可被代理利用及只读 CI 防线）。
- **`docs/SOUNDNESS_RECORD.md`** — 内核不变量 `I1`–`I32`、全量离线测试集、100,000 轮 `--release` 双核压测、`39/39` 内核自动突变杀伤台账与受控实证索引。
- **`proofs/lean4/PraxisSoundness.lean`** — 零 `sorry`、仅依赖标准 `Init` 的外部 Lean 4 元理论证明（BFS 污点隔离、双槽零污染、模态单调性与哈希链防篡改；需外部 Lean 4 工具链进行机械类型检查）。
- **`docs/DEBUG_ONLY_CHECKS.md` & `docs/RECURSION_AUDIT.md`** — 全仓 `debug_assert!` 与 TCB 有界递归登记表（由 `./devloop.sh` Gates 3/5 静态门禁强制）。
- **`docs/experiments/`** — 全部可复现离线实证实验档案（Phase 3 消融、Phase 4 AnTT/AEL 基准、Phase 5 10 任务对抗 Skill 合规评估）。

---

## 一键零妥协门禁与常用命令

```bash
# 运行全部 10 道零妥协门禁（静态边界、全量测试、Skill 活例与 E_* 双向同步、确定性 diff、39/39 内核自动突变测试、离线编译预算）
./devloop.sh

# 100,000 轮 --release 双核随机压测 + 全量 10 门禁
./devloop.sh --stress

# 变更感知增量门禁（核/清单改动自动 Fail-Closed 升级全量 10 门禁）
./devloop.sh --affected

# 一键初始化零漂移 Agent Skill / CI 模板与只读体检
cargo run --offline --bin praxis -- init --all --ci
cargo run --offline --bin praxis -- doctor praxis.px --git-base HEAD

# 仓级深度体检（覆盖率盲点、局部 import 漏管、历史共变、forbids 边界，支持 SARIF 2.1.0）
cargo run --offline --bin praxis -- vet praxis.px --fail-on-blindspots --format text

# 改代码前先反查受控契约、取消代价与下游影响链
cargo run --offline --bin praxis -- contract praxis.px --file crates/praxis-kernel/src/praxis.rs

# 对 Praxis 自身执行 Git 信任锚 + 源码集合绑定 + 洁净环境双见证全检 + 双核对拍 + 委托人交还
cargo run --offline --bin praxis -- check praxis.px --git-base HEAD --strict-jargon --require-obs-log --require-seen-red --require-clean-env
cargo run --offline --bin praxis-core -- praxis.px --git-base HEAD --require-obs-log --require-seen-red --require-clean-env --cross-check
cargo run --offline --bin praxis -- handback praxis.px --git-base HEAD --strict-jargon --require-obs-log --require-seen-red --require-clean-env

# 双向语义精化变更比对（严格区分 Equivalent 与 SampledEquivalent，并追算受影响下游）
cargo run --offline --bin praxis -- diff --base HEAD praxis.px --fail-on breaking
```

---

## 内核确定性拦截清单（对照 `docs/THEORY.md` §5.2 与 `docs/THREAT_MODEL.md`）

| 失真 / 攻击类别 | `PX 0.5` 硬门禁机制 | 行为 |
|---|---|---|
| （i）空检查 / 0 测试空跑 / 空壳测试 / 源码漂移 / Lean `sorry` / 纸面伪绿 | `E_EMPTY_CHECK`、`E_ZERO_TESTS_EXECUTED`、`E_INVALID_SCOPE`、`E_STALE_OBSERVATION`（含 `scope_sha256`）、`E_NO_SEEN_RED`、`E_NO_MUTATION_WITNESS`、`E_INSUFFICIENT_KILL_RATIO`、`E_LEAN_SORRY`、`E_UNVERIFIED_CLAIM_LOG` | 硬拒（退出码 `1`）；省略门禁时记 `TrustedAdmission` / `†` |
| （ii）坏环境报错冒充拦截 / 宿主环境污染 / 观测暗改源码 | `seen-green` 同版本阳性对照（`E_NO_SEEN_GREEN`）+ `--clean-env`/`E_UNCLEAN_ENV_OBSERVATION` + `E_OBSERVER_MUTATED_SCOPE` | 退出码 `1`（观测自改源码退出码 `3`） |
| （iii）局部个案冒充普遍/必然（模态越界） | 模态格 `necessary > model > general > cases/measured/unchanged > sorry`（`E_MODALITY_OVERCLAIM`） | 硬拒（退出码 `1`） |
| （iv）候选假设派生反证自身 / 循环模块导入 | Provenance DAG 传递继承 `assuming` 拦截（`E_CIRCULAR_ONLY`）+ 迭代 3 色 DFS 模块环检测（`E_IMPORT_CYCLE`） | 确定性阻断（退出码 `1`） |
| （v）静默篡改规格/词表、删 `.pins` 重 pin、跨槽污染或篡改日志 | `.pins` 锁定（含 `import`/`glossary`）+ 只读 `--git-base <rev>` 信任锚 + `.obs.jsonl` 哈希链 + 双槽 `E_SLOT_CONTAMINATION` + `praxis-core --cross-check` | 篡改硬拒（**退出码 `3`**；双核分歧退出码 `4`） |
| （vi）级联污染、模糊越权、数量篡改、未覆盖盲点与代码标识泄漏 | 迭代堆栈 `AdmittedProgram` BFS 污点隔离 + `Determinacy::Vague` 最小区分场景 + 双向回读 `The Net`（`E_THE_NET_LOSSY`）+ 人类锁定 `glossary` + `praxis vet`（含 `forbids`） | 隔离 / 待拍板 / 硬拒（退出码 `1`） |
