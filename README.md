# Praxis (`PX 0.6.0`)

**面向 AI 高度委托时代的可能性空间天平与最小可信内核（纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`）——让机器替代人去实践，让天平把“可能、不可能、可能之可能”与四轴根据原样呈现给人，而非用工程红绿灯替代人的把握。**

> 核心问题不是“怎么写更多测试脚本”，而是：**在 AI 一次性生成并修改大量代码后，人如何不必通读全部源码与流水账，就能借一杆不可被 AI 擅改的天平，直接看清：**
> 1. **可能性打开（Possibility Opening）**：陌生项目到底能干什么、实际分出了哪些行为等价类（`Unfolded:Open/Closed`）；
> 2. **跨睡眠意图连续性（Cross-Sleep Continuity）**：睡前与睡后的目标漂移在哪发生相位碰撞（`PhaseCollision` + 极小冲突核 `MUS` + 未波及同源立场 `MCS` + 双侧承重证据）；
> 3. **实时产品力审计（Product Capability Audit）**：产品宣称的承诺有没有塌陷成空头支票（`Collapse(HollowPromise)`）、禁闭边界有没有漏水溢出（`Overflow(BoundaryBreach)`）；
> 4. **反事实消融承重（Counterfactual Ablation）**：哪块代码删掉会导致塌陷或溢出（`LoadBearing`），哪块在当前视野内模态惰性（`ModallyInertWithinHorizon`），哪块尚未探明（`DarkHorizon(Sorry)`）。

---

## 四 Crate 物理隔离与核心文档导航

- **`crates/praxis-kernel/`** — **零 I/O 纯净可信内核（TCB，`<= 12,000` LOC）**：`#![forbid(unsafe_code)]`、零外部 crate、零 `std::fs`/`std::process`/`std::net`；承载 **`PX 0.6` Possibility-Space Scale 最小核（`scale.rs`）** 与全套 `PX 0.4/0.5` 向后兼容核（模态格、`.obs.jsonl` 哈希链 + 多文件 `scope_sha256`、`I29` 跨生态 0 测试空跑防线、双槽隔离、单点 4 处 `TrustedAdmission` 白名单、迭代堆栈 `AdmittedProgram` + BFS 污点隔离、防篡改 `.pins`、有界递归审计）。
- **`crates/praxis-core/`** — **独立最小复核器二进制 `praxis-core`**：编译期**仅依赖 `praxis-kernel`**（物理隔离 `praxis-tools` 与 CLI），含零共享参照裁决器 `ref_oracle`（`--cross-check` 分歧强制退出码 `4`），支持独立复核 `praxis-core --scale <file.pxs> [--pins <file.pins>] [--json]`（与 `praxis scale weigh --json` 逐字节一致）及单/多文件 `.px` + `--git-base` 信任锚。
- **`crates/praxis-tools/`** — **零 I/O 纯分析与投影工具层（TCB 之外）**：承载 `PX 0.6` 文本渲染与 `PX 0.4` 有限世界展开桥接（`scale_tools.rs`）、五语言自动源码变异引擎（Rust / Python / TypeScript / JavaScript / Go + `--diff-base` 增量变异）、仓级深度体检 `vet`（含 `forbids` 架构红线）、双向回读 `The Net`、无感契约回写 `sync`、分层交还渲染与 SARIF 2.1.0 导出；外围工具改动不引起 `PRAXIS_KERNEL_BUILD_ID` 漂移。
- **`src/`（`praxis` CLI）+ `AGENTS.md` + `skills/`（4 套零漂移内嵌 Skill）** — `praxis` 主编排器与 4 套内嵌 Skill（`praxis`、`praxis-review`、`praxis-kernel-dev`、`praxis-init`），`skills/praxis/references/errors.md` 与生产代码全量 **58 条 `E_*` 诊断码**由 `./devloop.sh` Gate 7 强制双向同步。
- **核心文档**：`docs/THEORY.md`（哲学与四项可证伪门槛）、`docs/KERNEL_SPEC.md`、`docs/THREAT_MODEL.md`、`docs/SOUNDNESS_RECORD.md`、`docs/DEBUG_ONLY_CHECKS.md`、`docs/RECURSION_AUDIT.md`、`proofs/lean4/PraxisSoundness.lean`、`docs/experiments/`。

---

## `PX 0.6` 可能性空间天平与一键零妥协门禁

```bash
# 1. 运行全部 10 道零妥协门禁（静态 TCB 审计、99 项工作区测试、58/58 E_* 同步、确定性、56/56 内核变异全杀、离线编译预算）
./devloop.sh

# 2. 用 PX 0.6 审查 Praxis 自身（首个真实用户自审）与独立双核逐字节复核
cargo run --offline --bin praxis -- scale weigh praxis.pxs --pins praxis.pxs.pins
cargo run --offline --bin praxis-core -- --scale praxis.pxs --pins praxis.pxs.pins --json

# 3. 锁定人类批准的天平刻度（AI 擅改或伪造 prior_retracted 均硬拒 EXIT 3）
cargo run --offline --bin praxis -- scale pin praxis.pxs

# 4. 陌生仓库/有限世界可能性打开（从 PX 0.4 use/inquire 自动展开等价行为分支）
cargo run --offline --bin praxis -- scale unfold examples/v04/grasp323_22567.px

# 5. 对真实外部项目案例（pixelgate）执行天平称量
cargo run --offline --bin praxis -- scale weigh examples/v06/pixelgate_scale.pxs

# 6. PX 0.5 全仓自举复核、深度体检与交还
cargo run --offline --bin praxis -- vet praxis.px --fail-on-blindspots --format text
cargo run --offline --bin praxis-core -- praxis.px --git-base HEAD --require-obs-log --require-seen-red --cross-check
cargo run --offline --bin praxis -- doctor praxis.px --git-base HEAD
```

---

## 天平读数与内核硬门禁（对照 `docs/THEORY.md` 与 `docs/THREAT_MODEL.md`）

| 机制 / 失真类别 | `PX 0.6` 确定性读数与硬门禁 | 行为 / 退出码 |
|---|---|---|
| **天平纯洁性与防篡改**（AI 擅改锁定刻度或伪造 `prior_retracted` 绕过） | `E_SCALE_TAMPER` + `.pins` SHA-256 校验（`praxis` 与 `praxis-core` 逐字节双核一致）+ `--git-base` | 篡改硬拒（**退出码 `3`**；双核分歧 `4`） |
| **反虚假校准与空天平**（未校准断言 `Closed` / 循环派生证据 / 空 `.pxs`） | `E_UNCALIBRATED_CLOSED`、`E_SCALE_CIRCULAR_EVIDENCE`、`E_EMPTY_CHECK` | 读数 `ScaleRejected` / 硬拒（**退出码 `1`**） |
| **跨睡眠意图冲突与历史性**（`t1` vs `t2` 立场漂移） | `PhaseCollision(ReReadRequired)` + `MUS` + 未波及 `MCS` + `t1`/`t2` 双侧反事实承重 | 阻断并交由人拍板（`Retract(t1)+ReAnchor(t2)` 或 `Keep(t1)`） |
| **实证边界诚实留白**（缺失运行时或真人盲评 `H4` `N=0`） | `DarkHorizon(Sorry)` + 显式 `M*` / `H*` 编号外生假设（`A†` 标明 AI 装配刻度） | 绝不伪装为 `Closed` 或“已完成” |
| **兼容 `PX 0.5` 全套防作弊防线**（0 测试空跑、源码漂移、坏环境伪红、模态越界、跨槽污染） | `E_ZERO_TESTS_EXECUTED`、`E_STALE_OBSERVATION`、`E_NO_SEEN_RED`、`E_MODALITY_OVERCLAIM`、`E_SLOT_CONTAMINATION` | 硬拒（退出码 `1` / `3`）；56/56 内核变异体 `100%` 击杀 |
