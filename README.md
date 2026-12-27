# Praxis (`PX 0.5`)

**一种以实践性、历史性与人的生存方式为根基的最小可信内核（纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`）——用于 AI 高度委托时代，防止人丧失对自己所做之事的真实把握。**

> 核心问题不是“怎么写更好的工程规范或测试脚本”，而是：**当思考与实施被大量委托给 AI Agent 后，委托人如何不必读完所有代码与过程流水账，仍能一眼看清“为了什么、哪条基本关系保住了、哪条没保住、哪些只能由人拍板”——并结构性地堵死 Agent 的伪绿、源码漂移、空壳测试、伪红、模态越界、循环论证、静默漏报与篡改规格。**

---

## 三 Crate 物理隔离与核心文档导航

- **`crates/praxis-kernel/`** — **零 I/O 纯净可信内核（TCB）**：`#![forbid(unsafe_code)]`、零外部 crate、零 `std::fs`/`std::process`/`std::net`；承载语法、模态格、加密 `.obs.jsonl` 哈希链 + 多文件 `scope_sha256`、对称 `seen_red` 双见证、单点 `TrustedAdmission`（4 处白名单）、迭代堆栈 `AdmittedProgram` + BFS 污点隔离、四态诚实分层、结构级 `The Net` + 5 类形态级代码泄漏防火墙与 `praxis diff` 双向语义精化。
- **`crates/praxis-core/`** — **独立最小复核器二进制 `praxis-core`**：编译期仅依赖 `praxis-kernel`，独立核验 `.px`/`.pins`/只读 `--git-base` 信任锚/`scope` 源码快照/`.obs.jsonl` 双见证并原子输出 `.verdict.axioms`。配套只读 CI 模板见 `.github/workflows/praxis-core.yml`。
- **`AGENTS.md` + `skills/praxis/SKILL.md`** — 对标 AnTT/Rattle 的精简高信噪比 Agent Skill 工程体系（含由 `./devloop.sh` 自动机检保活的单文件范例与 `references/errors.md` 全量报错排查表）。
- **`docs/THEORY.md`** — 理论总纲（实践性、历史性、人的生存方式与四项可证伪门槛）。
- **`docs/KERNEL_SPEC.md`** — `PX 0.5` 三 Crate 架构、完整原语语法（含 `scope`/`probe_fail`/`seen_red`/`contract`）与 CLI 规范。
- **`docs/THREAT_MODEL.md`** — 诚实威胁模型（保证什么、信任什么、哪些 `†` 假设可被代理利用及只读 CI 防线）。
- **`docs/SOUNDNESS_RECORD.md`** — 内核不变量 I1–I16、34 项离线测试与 500 轮模糊压测、16/16 自动突变测试实测。
- **`docs/DEBUG_ONLY_CHECKS.md`** — 全仓 `debug_assert!` 逐条登记表（由 `./devloop.sh` 静态门禁强制）。
- **`docs/experiments/`** — 只读历史基线实验档案（保留早期失败与中性记录作为反面基线）。

---

## 一键零妥协门禁与常用命令

```bash
# 运行全部 8 道零妥协门禁（静态边界、全量 34 项测试 + 500 轮模糊测试、Skill 活例、确定性 diff 与 16/16 内核自动突变测试）
./devloop.sh

# 日常迭代快速检查（跳过突变测试，末行强制打印 QUICK_SKIP 防止冒充全绿）
./devloop.sh --quick

# 改代码前先反查受控契约、取消代价与下游影响链
cargo run --offline --bin praxis -- contract praxis.px --file crates/praxis-kernel/src/praxis.rs

# 对 Praxis 自身执行 Git 信任锚 + 源码集合绑定 + 双见证全检 + 独立复核器验真 + 委托人交还
cargo run --offline --bin praxis -- check praxis.px --git-base HEAD --strict-jargon --require-obs-log --require-seen-red
cargo run --offline --bin praxis-core -- praxis.px --git-base HEAD --require-obs-log --require-seen-red
cargo run --offline --bin praxis -- handback praxis.px --git-base HEAD --strict-jargon --require-obs-log --require-seen-red

# 双向语义精化变更比对（严格区分 Equivalent 与 SampledEquivalent，并追算受影响下游）
cargo run --offline --bin praxis -- diff --base HEAD praxis.px --fail-on breaking
```

---

## 内核确定性拦截清单（对照 `docs/THEORY.md` §5.2 与 `docs/THREAT_MODEL.md`）

| 失真 / 攻击类别 | `PX 0.5` 硬门禁机制 | 行为 |
|---|---|---|
| （i）空检查 / 空壳测试 / 源码漂移 / Lean `sorry` / 纸面伪绿 | `E_EMPTY_CHECK`、`E_INVALID_SCOPE`、`E_STALE_OBSERVATION`（含 `scope_sha256`）、`E_NO_SEEN_RED`（`--require-seen-red`）、`E_LEAN_SORRY`、`E_UNVERIFIED_CLAIM_LOG` | 硬拒（退出码 `1`）；省略门禁时记 `TrustedAdmission`/`NO_SEEN_RED_WITNESS†` |
| （ii）坏环境报错冒充拦截（伪红） | `seen-green` 同版本阳性对照（`E_NO_SEEN_GREEN`）+ `126/127` 映射 `unreadable`（且被 `--witness-fail` 拒收） | 硬拒（退出码 `1`） |
| （iii）局部个案冒充普遍/必然（模态越界） | 模态格 `necessary > model > general > cases/measured/unchanged > sorry`（`E_MODALITY_OVERCLAIM`） | 硬拒（退出码 `1`） |
| （iv）候选假设派生反证自身（循环论证） | Provenance DAG 传递继承 `assuming` 拦截 + `E_CIRCULAR_ONLY` / `E_USE_NOT_READY` | 确定性阻断 |
| （v）静默篡改规格、删 `.pins` 重 pin 或篡改日志 | `.pins` SHA-256 锁 + 只读 `--git-base <rev>` 信任锚 + `.obs.jsonl` 哈希链 + `praxis-core` + `read_back` 原子落盘 | 篡改硬拒（**退出码 `3`**） |
| （vi）级联污染、模糊越权、数量篡改与代码标识泄漏 | 迭代堆栈 `AdmittedProgram` BFS 污点隔离 + `Determinacy::Vague` 最小区分场景 + 结构级 `The Net` + 双语与 5 类形态代码泄漏防火墙 | 隔离/待拍板/硬拒（`E_HANDBACK_NET_MISMATCH`） |
