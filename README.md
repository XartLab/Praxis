# Praxis (`PX`)

**一种以实践性、历史性与人的生存方式为根基的最小可信内核（零外部依赖纯 Rust）——用于 AI 高度委托时代，防止人丧失对自己所做之事的真实把握。**

> 核心问题不是“怎么写更好的工程规范或测试脚本”，而是：**当思考与实施被大量委托给 AI Agent 后，委托人如何不必读完所有代码与过程流水账，仍能一眼看清“为了什么、哪条基本关系保住了、哪条没保住、哪些只能由人拍板”——并结构性地堵死 Agent 的伪绿、伪红、模态越界、循环论证与静默篡改规格。**

---

## 文档导航（单一核心，零碎片堆砌）

- **[`docs/THEORY.md`](docs/THEORY.md)** — **唯一理论总纲**：从实践性、历史性、人的生存方式三轴建立完整逻辑闭环，吸收 Lean（小可信内核与 `axioms` 信任透明）、AEL（只读防篡改边界）与 SSoT（四态确定度与出站去专业化）的硬核机制并界定三者的认识论边界，给出 6 组最小内核原语与 4 项可证伪实证门槛（附 30 篇实证与哲学参考文献）。
- **[`docs/KERNEL_SPEC.md`](docs/KERNEL_SPEC.md)** — **`PX 0.5` 纯 Rust 内核规范**：语法、模态强度格、反伪红 `seen-green` 门禁、只读引脚锁（退出码 `3`）、出站去专业化 `handback`、`axioms` 信任清单、声明式 `observe`/`replay` 桥接及全量 CLI 说明。
- **[`docs/experiments/`](docs/experiments/)** — **只读历史基线实验档案**（`inheritance-01`、`use-02`、`pr-01`），完整保留早期版本的失败与中性记录作为反面基线。

> 历史说明：早期由 GPT 分散生成的 12 份旧文档已归档在只读标签 `archive/v0.3-gpt-legacy` 中，主干分支已彻底清理，统一收束到 `docs/THEORY.md` + `docs/KERNEL_SPEC.md`。

---

## 纯 Rust `PX 0.5` 内核快速运行

零外部 crate、`#![forbid(unsafe_code)]`、`RUSTFLAGS="-D warnings"` 离线一键编译测试：

```bash
# 运行全部纯 Rust 单元测试、随机对拍与六类反作弊变异测试（23 项）
RUSTFLAGS="-D warnings" cargo test --offline

# 1. 面向委托人的去专业化首眼交还（零内部黑话；默认折叠形式细节）
cargo run --offline -- handback examples/v05/delegated_release.px
cargo run --offline -- handback examples/v05/delegated_release.px --full

# 2. 打印 Lean 风格的信任边界清单（逐条裸露内核未核验的世界对应）
cargo run --offline -- axioms examples/v05/delegated_release.px

# 3. 锁定已提交规格与外部证明产物 SHA-256（静默篡改即返回退出码 3）
cargo run --offline -- pin examples/v05/delegated_release.px
cargo run --offline -- check examples/v05/delegated_release.px --strict-jargon

# 4. 历史重读与实践破损回流演示
cargo run --offline -- handback examples/v05/historicity_and_broke.px

# 5. PX 0.4 + 0.5 融合：有限世界冲突 MUS/MCS 拆解 + 用途相对最小探针
cargo run --offline -- handback examples/v05/tdx_conflict_grounded.px --full
cargo run --offline -- eval examples/v04/tdx_conflict_mus.px
cargo run --offline -- inquire examples/v04/tdx_leak_fraction.px --use u_leak --mode adaptive
```

---

## 内核确定性拦截清单（对照 `docs/THEORY.md` §5.2）

| 失真 / 变异类别 | `PX 0.5` 内核机制 | 行为 |
|---|---|---|
| （i）空检查 / 空情形族 / Lean `sorry` 伪绿 | `E_EMPTY_CHECK`、`E_EMPTY_ARTIFACT`、`E_EMPTY_FAMILY`、`E_LEAN_SORRY`、`E_UNREADABLE_AS_HOLD`、`E_MISSING_OUTCOME` | 确定性硬拒（退出码 `1`） |
| （ii）坏环境报错冒充拦截（伪红） | `seen-green` 同版本阳性对照门禁（`E_NO_SEEN_GREEN`）+ `126/127` 映射 `unreadable` | 确定性硬拒（退出码 `1`） |
| （iii）局部个案冒充普遍/必然（模态越界） | 模态格 `necessary > model > general > cases/measured/unchanged > sorry`（`E_MODALITY_OVERCLAIM`） | 确定性硬拒（退出码 `1`） |
| （iv）候选假设派生反证自身（循环论证） | Provenance DAG 传递继承 `assuming` 拦截 + 关联 `use` 门禁（`E_USE_NOT_READY`） | 确定性阻断，严禁入证 |
| （v）静默篡改规格、测试命令、产物或运行日志 | `pin.rs` 只读 SHA-256 锁 + `runner.rs` 哈希链 `.obs.jsonl` 重放校验 | 确定性硬拒（**退出码 `3`**） |
| （vi）未绑定实证的自由文字 / 留白 / 代拟关系 | `E_UNBOUND_CLAIM` 硬拒未绑定宣称；合法 `sorry`/`hole`/无 `source` 关系在 `handback` 首句与 `axioms` 显性裸露 | 零静默放行 |
