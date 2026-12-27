# Praxis (`PX`)

一个零外部依赖的纯 Rust 形式化内核（`#![forbid(unsafe_code)]`），从**实践性、历史性与人的生存方式**出发，解决劳动委托给 Agent 之后“人把握不了自己做出来的东西”的根本问题。

## 核心理论（请先读此文）

- **[`docs/THEORY.md`](docs/THEORY.md)** — **Praxis 唯一核心理论宪章**：从委托引发的四重断裂与实证证据出发，深入剖析 Lean、AEL（`0xff-ai/ael`）与 SSoT（`mouriya-s-lab/SSoT`）为何好用以及它们的共同认识论高墙，建立基于实践性、历史性与人的生存方式的理论地基，严格推导最小内核原语与可证伪实证门槛。

> **当前仓库状态说明**：早期 12 份分散、彼此矛盾的文档已从 `docs/` 清理（完整历史留存于 Git 标签 `archive/v0.3-gpt-legacy`）。当前 `src/` 下的纯 Rust `PX 0.4` 内核与 [`docs/KERNEL_SPEC_v04.md`](docs/KERNEL_SPEC_v04.md) 为理论整顿前的过渡基线，已按 `docs/THEORY.md` 第 4.3 节完成理论对齐审计，待理论宪章定稿后据此实施内核重构。

## 当前 `PX 0.4` 纯 Rust 内核基线（`src/`）

| 模块 | 职责 |
|---|---|
| `src/ir.rs` | 统一不可变中间表示（`Rational`、`Value`、`World`、`UseSpec`、`Event`、`Program`） |
| `src/parser.rs` | 统一词法与语法解析器 |
| `src/history.rs` | FIPS 180-4 SHA-256 内容寻址溯源 DAG、反循环论证守卫、撤回传播、人类 `commit` 隔离追踪 |
| `src/eval.rs` | 四态评估（`UNSUPPORTED` / `CONFLICT` + 精确 MUS/MCS / `READY` / `BREAKDOWN`）、反例见证对、撤回敏感性分析 |
| `src/inquire.rs` | 用途相对的最小探针（精确 minimax、自适应次模 EC²、批量最小覆盖、合法 `INDISTINGUISHABLE` 终止） |
| `src/main.rs` | 零依赖 CLI（`check`、`eval`、`inquire`、`sensitivity`、`trace`），支持文本与 `--json` |

## 快速运行（当前基线）

```bash
cargo test

cargo run -- check examples/v04/tdx_circular_guard.px
cargo run -- eval examples/v04/tdx_conflict_mus.px
cargo run -- inquire examples/v04/grasp323_61000_boundary.px --use identify_rule --mode adaptive
cargo run -- inquire examples/v04/tdx_leak_fraction.px --use Count --mode batch
cargo run -- trace examples/v04/tdx_circular_guard.px
```

## 历史实证档案（只读）

`docs/experiments/` 原样保留早期实证对照记录（`inheritance-01`、`use-02`、`pr-01`），作为新版本可证伪检验的反面与基线对照。
