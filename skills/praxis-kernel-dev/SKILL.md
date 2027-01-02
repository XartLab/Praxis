---
name: praxis-kernel-dev
description: 面向 Praxis（PX 0.6）内核与 CLI 贡献者的专责开发技能：严守零外部依赖、零 unsafe、内核零 I/O、净室参考复核器（ref_oracle）对等、4 处 TrustedAdmission 审计红线、无新增递归、Gate 9 变异体编写与 Gate 10 离线秒级编译预算。
---

# Praxis（PX 0.6）内核开发专责手册

本技能适用于修改 `crates/praxis-kernel/`、`crates/praxis-core/`、`src/`、`tests/` 或 `devloop.sh` 的贡献者。任何破坏 TCB 最小性、净室对等性或离线编译预算的改动一律拒收。

## 1. 不可妥协的 7 条架构铁律

1. **零外部依赖锁死**：`Cargo.toml`、`crates/praxis-kernel/Cargo.toml`、`crates/praxis-core/Cargo.toml`、`crates/praxis-tools/Cargo.toml` 保持 `version = "0.6.0"`；`Cargo.lock` 只能包含 `praxis`、`praxis-kernel`、`praxis-core`、`praxis-tools` 四个本地包（Gate 2g + Gate 10a 硬拦）。
2. **零 `unsafe` 与溢出保护**：所有 crate 顶层保留 `#![forbid(unsafe_code)]`，根 `Cargo.toml` 保留 `[profile.release] overflow-checks = true`，全仓 `-D warnings` 零警告。
3. **内核绝对零 I/O**：`crates/praxis-kernel/src/` 禁止出现 `std::fs`、`std::process`、`std::net`、`std::env` 或 `std::time`；所有文件/进程/环境/时间采集留在 `src/runner.rs` 或 `src/main.rs`，通过纯数据结构传入内核。
4. **双核物理隔离与净室对等**：
   - `crates/praxis-core` 只能依赖 `praxis-kernel`，禁止引用 CLI/`runner`/`render`；
   - 凡在 `crates/praxis-kernel/src/praxis.rs` 新增或修改任一健全性规则，**必须同步写入** `crates/praxis-core/src/ref_oracle.rs`，并在 `crates/praxis-core/tests/algebraic_laws_and_oracle.rs` 扩展随机差分对拍（要求 10,000+ 次试跑 0 分歧）。
5. **信任放行与断言登记表**：
   - `TrustedAdmission::granted_by_user(` 全仓严格锁定在 `crates/praxis-kernel/src/praxis.rs` 的精确 4 处（Gate 4 硬拦），新增放行必须先更新威胁模型并经人类审批；
   - 新增 `debug_assert!` / `cfg!(debug_assertions)` 必须同步登记 `docs/DEBUG_ONLY_CHECKS.md`（Gate 3）；
   - 新增递归函数须优先改写为显式栈迭代（`gate`/`praxis`/`obs`/`mutate`/`vet`/`ref_oracle` 保持 **0 递归**）；若确有结构受界递归，必须同步登记 `docs/RECURSION_AUDIT.md`（Gate 5）。
6. **错误码与技能零漂移**：
   - 任何生产代码新增或删除的 `E_*` 诊断码，必须同步更新 `skills/praxis/references/errors.md`（Gate 7b 双向强检）；
   - 任何 `skills/*/SKILL.md` 保持 `<= 260L`、`AGENTS.md <= 20L`，且与 `praxis skill show <name>` 字节一致。
7. **离线秒级编译预算**：严禁引入过程宏、重型解析器或外部 crate；Gate 10 强制冷编译 `<= 15.0s`、热增量重编 `<= 3.0s`。

## 2. 新增内核不变量的 6 步标准落地流程

1. **先写纯逻辑与向后兼容契约**：在 `crates/praxis-kernel/src/` 实现纯函数；扩展 `ObservationRecord` 等持久化格式时，空默认值必须省略序列化并保持既有 Phase 1–4 `.obs.jsonl` 哈希链字节兼容。
2. **同步净室参考裁决器**：在 `crates/praxis-core/src/ref_oracle.rs` 以独立清晰逻辑镜像实现该规则，确保 `praxis-core --cross-check` 不产生退出码 `4`。
3. **编写端到端测试与随机性质测试**：在 `tests/` 覆盖正向、对抗、边界与零误报用例；在 `crates/praxis-core/tests/algebraic_laws_and_oracle.rs` 加入随机差分验证。
4. **添加 Gate 9 干净编译内核变异体**：
   - 在 `devloop.sh` 的 Gate 9 列表中追加 `M<N>_<name>`；
   - 替换锚点必须在目标文件中**精确匹配 1 次**，且变异后在 `RUSTFLAGS="-D warnings"` 下**干净编译**（无未使用变量警告）并被指定测试稳定击杀；
   - **切勿意外破坏既有变异体锚点**（例如 `praxis.rs` 中 `M3`/`M4` 的 `} else if opts.require_obs_log {` 精确单匹配）。
5. **更新文档与自举契约**：同步 `skills/praxis/references/errors.md`、`docs/SOUNDNESS_RECORD.md`；如改动命中 `praxis.px` 的受控 `scope`，须在 `--clean-env` 下重跑受影响 `subject` 观测并重检 `praxis check`/`handback`/`vet`/`praxis-core --cross-check`。
6. **运行全量门禁并验证编译预算**：
   ```bash
   ./devloop.sh              # 完整 10 道门禁（改动内核/锁文件/门禁前必跑）
   ./devloop.sh --stress     # 大型内核改动加跑 100,000 次 --release 双核差分压测
   ```

## 3. 禁止事项与停止条件

- 禁止在环境中残留 `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS`（Gate 1 会直接拒收）；
- 禁止用 `--quick` 或 `--affected` 冒充发布级全量门禁；
- 禁止伪造 `r_first_glance_blind` 等未实证关闭的 `sorry` 缺口；
- 全量 10 道门禁全部通过且零警告后，回报实测测试数、变异体杀伤率、冷热编译耗时与修改文件清单即停止。
