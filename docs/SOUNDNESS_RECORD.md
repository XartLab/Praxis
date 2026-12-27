# Praxis（`PX 0.5`）健全性公开台账（Soundness Record）

> 对标 AnTT `soundness-record.md`：本台账只记录**经代码与实机测试验证**的内核不变量、历史缺口修复记录、以及 `./devloop.sh` 自动突变杀伤实测；未完成或未实测项绝不写入“已通过”。

---

## 1. 内核硬不变量清单（`I1`–`I12`）

| 编号 | 内核不变量 | 强制实现位置 | 验证测试覆盖 |
|---|---|---|---|
| **I1** | 纯净零 I/O TCB：`crates/praxis-kernel` 零外部 crate、零 `unsafe`、零 `std::fs`/`std::process`/`std::net` | `crates/praxis-kernel/src/lib.rs` + `./devloop.sh` Gate 2 | `./devloop.sh` Gate 2 静态扫描 |
| **I2** | 独立极小复核器隔离：`praxis-core` 仅依赖 `praxis-kernel`，编译期禁止依赖 CLI/`runner`/`render` | `crates/praxis-core/Cargo.toml` + `src/main.rs` | `./devloop.sh` Gate 2c + `hardening_rattle_ssot::m1_m2_*` |
| **I3** | 单点放行审计：`TrustedAdmission::granted_by_user` 全仓仅 3 处白名单调用点，任一触发必强制 `clean = false` | `crates/praxis-kernel/src/trust.rs` + `praxis.rs`（行 556、1190、1228） | `./devloop.sh` Gate 4 + `hardening_rattle_ssot::m1_m2_*`、`m4_m6_*` |
| **I4** | 防空检查与防伪绿：拦截 `E_NO_RELATION`、`E_EMPTY_CHECK`、`E_EMPTY_ARTIFACT`、`E_EMPTY_FAMILY`、`E_LEAN_SORRY`、`E_UNREADABLE_AS_HOLD`、`E_UNBOUND_CLAIM` | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::p1_*`、`mutation_i_*`、`mutation_vi_*` |
| **I5** | 反伪红阳性基线：`outcome=red` 支持性声明必须具备同 `subject`、同 `rev` 的正常 `green` 基线（`E_NO_SEEN_GREEN`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_ii_*` |
| **I6** | 模态格单调上界：局部 `cases`/`measured` 不可冒充 `general`/`model`/`necessary`（`E_MODALITY_OVERCLAIM`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_iii_*` |
| **I7** | 反循环论证与冲突核精确性：`assuming` 传递阻断 + 有限世界 MUS/MCS 精确对偶与敏感度 | `crates/praxis-kernel/src/history.rs`、`eval.rs` | `kernel_v04` 14 项（含 200 次随机对拍 + 120 次探针对拍）+ `kernel_v05::mutation_iv_*` |
| **I8** | 防篡改锁与哈希链完整性：`.pins` 漂移或 `.obs.jsonl` 单字节篡改一律返回退出码 `3`；写盘全走 `write_temp -> read_back -> atomic rename` | `crates/praxis-kernel/src/pin.rs`、`obs.rs` + `src/runner.rs`、`pin.rs` | `kernel_v05::mutation_v_*` + `hardening_rattle_ssot::m1_m2_*` |
| **I9** | 加密实证新鲜度：`.obs.jsonl` 中 `command_sha256` 或 `artifact_sha256` 漂移必报 `E_STALE_OBSERVATION`；`--require-obs-log` 硬拒纸面绿灯（`E_UNVERIFIED_CLAIM_LOG`） | `crates/praxis-kernel/src/praxis.rs` | `hardening_rattle_ssot::m1_m2_*` |
| **I10** | 名义门禁与 BFS 污点隔离：`AdmittedProgram` 拦依赖环（`E_DEPENDENCY_CYCLE`），上游失效沿 `depends` 仅阻断传递下游并给完整 `root_cause_chain`，独立健康分支照常评估 | `crates/praxis-kernel/src/gate.rs` + `praxis.rs` | `hardening_rattle_ssot::m5_*` |
| **I11** | `vague` 阻断与最小区分场景：`determinacy=vague` 未经人类 `decide` 恒为 `VagueUndecided`，自动借 `inquire` 生成最小区分场景交人拍板 | `crates/praxis-kernel/src/praxis.rs` + `inquire.rs` | `hardening_rattle_ssot::m6_vague_*` |
| **I12** | `The Net` 双向回读与语义演进诚实分层：`verify_handback_net` 拦漏项/越权词/未豁免黑话；`praxis diff` 严格区分 `Equivalent` 与 `SampledEquivalent` 并仅沿退化/破坏变更追算 `affected_downstream` | `crates/praxis-kernel/src/render.rs`、`diff.rs` | `hardening_rattle_ssot::m3_*`、`m6_semantic_diff_*` |

---

## 2. 历史自检暴露缺口与处置台账

| 发现日期 | 缺口编号 | 问题描述 | 状态 | 处置与实证依据 |
|---|---|---|---|---|
| 2026-12-27 | `GAP-01` | 旧版单 crate 将零 I/O 核心与 CLI/文件/进程 I/O 混排，且 `--allow-spec-edit` 缺少单点令牌与 `clean=false` 强制降级 | **已关闭** | 拆分为 `praxis-kernel`（零 I/O）+ `praxis-core`（独立复核器）+ `praxis`；`TrustedAdmission::granted_by_user` 白名单审计（3 处）与 `.verdict.axioms` 上线 |
| 2026-12-27 | `GAP-02` | `praxis.px` 首次自测暴露：`.px` 可手写 `outcome=green` 绕过 `praxis observe`，且无实时产物/命令新鲜度校验 | **已关闭** | 新增 `obs_hash` 绑定、`--require-obs-log` 硬门禁（`E_UNVERIFIED_CLAIM_LOG`）、实时 `command_sha256`/`artifact_sha256` 校验（`E_STALE_OBSERVATION`）与 `read_back` 原子落盘 |
| 2026-12-27 | `GAP-03` | `handback` 渲染后无回读自检，且默认黑话表仅含 25 个英文词，放行常见中文工程黑话 | **部分关闭（已诚实降格定性）** | 上线 `The Net`（`verify_handback_net`）与 23 词中文黑话 lint；同时已在 `docs/THREAT_MODEL.md` 明确指出静态词表可被近义词/结构性表述绕过，非完备防线 |
| 2026-12-27 | `GAP-04` | 独立读者第一眼盲评对照实验尚未在真实多文件任务上开展 | **开放（诚实保留 `sorry`）** | 在 `praxis.px` 中保留 `r_first_glance_blind` 为 `modality=sorry, verdict=sorry`，绝不伪绿 |

---

## 3. `./devloop.sh` 全量实测与 8/8 自动突变测试记录

测试环境：`rustc 1.101.0` / `cargo 1.101.0`（离线，`RUSTFLAGS="-D warnings"`，`[profile.release] overflow-checks = true`，0 外部 crate，0 `unsafe`）。

### 3.1 测试集通过统计
- `tests/kernel_v04.rs`：`14 passed; 0 failed`（含 200 次 MUS/MCS 随机对拍 + 120 次探针策略对拍）
- `tests/kernel_v05.rs`：`9 passed; 0 failed`（六类反作弊变异 + 历史重读 + 现实破损 + CLI pin/replay）
- `tests/hardening_rattle_ssot.rs`：`6 passed; 0 failed`（M1–M6 端到端与对抗负向测试）
- **总计：`29 / 29` 通过（0 warnings）**

### 3.2 内核自动突变测试（Gate 8：均须先通过 `-D warnings` 干净编译，再由测试集运行时击杀）

| 序号 | 突变体名称 | 注入破坏目标（`crates/praxis-kernel/src/`） | 击杀状态 | 击杀测试集 |
|---|---|---|---|---|
| 1 | `M1_empty_check_bypass` | 禁用 `is_noop_command` 空命令拦截（`praxis.rs`） | **KILLED** | `kernel_v05` |
| 2 | `M2_obs_chain_tamper_bypass` | 禁用 `.obs.jsonl` `record_hash` 篡改复算校验（`obs.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 3 | `M3_stale_obs_bypass` | 禁用 `obs_hash` 实时 `command_sha256`/`artifact_sha256` 过期检测（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 4 | `M4_require_obs_log_bypass` | 禁用 `--require-obs-log` 无日志纸面绿灯硬拒（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 5 | `M5_seen_green_bypass` | 禁用 `E_NO_SEEN_GREEN` 反伪红阳性基线校验（`praxis.rs`） | **KILLED** | `kernel_v05` |
| 6 | `M6_bfs_taint_isolation_bypass` | 禁用 `AdmittedProgram` BFS 下游污点隔离传播（`gate.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 7 | `M7_vague_lock_bypass` | 禁用 `Determinacy::Vague` 未拍板阻断（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 8 | `M8_the_net_bypass` | 禁用 `verify_handback_net` 非保住关系漏报检测（`render.rs`） | **KILLED** | `hardening_rattle_ssot` |

- **突变杀伤率：`8 / 8`（`100%`）**；`./devloop.sh --quick` 跳过 Gate 8 时末行强制输出 `QUICK_SKIP: kernel-mutation-tests`。
- **确定性复现（Gate 7）**：`examples/v05/{delegated_release,historicity_and_broke,tdx_conflict_grounded}.px` 在 `check --json`、`handback --full` 与 `praxis-core` 两次独立运行下输出字节 `diff` 均为 `0` 字节。
- **Skill 活例同步（Gate 6）**：从 `skills/praxis/SKILL.md` 自动抽取的 Worked Example 同步通过 `praxis check --strict-jargon`、`praxis handback --strict-jargon`（`The Net`）与 `praxis-core`。
