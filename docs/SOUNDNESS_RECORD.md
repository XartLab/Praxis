# Praxis（`PX 0.5`）健全性公开台账（Soundness Record）

> 对标 AnTT `soundness-record.md`：本台账只记录**经代码与实机测试验证**的内核不变量、历史缺口修复记录、以及 `./devloop.sh` 自动突变杀伤实测；未完成或未实测项绝不写入“已通过”。

---

## 1. 内核硬不变量清单（`I1`–`I16`）

| 编号 | 内核不变量 | 强制实现位置 | 验证测试覆盖 |
|---|---|---|---|
| **I1** | 纯净零 I/O TCB：`crates/praxis-kernel` 零外部 crate、零 `unsafe`、零 `std::fs`/`std::process`/`std::net` | `crates/praxis-kernel/src/lib.rs` + `./devloop.sh` Gate 2 | `./devloop.sh` Gate 2 静态扫描 |
| **I2** | 独立极小复核器隔离：`praxis-core` 仅依赖 `praxis-kernel`，编译期禁止依赖 CLI/`runner`/`render` | `crates/praxis-core/Cargo.toml` + `src/main.rs` | `./devloop.sh` Gate 2c + `hardening_rattle_ssot` + `fuzz_and_phase2` |
| **I3** | 单点放行审计：`TrustedAdmission::granted_by_user` 全仓仅 4 处白名单调用点（`SpecEditBypass`、`GitAnchorBypass`、2 处 `UnloggedPaperGreen`），任一触发必强制 `clean = false` | `crates/praxis-kernel/src/trust.rs` + `praxis.rs`（行 760、781、1483、1521） | `./devloop.sh` Gate 4 + `hardening_rattle_ssot` + `fuzz_and_phase2::p2_2_*` |
| **I4** | 防空检查与防伪绿：拦截 `E_NO_RELATION`、`E_EMPTY_CHECK`、`E_EMPTY_ARTIFACT`、`E_EMPTY_FAMILY`、`E_LEAN_SORRY`、`E_UNREADABLE_AS_HOLD`、`E_UNBOUND_CLAIM` | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::p1_*`、`mutation_i_*`、`mutation_vi_*` |
| **I5** | 反伪红阳性基线：`outcome=red` 支持性声明必须具备同 `subject`、同 `rev` 的正常 `green` 基线（`E_NO_SEEN_GREEN`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_ii_*` |
| **I6** | 模态格单调上界：局部 `cases`/`measured` 不可冒充 `general`/`model`/`necessary`（`E_MODALITY_OVERCLAIM`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_iii_*` |
| **I7** | 反循环论证与冲突核精确性：`assuming` 传递阻断 + 有限世界 MUS/MCS 精确对偶与敏感度 | `crates/praxis-kernel/src/history.rs`、`eval.rs` | `kernel_v04` 14 项（含 200 次随机对拍 + 120 次探针对拍）+ `kernel_v05::mutation_iv_*` |
| **I8** | 防篡改锁与哈希链完整性：`.pins` 漂移或 `.obs.jsonl` 单字节篡改一律退出码 `3`；写盘全走 `write_temp -> read_back -> atomic rename` | `crates/praxis-kernel/src/pin.rs`、`obs.rs` + `src/runner.rs`、`pin.rs` | `kernel_v05::mutation_v_*` + `hardening_rattle_ssot::m1_m2_*` |
| **I9** | 加密实证新鲜度：`.obs.jsonl` 中 `command_sha256`、`artifact_sha256` 或 `scope_sha256` 漂移必报 `E_STALE_OBSERVATION` 并 BFS 隔离下游；`--require-obs-log` 硬拒纸面绿灯（`E_UNVERIFIED_CLAIM_LOG`） | `crates/praxis-kernel/src/praxis.rs`、`obs.rs` | `hardening_rattle_ssot::m1_m2_*` + `fuzz_and_phase2::p2_1_*` |
| **I10** | 名义门禁与迭代堆栈 BFS 污点隔离：`AdmittedProgram` 用显式堆栈迭代 DFS 拦依赖环（`E_DEPENDENCY_CYCLE`，2,000+ 节点无栈溢出），上游失效沿 `depends` 仅阻断传递下游并给完整 `root_cause_chain` | `crates/praxis-kernel/src/gate.rs` + `praxis.rs` | `hardening_rattle_ssot::m5_*` + `fuzz_and_phase2::p2_5_*` |
| **I11** | `vague` 阻断与最小区分场景：`determinacy=vague` 未经人类 `decide` 恒为 `VagueUndecided`，自动借 `inquire` 生成最小区分场景交人拍板 | `crates/praxis-kernel/src/praxis.rs` + `inquire.rs` | `hardening_rattle_ssot::m6_vague_*` |
| **I12** | 结构级 `The Net` 与语义演进诚实分层：`verify_handback_net` 核对开头 `M/N` 汇总数、分区条数、禁止非 `Held` 混入已保住区、禁止越权词与黑话/代码标识泄漏；`praxis diff` 区分 `Equivalent` 与 `SampledEquivalent` | `crates/praxis-kernel/src/render.rs`、`diff.rs` | `hardening_rattle_ssot::m3_*`、`m6_*` + `fuzz_and_phase2::p2_4_*` |
| **I13** | 多文件源码集合绑定与改前契约：`subject.scope=[...]` 拒绝越界/空匹配（`E_INVALID_SCOPE`），纯内核计算 `scope_sha256`；`praxis contract --file` 改前反查受控关系、取消代价与下游链 | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `src/praxis.rs` | `fuzz_and_phase2::p2_1_*` |
| **I14** | 只读 Git 基线信任锚：`--git-base <rev>` 通过只读 `git show` 与 `compute_spec_pins_pure` 比对，删 `.pins` 重 pin 仍退出码 `3`；显式 `--allow-spec-edit` 强制登记 `GitAnchorBypass†` 与 `clean=false` | `crates/praxis-kernel/src/pin.rs`、`praxis.rs` + `crates/praxis-core/src/main.rs` | `fuzz_and_phase2::p2_2_*` |
| **I15** | 对称反空壳双见证门禁：`probe_fail` + `praxis observe --witness-fail` 拒收 `exit 0` 与 `126/127 Unreadable`；`claim.seen_red` 绑定真实 `Outcome::Red` 记录与当前 `scope_sha256`；`--require-seen-red` 硬拒缺失/造假（`E_NO_SEEN_RED`） | `crates/praxis-kernel/src/praxis.rs` + `src/runner.rs` | `fuzz_and_phase2::p2_3_*` |
| **I16** | 5 类形态级代码泄漏拦截与畸形输入零崩溃：`scan_jargon` 检测 `--flag`/`E_*`/`::`/源码路径、`snake_case`、`camelCase`/`PascalCase` 且对自然中英文零误报；500 轮确定性畸形 `.px`/`.obs.jsonl`/`.pins` 模糊测试 0 panic | `crates/praxis-kernel/src/praxis.rs` | `fuzz_and_phase2::p2_4_*`、`p2_5_*` |

---

## 2. 历史自检暴露缺口与处置台账

| 发现日期 | 缺口编号 | 问题描述 | 状态 | 处置与实证依据 |
|---|---|---|---|---|
| 2026-12-27 | `GAP-01` | 旧版单 crate 将零 I/O 核心与 CLI/文件/进程 I/O 混排，且 `--allow-spec-edit` 缺少单点令牌与 `clean=false` 强制降级 | **已关闭** | 拆分为 `praxis-kernel`（零 I/O）+ `praxis-core`（独立复核器）+ `praxis`；`TrustedAdmission::granted_by_user` 白名单审计（4 处）与 `.verdict.axioms` 上线 |
| 2026-12-27 | `GAP-02` | `praxis.px` 首次自测暴露：`.px` 可手写 `outcome=green` 绕过 `praxis observe`，且无实时产物/命令新鲜度校验 | **已关闭** | 新增 `obs_hash` 绑定、`--require-obs-log` 硬门禁（`E_UNVERIFIED_CLAIM_LOG`）、实时摘要校验（`E_STALE_OBSERVATION`）与 `read_back` 原子落盘 |
| 2026-12-27 | `GAP-03` | `handback` 渲染后缺乏结构级回读且仅依赖静态小词表，容易放行代码标识符与篡改后的数量摘要 | **已大幅收口（语义近义词边界已诚实登记）** | 第二阶段升级结构级 `The Net`（校验开头 `M/N` 与各分区条数/归属）并叠加 5 类受控形态代码泄漏检测；自然语言语义近义词绕过边界仍诚实登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-04` | 独立读者第一眼盲评对照实验尚未在真实多文件任务上开展 | **开放（诚实保留 `sorry`）** | 在 `praxis.px` 中保留 `r_first_glance_blind` 为 `modality=sorry, verdict=sorry`，绝不伪绿 |
| 2026-12-27 | `GAP-05` | 单文件 `artifact` 无法覆盖多文件真实工程源码改动，导致改完源码未重测仍可沿用旧绿灯 | **已关闭（第二阶段 P2-1）** | 上线 `subject.scope=[...]` + 纯内核 `scope_sha256` 绑定 + `E_INVALID_SCOPE` + `praxis contract --file` 改前契约反查 |
| 2026-12-27 | `GAP-06` | 同机写权限下代理可直接删除 `.pins` 并重跑 `praxis pin` 绕过本地规格锁 | **已关闭（第二阶段 P2-2）** | 上线只读 `--git-base <rev>` 信任锚（`praxis` + `praxis-core` 均退出码 `3`）及只读 CI 模板 `.github/workflows/praxis-core.yml` |
| 2026-12-27 | `GAP-07` | 非内置黑名单的语义空壳测试（永远 `exit 0`）此前缺乏内核级机械拦截 | **已大幅收口（第二阶段 P2-3）** | 上线 `probe_fail` + `praxis observe --witness-fail` + `claim.seen_red` + `--require-seen-red`（`E_NO_SEEN_RED` / `NO_SEEN_RED_WITNESS†`）；串通假探针人工审计边界已登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-08` | 依赖环检测使用递归 DFS，在极深依赖图下存在栈溢出隐患，且缺乏畸形输入模糊压测 | **已关闭（第二阶段 P2-5）** | `gate.rs` 改为显式堆栈迭代 DFS，2,000 节点深链/深环实测通过 + 500 轮确定性模糊测试 0 panic |

---

## 3. `./devloop.sh` 全量实测与 16/16 自动突变测试记录

测试环境：`rustc 1.101.0` / `cargo 1.101.0`（离线，`RUSTFLAGS="-D warnings"`，`[profile.release] overflow-checks = true`，0 外部 crate，0 `unsafe`）。

### 3.1 测试集通过统计
- `tests/kernel_v04.rs`：`14 passed; 0 failed`（含 200 次 MUS/MCS 随机对拍 + 120 次探针策略对拍）
- `tests/kernel_v05.rs`：`9 passed; 0 failed`（六类反作弊变异 + 历史重读 + 现实破损 + CLI pin/replay）
- `tests/hardening_rattle_ssot.rs`：`6 passed; 0 failed`（第一阶段 M1–M6 端到端与对抗负向测试）
- `tests/fuzz_and_phase2.rs`：`5 passed; 0 failed`（第二阶段 P2-1..P2-5 端到端测试 + 500 轮畸形输入模糊测试 + 2,000 节点深层 DAG/环路压测）
- **总计：`34 / 34` 通过（0 warnings）**

### 3.2 内核自动突变测试（Gate 8：均须先通过 `-D warnings` 干净编译，再由测试集运行时击杀）

| 序号 | 突变体名称 | 注入破坏目标（`crates/praxis-kernel/src/`） | 击杀状态 | 击杀测试集 |
|---|---|---|---|---|
| 1 | `M1_empty_check_bypass` | 禁用 `is_noop_command` 空命令拦截（`praxis.rs`） | **KILLED** | `kernel_v05` |
| 2 | `M2_obs_chain_tamper_bypass` | 禁用 `.obs.jsonl` `record_hash` 篡改复算校验（`obs.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 3 | `M3_stale_obs_bypass` | 禁用 `obs_hash` 实时 `command_sha256`/`artifact_sha256`/`scope_sha256` 过期检测（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 4 | `M4_require_obs_log_bypass` | 禁用 `--require-obs-log` 无日志纸面绿灯硬拒（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 5 | `M5_seen_green_bypass` | 禁用 `E_NO_SEEN_GREEN` 反伪红阳性基线校验（`praxis.rs`） | **KILLED** | `kernel_v05` |
| 6 | `M6_bfs_taint_isolation_bypass` | 禁用 `AdmittedProgram` BFS 下游污点隔离传播（`gate.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 7 | `M7_vague_lock_bypass` | 禁用 `Determinacy::Vague` 未拍板阻断（`praxis.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 8 | `M8_the_net_overclaim_bypass` | 禁用 `verify_handback_net` 越权完成短语拦截（`render.rs`） | **KILLED** | `hardening_rattle_ssot` |
| 9 | `M9_scope_sha256_stale_bypass` | 禁用 `scope_sha256` 多文件源码漂移检测（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 10 | `M10_invalid_scope_bypass` | 禁用 `E_INVALID_SCOPE` 越界/空范围拦截（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 11 | `M11_git_anchor_bypass_audit_omission` | 禁用 `GitAnchorBypass` 单点 `TrustedAdmission` 登记（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 12 | `M12_spec_pins_empty_bypass` | 将 `compute_spec_pins_pure` 替换为空映射以绕过 `--git-base`（`pin.rs`） | **KILLED** | `fuzz_and_phase2` |
| 13 | `M13_require_seen_red_bypass` | 禁用 `--require-seen-red` 缺失 `seen_red` 硬拒（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 14 | `M14_seen_red_outcome_validation_bypass` | 禁用 `seen_red` 必须指向 `Outcome::Red` 的校验（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 15 | `M15_morphological_code_leak_bypass` | 禁用 `camelCase`/`PascalCase` 形态级代码泄漏检测（`praxis.rs`） | **KILLED** | `fuzz_and_phase2` |
| 16 | `M16_the_net_opening_count_bypass` | 禁用 `The Net` 开头 `M/N` 数量汇总篡改检测（`render.rs`） | **KILLED** | `fuzz_and_phase2` |

- **突变杀伤率：`16 / 16`（`100%`）**；`./devloop.sh --quick` 跳过 Gate 8 时末行强制输出 `QUICK_SKIP: kernel-mutation-tests`。
- **确定性复现（Gate 7）**：`examples/v05/{delegated_release,historicity_and_broke,tdx_conflict_grounded}.px` 在 `check --json`、`handback --full` 与 `praxis-core` 两次独立运行下输出字节 `diff` 均为 `0` 字节。
- **Skill 活例同步（Gate 6）**：从 `skills/praxis/SKILL.md` 自动抽取的 Worked Example 同步通过 `praxis check --strict-jargon`、`praxis handback --strict-jargon`（`The Net`）与 `praxis-core`。
