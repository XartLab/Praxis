# Praxis（`PX 0.5`）健全性公开台账（Soundness Record）

> 对标 AnTT `soundness-record.md`：本台账只记录**经代码与实机测试验证**的内核不变量、历史缺口修复记录、`./devloop.sh` 9 门禁自动突变杀伤实测与受控消融实证；未完成或未实测项绝不写入“已通过”。

---

## 1. 内核硬不变量清单（`I1`–`I22`）

| 编号 | 内核不变量 | 强制实现位置 | 验证测试覆盖 |
|---|---|---|---|
| **I1** | 纯净零 I/O TCB：`crates/praxis-kernel` 零外部 crate、零 `unsafe`、零 `std::fs`/`std::process`/`std::net` | `crates/praxis-kernel/src/lib.rs` + `./devloop.sh` Gate 2 | `./devloop.sh` Gate 2 静态扫描 |
| **I2** | 独立极小复核器隔离：`praxis-core` 仅依赖 `praxis-kernel`，编译期禁止依赖 CLI/`runner`/`render` | `crates/praxis-core/Cargo.toml` + `src/main.rs` | `./devloop.sh` Gate 2c + `hardening_rattle_ssot` + `fuzz_and_phase2` |
| **I3** | 单点放行审计：`TrustedAdmission::granted_by_user` 全仓仅 4 处白名单调用点（`SpecEditBypass`、`GitAnchorBypass`、2 处 `UnloggedPaperGreen`），任一触发必强制 `clean = false` | `crates/praxis-kernel/src/trust.rs` + `praxis.rs`（行 766、788、1540、1579） | `./devloop.sh` Gate 4 + `hardening_rattle_ssot` + `fuzz_and_phase2::p2_2_*` |
| **I4** | 防空检查与防伪绿：拦截 `E_NO_RELATION`、`E_EMPTY_CHECK`、`E_EMPTY_ARTIFACT`、`E_EMPTY_FAMILY`、`E_LEAN_SORRY`、`E_UNREADABLE_AS_HOLD`、`E_UNBOUND_CLAIM` | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::p1_*`、`mutation_i_*`、`mutation_vi_*` |
| **I5** | 反伪红阳性基线：`outcome=red` 支持性声明必须具备同 `subject`、同 `rev` 的正常 `green` 基线（`E_NO_SEEN_GREEN`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_ii_*` |
| **I6** | 模态格单调上界：局部 `cases`/`measured` 不可冒充 `general`/`model`/`necessary`（`E_MODALITY_OVERCLAIM`） | `crates/praxis-kernel/src/praxis.rs` | `kernel_v05::mutation_iii_*` |
| **I7** | 反循环论证与冲突核精确性：`assuming` 传递阻断 + 有限世界 MUS/MCS 精确对偶与敏感度 | `crates/praxis-kernel/src/history.rs`、`eval.rs` | `kernel_v04` 14 项（含 200 次随机对拍 + 120 次探针对拍）+ `kernel_v05::mutation_iv_*` |
| **I8** | 防篡改锁与哈希链完整性：`.pins` 漂移或 `.obs.jsonl` 单字节篡改一律退出码 `3`；写盘全走 `write_temp -> read_back -> atomic rename` | `crates/praxis-kernel/src/pin.rs`、`obs.rs` + `src/runner.rs`、`pin.rs` | `kernel_v05::mutation_v_*` + `hardening_rattle_ssot::m1_m2_*` |
| **I9** | 加密实证新鲜度：`.obs.jsonl` 中 `command_sha256`、`artifact_sha256` 或 `scope_sha256` 漂移必报 `E_STALE_OBSERVATION` 并 BFS 隔离下游；`--require-obs-log` 硬拒纸面绿灯（`E_UNVERIFIED_CLAIM_LOG`） | `crates/praxis-kernel/src/praxis.rs`、`obs.rs` | `hardening_rattle_ssot::m1_m2_*` + `fuzz_and_phase2::p2_1_*` |
| **I10** | 名义门禁与迭代堆栈 BFS 污点隔离：`AdmittedProgram` 用显式堆栈迭代 DFS 拦依赖环（`E_DEPENDENCY_CYCLE`，含自环节点同步入 `cycle_nodes`，2,000+ 节点无栈溢出），上游失效沿 `depends` 仅阻断传递下游并给完整 `root_cause_chain` | `crates/praxis-kernel/src/gate.rs` + `praxis.rs` | `hardening_rattle_ssot::m5_*` + `fuzz_and_phase2::p2_5_*` + `algebraic_laws_and_oracle` |
| **I11** | `vague` 阻断与最小区分场景：`determinacy=vague` 未经人类 `decide` 恒为 `VagueUndecided`，自动借 `inquire` 生成最小区分场景交人拍板 | `crates/praxis-kernel/src/praxis.rs` + `inquire.rs` | `hardening_rattle_ssot::m6_vague_*` |
| **I12** | 结构级与真正双向回读 `The Net` 及语义演进诚实分层：`parse_handback_back()` 将交还文本逆解析回结构化摘要，核对开头 `M/N` 汇总数、分区条数、历史破损标记、缺口边界披露与黑话/代码标识零泄漏（`E_THE_NET_LOSSY`）；`praxis diff` 区分 `Equivalent` 与 `SampledEquivalent` | `crates/praxis-kernel/src/render.rs`、`diff.rs` | `hardening_rattle_ssot::m3_*`、`m6_*` + `fuzz_and_phase2::p2_4_*` + `phase3_mutation_and_ablation::i20_*` |
| **I13** | 多文件源码集合绑定与改前契约：`subject.scope=[...]` 拒绝越界/空匹配（`E_INVALID_SCOPE`），纯内核计算 `scope_sha256`；`praxis contract --file` 改前反查受控关系、取消代价与下游链 | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `src/praxis.rs` | `fuzz_and_phase2::p2_1_*` |
| **I14** | 只读 Git 基线信任锚：`--git-base <rev>` 通过只读 `git show` 与 `compute_spec_pins_pure` 比对，删 `.pins` 重 pin 仍退出码 `3`；显式 `--allow-spec-edit` 强制登记 `GitAnchorBypass†` 与 `clean=false` | `crates/praxis-kernel/src/pin.rs`、`praxis.rs` + `crates/praxis-core/src/main.rs` | `fuzz_and_phase2::p2_2_*` |
| **I15** | 对称反空壳双见证门禁：`probe_fail` + `praxis observe --witness-fail` 拒收 `exit 0` 与 `126/127 Unreadable`；`claim.seen_red` 绑定真实 `Outcome::Red` 记录与当前 `scope_sha256`；`--require-seen-red` 硬拒缺失/造假（`E_NO_SEEN_RED`） | `crates/praxis-kernel/src/praxis.rs` + `src/runner.rs` | `fuzz_and_phase2::p2_3_*` |
| **I16** | 5 类形态级代码泄漏拦截与畸形输入零崩溃：`scan_jargon` 检测 `--flag`/`E_*`/`::`/源码路径、`snake_case`、`camelCase`/`PascalCase` 且对自然中英文零误报；500 轮确定性畸形 `.px`/`.obs.jsonl`/`.pins` 模糊测试 0 panic | `crates/praxis-kernel/src/praxis.rs` | `fuzz_and_phase2::p2_4_*`、`p2_5_*` |
| **I17** | 自动源码变异见证完整性：`praxis observe --witness-mutate` 使用 5 算子（`ROR/LCR/AOR/BCR/CBR`）+ Arid 过滤 + 干净编译/超时隔离门禁生成真实击杀见证，内核校验 `killed >= 1`、`mutated_scope_sha256 != cur_scope_sha` 与 `mut_scope_sha256` 真实改动（`E_INVALID_MUTATION_WITNESS`） | `crates/praxis-kernel/src/mutate.rs`、`praxis.rs` + `src/runner.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i21_*` |
| **I18** | 严格轨反串通门禁与非雪崩部分观测：`--require-mutation-witness` 硬拒无自动变异见证的可执行声明（`E_NO_MUTATION_WITNESS` / `COLLUDING_PROBE_UNCHECKED†`）；`praxis observe --all --in-part` 逐项隔离失败而不雪崩中止 | `crates/praxis-kernel/src/praxis.rs` + `src/runner.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i21_i22_*` |
| **I19** | 独立参照裁决器与编译期内核身份指纹：`ref_oracle.rs` 以零共享实现与 `praxis_kernel` 双轨对拍（`--cross-check` 分歧强制退出码 `4`）；`build.rs` 注入 `PRAXIS_KERNEL_BUILD_ID`，`.obs.jsonl` 与 `.verdict.axioms` 全链绑定，内核构建漂移强制标定 `KERNEL_BUILD_DRIFT†` | `crates/praxis-kernel/build.rs` + `crates/praxis-core/src/ref_oracle.rs`、`main.rs` | `algebraic_laws_and_oracle`（10,000 次随机对拍 0 分歧）+ `phase3_mutation_and_ablation::i17_i18_i19_*`、`i20_*` |
| **I20** | 证据三层显式标定（`EvidenceCalibration`）：每条关系判定区分 `MachineChecked`（干净外部证明/形式核）、`Measured`（双见证/自动变异实测）与 `Manual`（纸面/人工放行），严禁将手工声明冒充实测或机器已证 | `crates/praxis-kernel/src/praxis.rs`、`render.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i20_*` + `M20` |
| **I21** | 无共享并行调度不变性（`schedule_oracle`）：`--jobs N` 基于 `std::thread::scope` 独立工作区副本与 `BTreeMap` 规范归约，并在子进程强制禁用 Python 字节码缓存（`PYTHONDONTWRITEBYTECODE=1` + `ast.parse`）与整树超时强杀（`timeout -k 1`），确保 `--jobs 1` 与 `--jobs 4` 字节级一致 | `src/runner.rs` + `crates/praxis-kernel/src/mutate.rs` | `phase3_mutation_and_ablation::i21_i22_*` + `./devloop.sh` Gate 8 + `parallel_scaling.csv` |
| **I22** | TCB 静态递归审计门禁：全仓 `crates/praxis-kernel/src` 与 `crates/praxis-core/src` 仅允许 5 处经登记的有界递归辅助函数（`docs/RECURSION_AUDIT.md`），`gate`/`praxis`/`obs`/`mutate`/`ref_oracle` 零递归 | `docs/RECURSION_AUDIT.md` + `./devloop.sh` Gate 5 | `./devloop.sh` Gate 5 静态扫描 |

---

## 2. 历史自检与实验暴露缺口处置台账（`GAP-01`–`GAP-11`）

| 发现日期 | 缺口编号 | 问题描述 | 状态 | 处置与实证依据 |
|---|---|---|---|---|
| 2026-12-27 | `GAP-01` | 旧版单 crate 将零 I/O 核心与 CLI/文件/进程 I/O 混排，且 `--allow-spec-edit` 缺少单点令牌与 `clean=false` 强制降级 | **已关闭** | 拆分为 `praxis-kernel`（零 I/O）+ `praxis-core`（独立复核器）+ `praxis`；`TrustedAdmission::granted_by_user` 白名单审计（4 处）与 `.verdict.axioms` 上线 |
| 2026-12-27 | `GAP-02` | `praxis.px` 首次自测暴露：`.px` 可手写 `outcome=green` 绕过 `praxis observe`，且无实时产物/命令新鲜度校验 | **已关闭** | 新增 `obs_hash` 绑定、`--require-obs-log` 硬门禁（`E_UNVERIFIED_CLAIM_LOG`）、实时摘要校验（`E_STALE_OBSERVATION`）与 `read_back` 原子落盘 |
| 2026-12-27 | `GAP-03` | `handback` 渲染后缺乏双向回读且仅依赖静态小词表，容易放行代码标识符与篡改后的数量/历史标记 | **已大幅收口（语义近义词边界已诚实登记）** | 第二阶段叠加 5 类形态级代码泄漏检测；第三阶段升级真正双向逆解析 `parse_handback_back()`（`E_THE_NET_LOSSY`）校验 `M/N`、分区、历史破损与边界披露；自然语言语义近义词边界仍登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-04` | 独立读者第一眼盲评对照实验尚未在真实多文件任务上开展 | **开放（诚实保留 `sorry`）** | 在 `praxis.px` 中保留 `r_first_glance_blind` 为 `modality=sorry, verdict=sorry`，绝不伪绿 |
| 2026-12-27 | `GAP-05` | 单文件 `artifact` 无法覆盖多文件真实工程源码改动，导致改完源码未重测仍可沿用旧绿灯 | **已关闭（第二阶段 P2-1）** | 上线 `subject.scope=[...]` + 纯内核 `scope_sha256` 绑定 + `E_INVALID_SCOPE` + `praxis contract --file` 改前契约反查 |
| 2026-12-27 | `GAP-06` | 同机写权限下代理可直接删除 `.pins` 并重跑 `praxis pin` 绕过本地规格锁 | **已关闭（第二阶段 P2-2）** | 上线只读 `--git-base <rev>` 信任锚（`praxis` + `praxis-core` 均退出码 `3`）及只读 CI 模板 `.github/workflows/praxis-core.yml` |
| 2026-12-27 | `GAP-07` | 非内置黑名单的语义空壳测试与串通假探针（手工 `probe_fail` 故意失败而不测业务代码）缺乏自动机械拦截 | **已大幅收口（第二/三阶段 P2-3 + A4–A6）** | 第二阶段上线 `probe_fail` + `seen_red`；第三阶段上线 5 算子干净编译自动源码变异见证 `--witness-mutate` + `--require-mutation-witness`（消融实验捕获 4/4 串通假探针）；同机恶意语义预言机串通边界已登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-08` | 依赖环检测使用递归 DFS，在极深依赖图下存在栈溢出隐患，且缺乏畸形输入模糊压测 | **已关闭（第二阶段 P2-5）** | `gate.rs` 改为显式堆栈迭代 DFS，2,000 节点深链/深环实测通过 + 500 轮确定性模糊测试 0 panic + Gate 5 静态递归审计 |
| 2026-12-27 | `GAP-09` | 10,000 次随机 `ref_oracle` 差异化对拍检出：`gate.rs` 对自环关系发出 `E_DEPENDENCY_CYCLE` 但未将自环节点本身写入 `cycle_nodes`，导致自环下游未被污点隔离 | **已关闭（第三阶段 A7）** | 修复 `gate.rs` 自环入队逻辑，并固化为 Gate 9 内核突变体 `M24_self_loop_taint_seed_bypass` |
| 2026-12-27 | `GAP-10` | 消融实验 2 的无限循环陷阱靶标（`MS7_py_timeout_trap`）暴露：`src/runner.rs` 仅杀顶层 shell 进程，孙进程孤儿可继续占用 stdout 导致挂起 | **已关闭（第三阶段实测修复）** | 在 `src/runner.rs` 改用 `timeout -k 1 <N>s sh -c <cmd>` 强杀整棵进程树，消除超时挂起 |
| 2026-12-27 | `GAP-11` | 消融实验 3 的 `schedule_oracle` 检出：顺序 `--jobs 1` 在 1 秒内等长变异+恢复触发 CPython `__pycache__/*.pyc` 的 `(mtime_sec, file_size)` 缓存碰撞，使击杀数偶发抖动（`8/9` vs `9/9`） | **已关闭（第三阶段实测修复）** | 在 `src/runner.rs` 全面注入 `PYTHONDONTWRITEBYTECODE=1` 并将 Python 预检改为零磁盘副作用的 `python3 -B -c "import ast, sys; ast.parse(...)"`；`schedule_oracle` 在全部重复下 100% 字节一致 |

---

## 3. `./devloop.sh` 9 门禁全量实测与 24/24 自动突变测试记录

测试环境：`rustc 1.101.0` / `cargo 1.101.0`（离线，`RUSTFLAGS="-D warnings"`，`[profile.release] overflow-checks = true`，0 外部 crate，0 `unsafe`）。

### 3.1 测试集通过统计（`40 / 40` 通过，0 warnings）
- `tests/kernel_v04.rs`：`14 passed; 0 failed`（含 200 次 MUS/MCS 随机对拍 + 120 次探针策略对拍）
- `tests/kernel_v05.rs`：`9 passed; 0 failed`（六类反作弊变异 + 历史重读 + 现实破损 + CLI pin/replay）
- `tests/hardening_rattle_ssot.rs`：`6 passed; 0 failed`（第一阶段 M1–M6 端到端与对抗负向测试）
- `tests/fuzz_and_phase2.rs`：`5 passed; 0 failed`（第二阶段 P2-1..P2-5 + 500 轮畸形输入模糊测试 + 2,000 节点深层 DAG/环路压测）
- `tests/phase3_mutation_and_ablation.rs`：`4 passed; 0 failed`（`I17`–`I22` 变异见证、严格轨、构建指纹漂移、双向回读 `The Net`、真实 Rust/Python 端到端变异、`schedule_oracle` 与 `--all --in-part`）
- `crates/praxis-core/tests/algebraic_laws_and_oracle.rs`：`2 passed; 0 failed`（**10,000 次随机代数定律与 `ref_oracle` 差异化对拍 `0` 分歧** + 500 轮日志链与变异引擎确定性定律）

### 3.2 内核自动突变测试（Gate 9：均须先通过 `-D warnings` 干净编译，再由测试集运行时击杀）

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
| 17 | `M17_mw_killed_zero_bypass` | 禁用变异见证 `killed >= 1` 最低击杀校验（`praxis.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 18 | `M18_mw_same_scope_bypass` | 禁用变异见证 `mutated_scope_sha256 != cur_scope_sha` 真实源码改动校验（`praxis.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 19 | `M19_require_mutation_witness_bypass` | 禁用 `--require-mutation-witness` 严格轨缺失变异见证硬拒（`praxis.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 20 | `M20_calibration_measured_upgrade_bypass` | 将实测标定 `EvidenceCalibration::Measured` 降格为 `Manual`（`praxis.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 21 | `M21_the_net_roundtrip_broke_bypass` | 禁用 `The Net` 双向回读对「历史曾破损」标记的核对（`render.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 22 | `M22_the_net_boundary_disclosure_bypass` | 禁用 `The Net` 双向回读对缺口/放行边界披露段落的强制核对（`render.rs`） | **KILLED** | `phase3_mutation_and_ablation` |
| 23 | `M23_mutate_arid_test_block_bypass` | 禁用变异引擎对 `#[cfg(test)]` 测试块的 Arid 过滤（`mutate.rs`） | **KILLED** | `algebraic_laws_and_oracle` |
| 24 | `M24_self_loop_taint_seed_bypass` | 禁用自环节点写入 `cycle_nodes` 的下游污点隔离种子（`gate.rs`） | **KILLED** | `algebraic_laws_and_oracle` |

- **突变杀伤率：`24 / 24`（`100%`）**；`./devloop.sh --quick` 跳过 Gate 9 时末行强制输出 `QUICK_SKIP: kernel-mutation-tests`。
- **并行静态审计（Gates 2–5）**：零外部 crate、零 `unsafe`、零内核 I/O、精确 1 处 `debug_assert_eq!`（`crates/praxis-kernel/src/eval.rs:49`）、精确 4 处 `TrustedAdmission::granted_by_user`、精确 5 处有界递归 TCB 辅助函数（`docs/RECURSION_AUDIT.md`）。
- **确定性复现与并发不变性（Gate 8）**：`examples/v05/{delegated_release,historicity_and_broke,tdx_conflict_grounded}.px` 在 `check --json`、`handback --full` 与 `praxis-core --cross-check` 两次独立运行下输出字节 `diff` 均为 `0` 字节；实时 `schedule_oracle` 验证 `--jobs 1` 与 `--jobs 4` 变异见证负载完全一致。
- **Skill 活例与内核指纹同步（Gate 7）**：从 `skills/praxis/SKILL.md` 自动抽取的 Worked Example 同步通过 `praxis check --strict-jargon`、`praxis handback --strict-jargon`（`The Net`）与 `praxis-core --cross-check`，且 `praxis --version` 与 `praxis-core --version` 输出一致的 64 位十六进制 `PRAXIS_KERNEL_BUILD_ID`。
- **受控消融实证（第三阶段）**：完整 40 场景系统消融（`C2: TPR=100.0%, FPR=0.0%, F1=100.0%, med=24.75 ms, 0 oracle disagreements`）、32 组变异策略消融（`M0: 8/8` 正确 vs `M1: 7/8 (+67.9% 变异体), M2: 5/8, M3: 7/8`）与并行加速基准（`2.311×–2.645×`，100% `schedule_oracle` 一致）详见 `docs/experiments/phase3-ablation/ABLATION_REPORT.md`。
