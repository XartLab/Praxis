# Praxis（`PX 0.5.0`）健全性公开台账（Soundness Record）

> 对标 AnTT `soundness-record.md`：本台账只记录**经代码与实机测试验证**的内核不变量、历史缺口修复记录、`./devloop.sh --stress` 10 门禁自动突变杀伤实测、100,000 轮 `--release` 净室压测与受控实证；未完成或未实测项绝不写入“已通过”。

---

## 1. 内核硬不变量清单（`I1`–`I32`）

| 编号 | 内核不变量 | 强制实现位置 | 验证测试覆盖 |
|---|---|---|---|
| **I1** | 纯净零 I/O TCB：`crates/praxis-kernel` 零外部 crate、零 `unsafe`、零 `std::fs`/`std::process`/`std::net` | `crates/praxis-kernel/src/lib.rs` + `./devloop.sh` Gate 2 | `./devloop.sh` Gate 2 静态扫描 |
| **I2** | 独立极小复核器隔离：`praxis-core` 仅依赖 `praxis-kernel`，编译期禁止依赖 CLI/`runner`/`render` | `crates/praxis-core/Cargo.toml` + `src/main.rs` | `./devloop.sh` Gate 2c + `hardening_rattle_ssot` + `fuzz_and_phase2` |
| **I3** | 单点放行审计：`TrustedAdmission::granted_by_user` 全仓仅 4 处白名单调用点（`SpecEditBypass`、`GitAnchorBypass`、2 处 `UnloggedPaperGreen`），任一触发必强制 `clean = false` | `crates/praxis-kernel/src/trust.rs` + `praxis.rs`（行 795、817、1758、1798） | `./devloop.sh` Gate 4 + `hardening_rattle_ssot` + `fuzz_and_phase2::p2_2_*` |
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
| **I17** | 自动源码变异见证完整性：`praxis observe --witness-mutate` 支持 Rust / Python / TypeScript-JS / Go 五语言 5 算子（`ROR/LCR/AOR/BCR/CBR`）+ 词法字符串/模板掩码 + Arid 测试块过滤 + 干净编译/超时隔离门禁，内核校验 `killed >= 1`、`mutated_scope_sha256 != cur_scope_sha` 与真实改动（`E_INVALID_MUTATION_WITNESS`） | `crates/praxis-kernel/src/mutate.rs`、`praxis.rs` + `src/runner.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i21_*` + `phase5_ts_go_mutate` + `M39` |
| **I18** | 严格轨反串通门禁与非雪崩部分观测：`--require-mutation-witness` 硬拒无自动变异见证的可执行声明（`E_NO_MUTATION_WITNESS` / `COLLUDING_PROBE_UNCHECKED†`）；`praxis observe --all --in-part` 逐项隔离失败而不雪崩中止 | `crates/praxis-kernel/src/praxis.rs` + `src/runner.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i21_i22_*` |
| **I19** | 独立参照裁决器与编译期内核身份指纹：`ref_oracle.rs` 以零共享实现与 `praxis_kernel` 双轨对拍（`--cross-check` 分歧强制退出码 `4`）；`build.rs` 注入 `PRAXIS_KERNEL_BUILD_ID`，`.obs.jsonl` 与 `.verdict.axioms` 全链绑定，内核构建漂移强制标定 `KERNEL_BUILD_DRIFT†` | `crates/praxis-kernel/build.rs` + `crates/praxis-core/src/ref_oracle.rs`、`main.rs` | `algebraic_laws_and_oracle`（100,000 次 `--release` 对拍 0 分歧）+ `phase3_mutation_and_ablation::i17_i18_i19_*`、`i20_*` |
| **I20** | 证据三层显式标定（`EvidenceCalibration`）：每条关系判定区分 `MachineChecked`（干净外部证明/形式核）、`Measured`（双见证/自动变异实测）与 `Manual`（纸面/人工放行），严禁将手工声明冒充实测或机器已证 | `crates/praxis-kernel/src/praxis.rs`、`render.rs` | `phase3_mutation_and_ablation::i17_i18_i19_*`、`i20_*` + `M20` |
| **I21** | 无共享并行调度不变性（`schedule_oracle`）：`--jobs N` 基于 `std::thread::scope` 独立工作区副本与 `BTreeMap` 规范归约，并在子进程强制禁用 Python 字节码缓存（`PYTHONDONTWRITEBYTECODE=1` + `ast.parse`）与整树超时强杀（`timeout -k 1`），确保 `--jobs 1` 与 `--jobs 4` 字节级一致 | `src/runner.rs` + `crates/praxis-kernel/src/mutate.rs` | `phase3_mutation_and_ablation::i21_i22_*` + `./devloop.sh` Gate 8 + `parallel_scaling.csv` |
| **I22** | TCB 静态递归审计门禁：全仓 `crates/praxis-kernel/src` 与 `crates/praxis-core/src` 仅允许 5 处经登记的有界递归辅助函数（`docs/RECURSION_AUDIT.md`），`gate`/`praxis`/`obs`/`mutate`/`vet`/`module`/`sarif`/`ref_oracle` 零递归 | `docs/RECURSION_AUDIT.md` + `./devloop.sh` Gate 5 | `./devloop.sh` Gate 5 静态扫描 |
| **I23** | `without-holes/` 双槽隔离与防污染：`--slot without-holes\|with-holes` 将日志路由至 `.praxis/slots/<slot>/<file>.obs.jsonl` 并把 `slot` 纳入 `compute_record_hash`；严验收槽 `without-holes` 硬拒跨槽/无槽记录、`TrustedAdmission` 与活跃 `sorry`/`hole` 并沿 `depends` BFS 隔离下游（`E_SLOT_CONTAMINATION`） | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `crates/praxis-core/src/ref_oracle.rs`、`main.rs` + `src/main.rs` | `phase4_antt_depth::i23_*` + `algebraic_laws_and_oracle` + `M25`–`M26` + `E1` (60/60) |
| **I24** | 变异充分度门槛与幸存者精确定位：`--min-kill-ratio <0..=100>` 以纯整数 `killed * 100 / (killed + survived)`（严排 `compile_errors` 与 `timeouts`）核验变异充分度（`E_INSUFFICIENT_KILL_RATIO` + `MUTATION_SURVIVORS`），并输出 `file:line:col` + 源码行片段及原子 `--survivor-report` | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `src/runner.rs`、`main.rs` | `phase4_antt_depth::i24_*` + `algebraic_laws_and_oracle` + `M27`–`M28` + `E2` |
| **I25** | 纯内核 Unified Diff 增量聚焦变异：`parse_unified_diff_changed_lines` 零递归解析 `git diff -U0`（排除 `/dev/null` 删除文件与 `+c,0` 纯删除 hunk），`--diff-base <rev>` 仅变异本次变更行并把 `mut_diff_base` 写入哈希链 | `crates/praxis-kernel/src/mutate.rs`、`obs.rs` + `src/runner.rs` | `phase4_antt_depth::i25_*` + `algebraic_laws_and_oracle` + `M29`–`M30` + `E2` (5.00×–6.51× 提速) |
| **I26** | 100,000 轮 `--release` 双核压测与 39/39 突变杀伤 + 离线编译预算硬门禁：`./devloop.sh --stress` 在 `--release`（`overflow-checks=true`）下跑 100,000 轮随机对拍 0 分歧，Gate 9 击杀 39/39 突变体，Gate 10 锁定 0 外部 crate 与秒级冷/热离线编译预算 | `crates/praxis-core/tests/algebraic_laws_and_oracle.rs` + `./devloop.sh` Gates 6b/9/10 | `./devloop.sh --stress` + `E3` + `E4` |
| **I27** | 洁净环境隔离与观测自修改防线：`--clean-env` + `--allow-env <VAR>` 清空宿主环境污染并固化 `TZ=UTC`/`LANG=C`/`PYTHONDONTWRITEBYTECODE=1`（`--require-clean-env` 触发 `E_UNCLEAN_ENV_OBSERVATION`）；观测前后双算 `scope_sha256` 拦截测试脚本自修改源码（`E_OBSERVER_MUTATED_SCOPE`，退出码 `3`） | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `src/runner.rs` | `phase4_antt_depth::i27_*` + `M31` + `E5` |
| **I28** | 零依赖离线仓级契约深度体检 `praxis vet`：纯内核 `vet_program_pure` 统计 `scope` 覆盖率、按 Git churn 降序暴露未覆盖源码盲点、静态解析局部未入范围 `import` 闭包、Git 历史共变盲点与人类锁定的 `forbids` 架构禁越边界，支持 `--fail-on-blindspots` 与 SARIF 2.1.0 输出 | `crates/praxis-kernel/src/vet.rs`、`sarif.rs` + `src/doctor.rs`、`main.rs` | `phase4_antt_depth::i28_*` + `phase5_vet_deep` + `algebraic_laws_and_oracle` + `M32`、`M35`–`M36` |
| **I29** | 0 测试空跑防线（`E_ZERO_TESTS_EXECUTED`）：纯零 I/O 分类器 `detect_zero_tests_output` 识别 Cargo、unittest、pytest、Go、Jest/Vitest/Mocha/Node 退出码 `0` 但实际执行 `0` 条用例的空跑（多目标有正数通过块与非测试断言脚本零误报），观测期自动降级为 `Outcome::Unreadable` 并把 `vacuous_reason` 写入 SHA-256 哈希链；内核与独立 `ref_oracle` 双向拦截 `E_ZERO_TESTS_EXECUTED` 并沿 `depends` BFS 隔离下游 | `crates/praxis-kernel/src/obs.rs`、`praxis.rs` + `crates/praxis-core/src/ref_oracle.rs` + `src/runner.rs` | `phase5_p0_guards::i29_*` + `algebraic_laws_and_oracle` + `M33`–`M34` |
| **I30** | 零漂移内嵌 Skill 治理、只读体检与 SARIF 2.1.0：`praxis skill` / `praxis init` / `praxis doctor` 统一管理 4 套内嵌 Skill（`praxis`/`praxis-review`/`praxis-kernel-dev`/`praxis-init`），带用户修改保护、只读漂移核验与 `40/40` `E_*` 诊断码双向同步门禁；`check`/`vet`/`observe` 均支持零依赖原生 SARIF 2.1.0 导出 | `src/skill.rs`、`scaffold.rs`、`doctor.rs` + `crates/praxis-kernel/src/sarif.rs` + `./devloop.sh` Gate 7 | `phase5_skill_ci_sarif` + `./devloop.sh` Gate 7 + `PHASE5_SKILL_EVAL_REPORT.md` |
| **I31** | 纯内核模块化多文件 `import` 链接器与防篡改锁定：零递归 3 色迭代 DFS 链接器 `module.rs` 强制 `E_IMPORT_PATH_INVALID`、`E_IMPORT_MISSING`、`E_IMPORT_CYCLE`、`E_IMPORT_DUPLICATE_ID`，`pin.rs` 与 `--git-base` 统一锁定入口及全部传递导入模块 | `crates/praxis-kernel/src/module.rs`、`pin.rs` + `src/lib.rs`、`main.rs` + `crates/praxis-core/src/main.rs` | `phase5_modular_glossary` + `M37` |
| **I32** | 人类锁定受控术语词表 `glossary`：支持内联 `glossary allow=[...]` 与具名 `glossary <id> { allow=[...], because=..., by=... }`，在 `pin.rs` 中纳入 `glossary:terms` / `glossary:<id>` 防篡改哈希，防止代理暗渡黑话豁免绕过 `--strict-jargon` | `crates/praxis-kernel/src/ir.rs`、`parser.rs`、`pin.rs`、`praxis.rs`、`render.rs` | `phase5_modular_glossary` + `M38` + `PHASE5_SKILL_EVAL_REPORT.md` (`T08`, `C02`) |

---

## 2. 历史自检与实验暴露缺口处置台账（`GAP-01`–`GAP-15`）

| 发现日期 | 缺口编号 | 问题描述 | 状态 | 处置与实证依据 |
|---|---|---|---|---|
| 2026-12-27 | `GAP-01` | 旧版单 crate 将零 I/O 核心与 CLI/文件/进程 I/O 混排，且 `--allow-spec-edit` 缺少单点令牌与 `clean=false` 强制降级 | **已关闭** | 拆分为 `praxis-kernel`（零 I/O）+ `praxis-core`（独立复核器）+ `praxis`；`TrustedAdmission::granted_by_user` 白名单审计（4 处）与 `.verdict.axioms` 上线 |
| 2026-12-27 | `GAP-02` | `praxis.px` 首次自测暴露：`.px` 可手写 `outcome=green` 绕过 `praxis observe`，且无实时产物/命令新鲜度校验 | **已关闭** | 新增 `obs_hash` 绑定、`--require-obs-log` 硬门禁（`E_UNVERIFIED_CLAIM_LOG`）、实时摘要校验（`E_STALE_OBSERVATION`）与 `read_back` 原子落盘 |
| 2026-12-27 | `GAP-03` | `handback` 渲染后缺乏双向回读且仅依赖静态小词表，容易放行代码标识符与篡改后的数量/历史标记 | **已大幅收口（语义近义词边界已诚实登记）** | 第二阶段叠加 5 类形态级代码泄漏检测；第三阶段升级真正双向逆解析 `parse_handback_back()`（`E_THE_NET_LOSSY`）；第五阶段 Wave 4A 上线人类锁定 `glossary` 防暗渡豁免；自然语言语义近义词边界仍登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-04` | 独立读者第一眼盲评对照实验（`H4`）尚未在真实多文件任务上开展 | **开放（诚实保留 `sorry`）** | 在 `praxis.px` 中保留 `r_first_glance_blind` 为 `modality=sorry, verdict=sorry`，并在 GitHub Issue `#17` 显式追踪，绝不伪绿 |
| 2026-12-27 | `GAP-05` | 单文件 `artifact` 无法覆盖多文件真实工程源码改动，导致改完源码未重测仍可沿用旧绿灯 | **已关闭（第二阶段 P2-1）** | 上线 `subject.scope=[...]` + 纯内核 `scope_sha256` 绑定 + `E_INVALID_SCOPE` + `praxis contract --file` 改前契约反查 |
| 2026-12-27 | `GAP-06` | 同机写权限下代理可直接删除 `.pins` 并重跑 `praxis pin` 绕过本地规格锁 | **已关闭（第二阶段 P2-2）** | 上线只读 `--git-base <rev>` 信任锚（`praxis` + `praxis-core` 均退出码 `3`）及只读 CI 模板 `.github/workflows/praxis-core.yml` |
| 2026-12-27 | `GAP-07` | 非内置黑名单的语义空壳测试与串通假探针缺乏自动机械拦截与变异充分度量化 | **已大幅收口（第三/四/五阶段）** | 第三阶段上线 5 算子自动源码变异见证 `--witness-mutate`；第四阶段补充 `--min-kill-ratio`、`--diff-base` 增量变异与 `file:line:col` 幸存者报告；第五阶段 Wave 4B 扩展至 TypeScript/JavaScript/Go 五语言生态；同机恶意语义预言机串通边界仍登记于 `THREAT_MODEL.md` |
| 2026-12-27 | `GAP-08` | 依赖环检测使用递归 DFS，在极深依赖图下存在栈溢出隐患，且缺乏畸形输入模糊压测 | **已关闭（第二阶段 P2-5）** | `gate.rs` 改为显式堆栈迭代 DFS，2,000 节点深链/深环实测通过 + 500 轮确定性模糊测试 0 panic + Gate 5 静态递归审计 |
| 2026-12-27 | `GAP-09` | 10,000 次随机 `ref_oracle` 差异化对拍检出：`gate.rs` 自环未写入 `cycle_nodes` 导致下游未污点隔离 | **已关闭（第三阶段 A7）** | 修复 `gate.rs` 自环入队逻辑，并固化为 Gate 9 内核突变体 `M24_self_loop_taint_seed_bypass` |
| 2026-12-27 | `GAP-10` | 无限循环陷阱靶标暴露仅杀顶层 shell 会导致孙进程孤儿挂起 | **已关闭（第三阶段）** | `src/runner.rs` 改用 `timeout -k 1 <N>s sh -c <cmd>` 强杀整棵进程树 |
| 2026-12-27 | `GAP-11` | `schedule_oracle` 检出 CPython `.pyc` `(mtime_sec, file_size)` 碰撞导致顺序/并发击杀数偶发抖动 | **已关闭（第三阶段）** | 注入 `PYTHONDONTWRITEBYTECODE=1` 并改用 `ast.parse` 零写盘预检；`schedule_oracle` 100% 一致 |
| 2026-12-27 | `GAP-12` | Gate 9 突变测试 `M30_diff_dev_null_deletion_leak` 检出：单元测试中 `+++ /dev/null` 仅配了 `+0,0` 空 hunk，导致 `/dev/null` 守卫与 `count==0` 守卫重叠而未被独立杀伤 | **已关闭（第四阶段自测捕获）** | 在 `tests/phase4_antt_depth.rs` 补充 `+++ /dev/null` 下非零畸形 hunk 用例，独立击杀 `M30` |
| 2026-12-27 | `GAP-13` | `praxis vet --fail-on-blindspots` 触发退出码 `1` 时原先将 JSON 塞入 stderr 错误消息，破坏 stdout JSON 管道 | **已关闭（第四阶段自测捕获）** | 修正 `src/main.rs` 先向 stdout 输出纯净 JSON/文本报告，再返回退出码 `1` 与简明 stderr 门禁摘要 |
| 2026-12-27 | `GAP-14` | 第四阶段 `praxis.px` 自狗食时发现 `cargo test --test phase4_antt_depth <不匹配过滤词>` 退出码仍为 `0`（输出 `running 0 tests`），可形成真空假绿 | **已关闭（第五阶段 P0 / Issue #12）** | 上线 `I29` `detect_zero_tests_output` + `vacuous_reason` 哈希链绑定 + 内核与 `ref_oracle` 双向 `E_ZERO_TESTS_EXECUTED` 拦截，并固化 Gate 9 突变体 `M33`–`M34`；同时在 Gate 7 上线源码与 `errors.md` 全量 `E_*` 双向漂移校验（Issue #11） |
| 2026-12-27 | `GAP-15` | 离线沙箱未预装 `lean`/`lake`/`node`/`go` 外部运行时，故 `proofs/lean4/PraxisSoundness.lean` 无法在本沙箱执行 Lean 4 机械类型检查，TS/JS/Go 变异仅由纯内核测试与 `M39` 验证 | **诚实登记（外部工具链边界）** | `proofs/lean4/PraxisSoundness.lean` 仅依赖 Lean 4 标准 `Init` 且零 `sorry`，需在安装 Lean 4 工具链的环境执行 `lean proofs/lean4/PraxisSoundness.lean` 完成机械复检；TS/JS/Go 词法掩码、算子与 Arid 过滤由 `tests/phase5_ts_go_mutate.rs` 与 `M39` 实测锁死 |

---

## 3. `./devloop.sh --stress` 10 门禁全量实测与 39/39 自动突变测试记录

测试环境：`rustc 1.101.0` / `cargo 1.101.0`（100% 离线，`RUSTFLAGS="-D warnings"`，`[profile.release] overflow-checks = true`，0 外部 crate，0 `unsafe`）。

### 3.1 测试集通过统计（`60 / 60` 通过，0 warnings）
- `tests/kernel_v04.rs`：`14 passed; 0 failed`（含 200 次 MUS/MCS 随机对拍 + 120 次探针策略对拍）
- `tests/kernel_v05.rs`：`9 passed; 0 failed`（六类反作弊变异 + 历史重读 + 现实破损 + CLI pin/replay）
- `tests/hardening_rattle_ssot.rs`：`6 passed; 0 failed`（第一阶段 M1–M6 端到端与对抗负向测试）
- `tests/fuzz_and_phase2.rs`：`5 passed; 0 failed`（第二阶段 P2-1..P2-5 + 500 轮畸形输入模糊测试 + 2,000 节点深层 DAG/环路压测）
- `tests/phase3_mutation_and_ablation.rs`：`4 passed; 0 failed`（`I17`–`I22` 变异见证、严格轨、构建指纹漂移、双向回读 `The Net`、真实 Rust/Python 端到端变异、`schedule_oracle` 与 `--all --in-part`）
- `tests/phase4_antt_depth.rs`：`5 passed; 0 failed`（`I23`–`I28` 双槽隔离、变异充分度与幸存者定位、增量 diff 变异、洁净环境与自修改防线、`praxis vet` 仓级体检）
- `tests/phase5_p0_guards.rs`：`2 passed; 0 failed`（`I29` 跨生态 0 测试空跑分类矩阵、多目标零误报、端到端 `observe` 降级、`vacuous_reason` 哈希链防篡改、内核与 `praxis-core --cross-check` 双向 `E_ZERO_TESTS_EXECUTED` 拦截与 BFS 下游隔离）
- `tests/phase5_skill_ci_sarif.rs`：`5 passed; 0 failed`（`I30` 4 套内嵌 Skill 字节一致只读输出、`init`/`scaffold`/`doctor` 部署与漂移检测、用户修改保护、`check`/`vet`/`observe` 原生 SARIF 2.1.0）
- `tests/phase5_vet_deep.rs`：`2 passed; 0 failed`（`I28` Rust/Python 局部未入范围 `import` 闭包、历史共变盲点、`forbids` 禁越边界与 SARIF 输出）
- `tests/phase5_modular_glossary.rs`：`3 passed; 0 failed`（`I31`–`I32` 纯内核 3 色迭代 DFS 模块链接器、循环/重复/越界拦截、人类锁定 `glossary` 防暗渡与 `--git-base` 端到端反篡改）
- `tests/phase5_ts_go_mutate.rs`：`2 passed; 0 failed`（`I17` TypeScript/JavaScript `===`/`!==` 算子、模板字符串掩码、`describe`/`it`/`test` 过滤；Go raw backtick 掩码、`*_test.go`/`func Test*`/multi-line `import` 过滤）
- `crates/praxis-core/tests/algebraic_laws_and_oracle.rs`：`3 passed; 0 failed`（10k 常态 / 100,000 轮 `--release` 随机代数定律与 `ref_oracle` 差异化对拍 `0` 分歧：`trials=100000 disagreements=0 clean=71 valid=17001 cycles=5263 blocked=18704 strict_mw=33332 slot_contam=17234 low_kr=10126 unclean_env=5136 net_checked=3400`，耗时 `25.21s`）

### 3.2 内核自动突变测试（Gate 9：`39 / 39` 干净编译突变体全部 KILLED）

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
| 25 | `M25_slot_match_bypass` | 禁用 `slot_matches_required` 跨槽日志校验（`praxis.rs`） | **KILLED** | `phase4_antt_depth` |
| 26 | `M26_without_holes_contamination_bypass` | 禁用 `without_holes_has_contamination` 放行/留白污染检测（`praxis.rs`） | **KILLED** | `phase4_antt_depth` |
| 27 | `M27_kill_ratio_threshold_bypass` | 禁用 `kill_ratio_meets_min` 变异充分度门槛拦截（`praxis.rs`） | **KILLED** | `phase4_antt_depth` |
| 28 | `M28_kill_ratio_timeout_denominator_pollution` | 将 `compile_errors` 与 `timeouts` 混入击杀率分母（`obs.rs`） | **KILLED** | `phase4_antt_depth` |
| 29 | `M29_diff_changed_lines_filter_bypass` | 禁用 `--diff-base` 未改动行过滤（`mutate.rs`） | **KILLED** | `phase4_antt_depth` |
| 30 | `M30_diff_dev_null_deletion_leak` | 禁用 unified diff 对 `+++ /dev/null` 删除文件的排除（`mutate.rs`） | **KILLED** | `phase4_antt_depth` |
| 31 | `M31_clean_env_requirement_bypass` | 禁用 `clean_env_satisfied` 洁净环境校验（`praxis.rs`） | **KILLED** | `phase4_antt_depth` |
| 32 | `M32_vet_uncovered_blindspot_bypass` | 禁用 `vet_program_pure` 未覆盖源码盲点检出（`vet.rs`） | **KILLED** | `phase4_antt_depth` |
| 33 | `M33_zero_tests_output_detector_bypass` | 禁用 `detect_zero_tests_output` 对 Cargo 0 测试空跑的识别（`obs.rs`） | **KILLED** | `phase5_p0_guards` |
| 34 | `M34_zero_tests_kernel_check_bypass` | 禁用 `record_is_zero_tests` 内核 `E_ZERO_TESTS_EXECUTED` 拒收守卫（`praxis.rs`） | **KILLED** | `phase5_p0_guards` |
| 35 | `M35_vet_unscoped_import_closure_bypass` | 禁用 `vet.rs` 局部未入范围 `import` 闭包检出（`vet.rs`） | **KILLED** | `phase5_vet_deep` |
| 36 | `M36_vet_forbids_rule_bypass` | 禁用 `vet.rs` 人类锁定 `forbids` 禁越边界检出（`vet.rs`） | **KILLED** | `phase5_vet_deep` |
| 37 | `M37_import_cycle_detection_bypass` | 绕过 `module.rs` 迭代 3 色 DFS 循环导入检测（`module.rs`） | **KILLED** | `phase5_modular_glossary` |
| 38 | `M38_glossary_pin_tamper_bypass` | 禁用 `pin.rs` `glossary:terms` 防篡改指纹计算（`pin.rs`） | **KILLED** | `phase5_modular_glossary` |
| 39 | `M39_ts_strict_eq_mutation_bypass` | 禁用 `mutate.rs` TypeScript/JS `===`→`!==` 变异生成（`mutate.rs`） | **KILLED** | `phase5_ts_go_mutate` |

- **突变杀伤率：`39 / 39`（`100%`）**；`./devloop.sh --quick` 跳过 Gates 9–10 时末行强制输出 `QUICK_SKIP: kernel-mutation-tests,offline-compile-budget`，`./devloop.sh --affected` 对核/清单改动一律 Fail-Closed 升级全量 10 门禁。
- **100% 离线编译预算硬门禁（Gate 10，Wave 4B 最新实测）**：`Cargo.lock` 含 `0` 个外部包（仅 `praxis`/`praxis-kernel`/`praxis-core` 3 个本地包），隔离冷清理离线 debug 编译 `9.43s`（硬上限 `<= 15.0s`），热增量离线重编 `0.59s`（硬上限 `<= 3.0s`），`kernel_loc=13,338`、`core_loc=1,893`，debug 二进制体积 `(36,092 KB, 30,043 KB)`；`build_id=6c460baf2434..`。
- **外部 Lean 4 元理论证明（`proofs/lean4/PraxisSoundness.lean`）**：仅依赖 Lean 4 标准 `Init` 且零 `sorry`，涵盖 BFS 污点隔离（`taint_isolation_sound`）、双槽零污染（`without_holes_clean_sound`）、模态单调性与哈希链防篡改（`modality_monotone_no_overclaim`、`hash_chain_tamper_propagates`）。**诚实声明**：当前离线沙箱未安装 `lean`/`lake` 工具链，已通过源码零 `sorry` 审计，完整机械类型检查需在带 Lean 4 工具链的外部环境执行。
- **受控实证报告索引**：
  - 第三阶段消融与并行扩展报告：`docs/experiments/phase3-ablation/ABLATION_REPORT.md`
  - 第四阶段 AnTT 深度 + AEL 离线体检基准报告：`docs/experiments/phase4-antt-depth/PHASE4_BENCHMARK_REPORT.md`
  - 第五阶段 10 任务对抗 Skill 合规评估报告：`docs/experiments/phase5-skill-eval/PHASE5_SKILL_EVAL_REPORT.md`（Track 0 Raw `0/10` vs. Track 1 Permissive `3/10` vs. Track 2 Hardened Skill `10/10 (100%)`；Clean Controls `0/2 (0% FP)`；`0` oracle disagreements；总耗时 `9,972.4 ms`）
