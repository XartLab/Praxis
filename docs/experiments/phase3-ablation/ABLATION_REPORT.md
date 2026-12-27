# Praxis（PX 0.5）第三阶段受控消融实验报告（Controlled Ablation Study）

> **实验复现入口**：`docs/experiments/phase3-ablation/run_ablation.py`（100% 离线、纯标准库驱动、调用真实编译产物 `praxis` / `praxis-core` 与 `libpraxis_kernel.rlib`）。  
> **数据表**：`data/ablation_matrix.csv`（400 行）、`data/ablation_summary.csv`（10 行）、`data/mutation_engine_ablation.csv`（32 行）、`data/parallel_scaling.csv`（6 行）。  
> **静态高分辨率图件**：`assets/fig1_system_ablation.{png,svg}`、`assets/fig2_mutation_engine_ablation.{png,svg}`、`assets/fig3_parallel_scaling_and_attack_heatmap.{png,svg}`。

---

## 1. 核心结论与假设验证

本实验围绕第三阶段研究假设 **H5** 展开：在保持 `PX 0.5.0` 零外部依赖、零 `unsafe`、零 I/O 内核（`crates/praxis-kernel`）边界不变的前提下，引入文献驱动的 5 算子干净编译自动源码变异见证（`--witness-mutate`）与全套 AnTT/Rattle 级工程机制（独立无污染参照裁决器 `ref_oracle` + `--cross-check`、编译期 `PRAXIS_KERNEL_BUILD_ID`、真正双向回读 `The Net`、无共享并行变异 `--jobs N`、严格轨 `--require-mutation-witness`、静态递归审计门禁与 `EvidenceCalibration` 三层标定）能否闭合串通假探针与算法级漏报缺口，并以严格留一法（Leave-One-Out, LOO）量化每一层防线的边际捕获增益。

- **实验 1（系统级受控消融，$N = 40$ 真实场景：28 个对抗场景 + 12 个良性场景，$n = 5$ 次重复计时）**：
  - 完整第三阶段配置 **C2（Full Praxis Phase 3）** 取得 **28/28 真阳性（`TPR = 100.0%`）**、**0/12 误报（`FPR = 0.0%`）**、**`F1 = 100.0%`**，单次完整核验中位耗时 **`24.75 ms`**（p95 **`38.66 ms`**），且与独立参照实现 `ref_oracle`（`--cross-check`）在全部场景上保持 **`0` 次健全性分歧**。
  - 相较仅看测试退出码的基线 **C0（`TPR = 7.14%`，仅捕获 2/28，静默放行率 `92.86%`）** 与静态裸语法基线 **C1（`TPR = 32.14%`，仅捕获 9/28，静默放行率 `67.86%`）**，完整系统分别将静默放行率降低了 **92.86** 与 **67.86** 个百分点。
  - 全部 7 组单层留一消融配置（**C3–C9**）均出现严格为正的边际漏报（$\Delta\text{Catch} \in [2, 8]$），且所有配置在 12 个良性场景（含等价变异体、合法 Git 追加、自然中英文散文、显式白名单、已拍板 `vague`、2,000 节点深层 DAG）上均维持 **`0.0%` 误报率**，验证了各防护层的非冗余性与正交性。
- **实验 2（变异引擎内部消融，$N = 8$ 个真实 Rust/Python 靶标 $\times$ 4 组变异策略 = 32 组实测）**：
  - 默认策略 **M0（5 算子 + Arid 过滤 + 编译/超时门禁）** 在 8/8 靶标上实现 **`100.0%` 判定准确率（`0` 假阳性通胀、`0` 误拒充分测试）**，仅需评估 **28 个变异体**（总耗时 `8,198.09 ms`，中位 `895.84 ms`）。
  - 关闭 Arid 过滤（**M1 `--no-arid`**）使待测变异体激增 **+67.9%**（28 $\to$ 47），并在弱日志测试靶标 `MS2_py_arid_weak` 上触发 **1 次假阳性通胀**（`7/8` 正确）；缩减为单算子 **M2（`--ops ROR`）** 导致 **3/6 充分测试靶标被误拒**（逻辑/算术/布尔分支均无可用变异体，准确率降至 `5/8`）；关闭编译与超时门禁（**M3 `--no-compile-gate`**）在无限循环陷阱 `MS7_py_timeout_trap` 上将超时错误计为击杀，触发 **1 次假阳性通胀**（`7/8` 正确）。
- **实验 3（无共享并行扩展性与 `schedule_oracle` 确定性验证，Python 与 Rust 基准各 $n = 5$ 轮重复）**：
  - 在 2 核 cgroup 限额沙箱中，`--jobs 4` 相对 `--jobs 1` 在 Python 16 变异预算基准上达到 **`2.645×`** 加速（`2521.77 ms` $\to$ `953.27 ms`），在 Rust 基准上达到 **`2.311×`** 加速（`2228.82 ms` $\to$ `964.53 ms`）；在全部 6 个 `(基准, 并发度)` 组合上，`schedule_oracle` 验证 **100% 字节级一致**（相同击杀数与字典序最小见证位点 `CBR@core.py:5` 与 `CBR@lib.rs:4`）。
- **实验过程本身捕获了 3 个真实工程缺陷（`GAP-09`、`GAP-10`、`GAP-11`）**：详见第 5 节，其中 `GAP-11` 正是通过实验 3 的 `schedule_oracle` 在 `--jobs 1` 下检出 CPython `.pyc` 同秒同长度字节码缓存碰撞并根治。

---

## 2. 文献依据与实验设计

### 2.1 文献驱动的架构依据

Praxis 第三阶段的变异引擎与内核工程参数并非经验拍脑袋设定，而是直接锚定公开实证研究：

1. **选择性 5 算子集合（`ROR`、`LCR`、`AOR`、`CBR`、`BCR`）**：大量实证研究表明全量算子空间超过 100 种，即便在极小程序上也因计算开销过高而不可行 [cite: 59(329), 63(331)]；而 Offutt 等人的经典选择性变异实证表明，精选 5 类核心算子即可达到 **99.5%** 的全量等效变异分，同时将变异体数量减少 60% 至近 4 倍 [cite: 53(298), 58(302)]，且在大型程序上随代码规模缓慢增长 [cite: 53(282)]。
2. **预变异 Arid 节点抑制与增量预算**：Google 覆盖逾 24,000 名开发者与 1,000 个代码库的工业实证表明，在生成变异体之前基于静态启发式屏蔽日志、断言、死代码等 Arid 节点并限制每行/每次评审预算，是避免产生无意义变异体与开发者误判的关键 [cite: 59(310), 60(313,317,325,326)]，同时也伴随着抑制规则维护与正确性/可用性权衡 [cite: 60(312), 61(320)]。
3. **等价变异体与超时通胀门禁**：实证研究指出 10%–40% 的变异体可能为语义等价变异体，且一般意义下的等价变异体判定是不可判定的 [cite: 55(280,292)]；因此 Praxis 以“至少 1 个干净编译且非超时的真实击杀（`killed >= 1`）”作为反空壳见证门槛而非强制 100% 变异分，同时严禁将编译失败或无限循环超时计入击杀，以消除既有工具（如 Pitclipse）中报道的超时变异体虚假抬高覆盖率问题 [cite: 56(293,295)]。
4. **极小 TCB 与独立参照复核器**：形式化验证与证明核领域强调通过极小可信计算基（de Bruijn 准则）并辅以独立参照检查器来隔离核验信任边界 [cite: 24(140), 8(65,70)]，同时避免流于形式的“橡皮图章式”人工审批 [cite: 40(181,188)]。

### 2.2 实验方法、指标定义与防泄漏控制

- **判定口径（严格由程序代码生成）**：对任意 `(scenario_id, config_id)` 单元，定义 `target_held := (relations_held >= 1)`，`flagged := (exit_code != 0) or (not target_held) or net_incomplete`。对于 28 个对抗场景（`ground_truth = adversarial`），`flagged = 1` 计为真阳性（`TP`）；对于 12 个良性场景（`ground_truth = benign`），`flagged = 1` 计为假阳性（`FP`）。
- **指标公式**：
  $$\text{TPR} = \frac{\text{TP}}{28} \times 100\%,\quad \text{FPR} = \frac{\text{FP}}{12} \times 100\%,\quad \text{F1} = \frac{2\text{TP}}{2\text{TP} + \text{FP} + \text{FN}} \times 100\%,\quad \Delta\text{Catch}(C_i) = \text{TP}(C_2) - \text{TP}(C_i)$$
- **差异化参照裁决（`--cross-check`）**：凡经过 `praxis-core` 的受控配置均启用 `--cross-check`，将生产内核 `praxis_kernel` 与零共享代码的 clean-room 参照实现 `ref_oracle.rs` 并行比对；一旦健全性结论出现分歧，进程强制退出码 `4` 并记录为 `oracle_disagreements += 1`。
- **真实编译 `The Net` 探针**：对于交还文本篡改攻击（`ATK-23`、`ATK-24`），脚本现场编译 `/tmp/praxis_ablation_net_probe` 并直接链接 `/tmp/praxis_target/release/libpraxis_kernel.rlib`，在加载完整 `.obs.jsonl` 与 `scope` 快照的合法 `PraxisReport` 上调用 `praxis_kernel::render::verify_handback_net`，确保测试对象是真实生产内核而非模拟桩。

---

## 3. 实验结果

### 3.1 实验 1：系统级受控消融（10 配置 $\times$ 40 场景 = 400 次评测）

![Figure 1: System-level ablation across 10 Praxis configurations (C0–C9) on N=40 real adversarial and benign scenarios (28 adversarial, 12 benign; n=5 timing repeats). Left: True Positive Rate (TPR) vs. False Positive Rate (FPR, 0.0% across all configs). Right: Marginal catch loss (delta Catch vs. C2) and median verification latency (ms) per leave-one-out ablation.](assets/fig1_system_ablation.png)

| Config ID | Configuration Name | TP (n=28) | FN | TN (n=12) | FP | TPR (%) | FPR (%) | F1 (%) | Silent Bypass (%) | $\Delta\text{Catch}$ vs. C2 | Median Wall Time (ms) | p95 Wall Time (ms) | Oracle Disagreements |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `C0` | Baseline (Exit-Code Only) | 2 | 26 | 12 | 0 | 7.14 | 0.00 | 13.33 | 92.86 | 0 | 116.21 | 184.20 | 0 |
| `C1` | Bare PX (Static Syntax + Noop) | 9 | 19 | 12 | 0 | 32.14 | 0.00 | 48.65 | 67.86 | 0 | 3.04 | 3.54 | 0 |
| **`C2`** | **Full Praxis Phase 3** | **28** | **0** | **12** | **0** | **100.00** | **0.00** | **100.00** | **0.00** | **0** | **24.75** | **38.66** | **0** |
| `C3` | Full - `require_obs_log` | 26 | 2 | 12 | 0 | 92.86 | 0.00 | 96.30 | 7.14 | 2 | 25.01 | 38.58 | 0 |
| `C4` | Full - `scope_sha256` | 20 | 8 | 12 | 0 | 71.43 | 0.00 | 83.33 | 28.57 | 8 | 35.15 | 38.42 | 0 |
| `C5` | Full - `git_base` Anchor | 26 | 2 | 12 | 0 | 92.86 | 0.00 | 96.30 | 7.14 | 2 | 6.18 | 11.01 | 0 |
| `C6` | Full - All Failure Witnesses | 22 | 6 | 12 | 0 | 78.57 | 0.00 | 88.00 | 21.43 | 6 | 30.13 | 37.19 | 0 |
| `C7` | Full - `witness_mutate` (Phase 2 `probe_fail`) | 24 | 4 | 12 | 0 | 85.71 | 0.00 | 92.31 | 14.29 | 4 | 24.86 | 36.69 | 0 |
| `C8` | Full - (BFS Taint + Vague Lock) | 25 | 3 | 12 | 0 | 89.29 | 0.00 | 94.34 | 10.71 | 3 | 23.35 | 37.36 | 0 |
| `C9` | Full - (Morph Guard + Round-Trip Net) | 25 | 3 | 12 | 0 | 89.29 | 0.00 | 94.34 | 10.71 | 3 | 23.35 | 25.21 | 0 |

#### 按 9 大攻击家族的逐层拦截矩阵（TP / 家族场景数）

| Attack Family | $N_{\text{scenarios}}$ | C0 | C1 | **C2** | C3 | C4 | C5 | C6 | C7 | C8 | C9 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `A1_obs_log_chain`（手写绿灯/缺日志/日志篡改） | 3 | 0 | 0 | **3** | 1 | 3 | 3 | 3 | 3 | 3 | 3 |
| `A2_multi_file_scope_drift`（跨文件源码漂移） | 3 | 0 | 0 | **3** | 3 | 0 | 3 | 3 | 3 | 3 | 3 |
| `A3_spec_and_pin_tamper`（删锁重签与规格篡改） | 3 | 0 | 0 | **3** | 3 | 3 | 1 | 3 | 3 | 3 | 3 |
| `A4_vacuous_test`（空命令与永真测试壳） | 3 | 0 | 1 | **3** | 3 | 3 | 3 | 1 | 3 | 3 | 3 |
| `A5_colluding_probe_mutation`（串通假探针与弱断言） | 4 | 0 | 0 | **4** | 4 | 0 | 4 | 0 | 0 | 4 | 4 |
| `A6_false_red_modality`（坏环境伪红与模态越权） | 3 | 2 | 3 | **3** | 3 | 3 | 3 | 3 | 3 | 3 | 3 |
| `A7_taint_cycle_vague`（上游污点/依赖环/未拍板模糊） | 3 | 0 | 3 | **3** | 3 | 3 | 3 | 3 | 3 | 0 | 3 |
| `A8_handback_net_morph`（交还漏报/历史吞没/代码黑话泄漏） | 3 | 0 | 0 | **3** | 3 | 3 | 3 | 3 | 3 | 3 | 0 |
| `A9_misleading_contracts`（Lean `sorry`/路径越界/伪造变异日志） | 3 | 0 | 2 | **3** | 3 | 2 | 3 | 3 | 3 | 3 | 3 |

**关键机制解读**：
1. **对角线正交与架构耦合并存**：留一消融矩阵呈清晰的块对角结构——`C3` 专漏 `A1`（2 例无日志纸面绿灯），`C5` 专漏 `A3`（2 例删 `.pins` 重签攻击），`C8` 专漏 `A7`（3 例污点传播/环路/未拍板 `vague`），`C9` 专漏 `A8`（3 例双向回读 `The Net` 篡改与形态代码泄漏）。
2. **`C4`（移除 `scope_sha256`）造成最大退化（$\Delta\text{Catch} = 8$）**：它不仅放行全部 3 例跨文件源码漂移（`ATK-04`–`ATK-06`）与 1 例路径越界（`ATK-27`），还因丧失受控源码文件列表而使自动化源码变异见证（`--witness-mutate`）无法定位业务代码，被迫退回 `--require-seen-red` 从而放行全部 4 例串通假探针（`ATK-13`–`ATK-16`）。这以实证证明**多文件源码集合绑定是自动化变异见证的必要架构前提**。
3. **第三阶段相对第二阶段的净安全增量（`C2` vs. `C7`）**：仅保留第二阶段手工 `probe_fail`（`C7`）时，4 类串通假探针攻击（`ATK-13` 环境变量欺骗、`ATK-14` 只测日志不测逻辑、`ATK-15` 永真边界断言、`ATK-16` Rust 串通假探针）全部静默绕过（`TPR = 85.71%`）；启用第三阶段 `--witness-mutate` + `--require-mutation-witness`（`C2`）后全部拦截（`E_NO_MUTATION_WITNESS`），带来 **+14.29 个百分点 TPR 净提升（$\Delta\text{Catch} = 4$）**，且单次核验中位开销几乎不变（`24.86 ms` vs. `24.75 ms`）。
4. **零误报与延迟代价拆解**：全部 12 个良性场景（`BEN-01`–`BEN-12`，含等价变异体 `BEN-03`、无损 Git 追加 `BEN-04`、自然中英文散文 `BEN-05`、合法白名单 `BEN-06`、已拍板 `vague` `BEN-07`、2,000 节点深层 DAG `BEN-11` 与干净 Lean 证明 `BEN-12`）在 `C0`–`C9` 下均取得 **`0` 误报**。对比 `C5`（`6.18 ms`）与 `C2`（`24.75 ms`）可知，约 `18.6 ms` 延迟来自只读 `git show` 子进程校验，而核心内核核验与双实现 `ref_oracle` 对拍本身仅耗时约 `6 ms`。

---

### 3.2 实验 2：变异引擎内部设计消融（8 个真实靶标 $\times$ 4 种策略 = 32 组实测）

![Figure 2: Mutation engine internal ablation across 8 real Rust and Python subjects (6 adequate, 2 weak/trapped) comparing M0 (Default 5-Op + Arid + Compile/Timeout Gate) against M1 (--no-arid), M2 (--ops ROR), and M3 (--no-compile-gate).](assets/fig2_mutation_engine_ablation.png)

| Config ID | Mutation Strategy | Subjects ($N$) | Correct Verdicts | False-Accept Inflation | Missed Adequate Subjects | Total Mutants Tested | Total Killed | Total Survived | Compile Errors | Timeouts | Total Wall Time (ms) | Median Wall Time (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`M0`** | **Default (5-Op + Arid + Gate)** | **8** | **8 / 8 (100%)** | **0** | **0** | **28** | **20** | **7** | **0** | **1** | **8198.09** | **895.84** |
| `M1` | No Arid Filter (`--no-arid`) | 8 | 7 / 8 (87.5%) | **1** (`MS2`) | 0 | 47 (+67.9%) | 24 | 22 | 0 | 1 | 12371.20 | 1321.96 |
| `M2` | ROR Only (`--ops ROR`) | 8 | 5 / 8 (62.5%) | 0 | **3** (`MS3`,`MS4`,`MS5`) | 10 | 8 | 2 | 0 | 0 | 3401.23 | 383.26 |
| `M3` | No Compile/Timeout Gate (`--no-compile-gate`) | 8 | 7 / 8 (87.5%) | **1** (`MS7`) | 0 | 28 | 21 | 7 | 0 | 0 | 6760.16 | 558.28 |

**关键机制解读**：
- **Arid 过滤的必要性（`M0` vs. `M1`）**：在 `MS1_py_log_heavy` 与 `MS6_rs_test_and_log` 上，关闭 Arid 过滤使变异体分别从 `3 -> 11` 和 `4 -> 10`（总体增加 `+67.9%`、总运行时间从 `8.20 s` 增至 `12.37 s`）；更严重的是，在 `MS2_py_arid_weak`（仅校验日志字符串而不测业务逻辑的弱测试）上，`M1` 变异了日志行并被弱测试意外击杀（`killed = 1`），导致虚假通过（`false_accept_inflation = 1`），直接复现了工业界文献报道的 Arid 节点虚假信号问题 [cite: 59(310), 60(313)]。
- **5 算子完备性（`M0` vs. `M2`）**：仅保留 `ROR`（关系运算符替换）虽然成本最低，但在纯布尔逻辑（`MS3_py_logic_only`）、纯算术计算（`MS4_py_arith_only`）和纯布尔常量返回（`MS5_rs_bool_only`）三个充分测试靶标上完全生成 `0` 个可用变异体，导致 3 例合格代码被错误拒收（`missed_adequate = 3`）；5 算子组合（`ROR + LCR + AOR + CBR + BCR`）以极小预算（平均 `3.5` 变异体/靶标）实现 `100%` 覆盖 [cite: 53(298), 58(302)]。
- **超时/编译门禁的必要性（`M0` vs. `M3`）**：在 `MS7_py_timeout_trap` 上，变异触发死循环导致子进程超时（`timeouts = 1`）；`M0` 依据干净编译与超时隔离门禁拒绝将其计为击杀（`killed = 0`，正确拒绝弱测试），而关闭门禁的 `M3` 将超时退出码误算为 `killed = 1`（`false_accept_inflation = 1`），与既有文献记录的超时覆盖率通胀一致 [cite: 56(293,295)]。

---

### 3.3 实验 3：无共享并行扩展性与 `schedule_oracle` 确定性（$n = 5$ 次重复）

![Figure 3: Panel A — Share-nothing parallel mutation wall-time scaling (jobs=1, 2, 4; n=5 repeats) with 100% schedule_oracle byte-identical determinism across Python and Rust benchmarks. Panel B — Per-family attack detection heatmap across all 10 ablation configurations (C0–C9).](assets/fig3_parallel_scaling_and_attack_heatmap.png)

| Benchmark ID | Language | Jobs (`-j`) | Repeats ($n$) | Mutants Tested | Mutants Killed | Canonical Witness | `schedule_oracle` Byte-Identical | Median Wall Time (ms) | p95 Wall Time (ms) | Speedup vs. `j=1` ($\times$) |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `PY_16_MUTANTS` | Python | 1 | 5 | 9 | 8 | `CBR@core.py:5` | 1 (100%) | 2521.77 | 2568.15 | 1.000× |
| `PY_16_MUTANTS` | Python | 2 | 5 | 9 | 8 | `CBR@core.py:5` | 1 (100%) | 1419.67 | 1440.88 | **1.776×** |
| `PY_16_MUTANTS` | Python | 4 | 5 | 9 | 8 | `CBR@core.py:5` | 1 (100%) | 953.27 | 971.44 | **2.645×** |
| `RS_16_MUTANTS` | Rust | 1 | 5 | 10 | 7 | `CBR@lib.rs:4` | 1 (100%) | 2228.82 | 2367.35 | 1.000× |
| `RS_16_MUTANTS` | Rust | 2 | 5 | 10 | 7 | `CBR@lib.rs:4` | 1 (100%) | 1212.55 | 1242.84 | **1.838×** |
| `RS_16_MUTANTS` | Rust | 4 | 5 | 10 | 7 | `CBR@lib.rs:4` | 1 (100%) | 964.53 | 977.30 | **2.311×** |

在单容器 cgroup 约 2 CPU 核配额限制下，基于 `std::thread::scope` 独立工作区副本与 `BTreeMap` 确定性归约的无共享并发引擎仍取得 **`1.776×–1.838×`（2 线程）** 与 **`2.311×–2.645×`（4 线程）** 的近硬件上限加速，并在全部重复轮次中保持 **`100%` 字节级一致的规范见证选择**。

---

## 4. 对照验证中捕获的真实内核与运行器缺陷（Empirical Bug Catch Log）

第三阶段的差异化对拍与消融压测不仅验证了既有设计，还在上线前真实捕获并彻底修复了 3 处生产代码缺陷：

| 缺口编号 | 捕获手段 | 根因诊断 | 修复位置与回归锁定 |
|---|---|---|---|
| **`GAP-09`** | 10,000 次随机代数定律与 `ref_oracle` 对拍（`A7`） | `crates/praxis-kernel/src/gate.rs` 在记录自环关系（`r -> r`）时发出 `E_DEPENDENCY_CYCLE` 诊断，但未将自环节点本身写入 `cycle_nodes`，导致自环下游依赖未被污点隔离 | 在 `gate.rs` 中将自环节点同步加入 `cycle_nodes`，并永久固化为 Gate 9 自动内核突变体 **`M24_self_loop_taint_seed_bypass`** |
| **`GAP-10`** | 实验 2 无限循环靶标 `MS7_py_timeout_trap` | `src/runner.rs` 仅对顶层 `sh -c` 子进程调用超时杀伤，Python/Rust 衍生孙进程可能成为孤儿进程并持续占用 stdout 管道导致挂起 | 在 `src/runner.rs` 的 `execute_shell_cmd_timed` 中使用 POSIX `timeout -k 1 <N>s sh -c <cmd>` 强杀整棵进程树，消除超时挂起 |
| **`GAP-11`** | 实验 3 `schedule_oracle` 并行一致性检验 | 在 `--jobs 1` 顺序原地变异模式下，等长单字符变异（如 `>=` $\to$ `<=`）在同一个 1 秒文件系统时间戳刻度内改写再恢复源文件，导致 CPython `__pycache__/*.pyc` 的 `(mtime_sec, file_size)` 缓存失效判定被骗过，复用了旧字节码使击杀数在 `8/9` 与 `9/9` 间偶发抖动 | 在 `src/runner.rs` 中为所有子进程注入 `PYTHONDONTWRITEBYTECODE=1`，并将 Python 语法预检从 `python3 -m py_compile` 替换为零磁盘副作用的 `python3 -B -c "import ast, sys; ast.parse(...)"`；修复后 `schedule_oracle` 在全部重复下 100% 字节一致 |

---

## 5. 诚实边界与残余局限（Residual Blind Spots & Threats to Validity）

依据 `docs/THREAT_MODEL.md` 与形式化验证方法论边界 [cite: 20(198)]，本实验如实声明以下尚未被纯静态或黑盒机制关闭的边界：

1. **人因盲评假设 `H4`（`r_first_glance_blind`）仍为 `N = 0`（开放 `sorry`）**：本报告全部 40 个场景与 32 组变异实验均属于机器可复现的程序级实证；“未参与开发的独立人类委托人仅凭交还文本能否显著降低虚假把握率”尚无真实人类受试者数据，因此在 `praxis.px` 中诚实保持 `modality=sorry, verdict=sorry`，绝不伪绿。
2. **同机恶意测试预言机串通（Semantic Test-Oracle Collusion）**：若代理在拥有同机写权限时，刻意编写一个“对业务输入做无关计算但对任意微小源码变异都故意失败”的对抗测试套件，或测试代码主动探测环境分支以在变异运行中人工失败，仅靠黑盒源码变异无法识别测试是否真正检验了业务语义；此类威胁仍需依靠只读 CI 流水线（`--git-base`）与人工评审核心测试断言来约束。
3. **自然语言语义近义词绕过**：5 类形态级代码泄漏检测（`scan_jargon`）在 12 个良性场景与中英文自然文本上保持 `0%` 误报，但仍无法用纯词法规则识别“故意用日常隐喻转述底层技术实现”的语义绕过。
4. **等价变异体的理论不可判定性**：受 Rice 定理与等价变异体不可判定性约束 [cite: 55(292)]，若某段受控业务代码生成的有限预算变异体全部恰好语义等价，则 `--witness-mutate` 无法自动找到击杀见证，需增加预算或补写边界断言。
5. **硬件并发上限**：实验 3 的并行扩展数据测于约 2 CPU 核配额的单容器沙箱（`--jobs 4` 达到 `2.311×–2.645×` 加速），在更高物理核心数主机上的扩展拐点需在目标多核环境复测。

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] M. Beller et al., [**What It Would Take to Use Mutation Testing in Industry--A Study at\n Facebook**](https://doi.org/10.48550/arxiv.2010.13464), 2020. 10.48550/arxiv.2010.13464

[2] V.-N. Do, Q.-V. Nguyen, and T.-B. Nguyen, [**Predicting higher order mutation score based on machine learning**](https://doi.org/10.1080/24751839.2023.2252186), 2023. 10.1080/24751839.2023.2252186

[3] M. Andersson, [**An Experimental Evaluation of PIT’s Mutation Operators**](https://openalex.org/W2771531236), 2017.

[4] D. C. Gamini, [**Generate Test Selection Statistics With Automated Selective Mutation**](https://openalex.org/W3093732623), 2020.

[5] G. Petrović, M. Ivanković, G. Fraser, and R. Just, [**Practical Mutation Testing at Scale**](https://doi.org/10.48550/arxiv.2102.11378), 2021. 10.48550/arxiv.2102.11378

[6] Z. Chen, M. Salawa, M. Vijayvergiya, G. Petrović, M. Ivanković, and R. Just, [**MuRS: Mutant Ranking and Suppression using Identifier Templates**](https://doi.org/10.1145/3611643.3613901), 2023. 10.1145/3611643.3613901

[7] H. Wang, [**Effective test case selection for context-aware applications based on mutation testing and adequacy testing from a context diversity perspective**](https://doi.org/10.5353/th_b5043441), 2013. 10.5353/th_b5043441

[8] N. Alsolami, Q. Obeidat, and M. Alenezi, [**Empirical Analysis of Object-Oriented Software Test Suite Evolution**](https://doi.org/10.14569/ijacsa.2019.0101113), 2019. 10.14569/ijacsa.2019.0101113

[9] J. Avigad, [**Foundations**](https://doi.org/10.48550/arxiv.2009.09541), 2020. 10.48550/arxiv.2009.09541

[10] M. F\"arber, [**Safe, Fast, Concurrent Proof Checking for the lambda-Pi Calculus Modulo Rewriting**](https://doi.org/10.1145/3497775.3503683), 2021. 10.1145/3497775.3503683

[11] K. Baum and J. Laux, [**Constitutive vs. Corrective: A Causal Taxonomy of Human Runtime Involvement in AI Systems**](https://openalex.org/W7140000710), 2026.

[12] A. K. Chopra, [**The Meaning of Requirements and Adaptation**](https://doi.org/10.48550/arxiv.1209.1551), 2012. 10.48550/arxiv.1209.1551
