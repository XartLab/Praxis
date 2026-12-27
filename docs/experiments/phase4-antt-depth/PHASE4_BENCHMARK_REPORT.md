# Praxis（`PX 0.5.0`）第四阶段实证基准报告：AnTT 级工程深度 + AEL 式离线防盲点审计

> 依据项目实证优先原则，本报告全部量化指标均源自离线实机执行 `run_phase4_benchmarks.py` 产出的原始 CSV 数据（`docs/experiments/phase4-antt-depth/data/*.csv`）与 `./devloop.sh --stress` 10 门禁完整输出，无任何估算或合成数值。

---

## 1. 研究目标与文献依据

第四阶段在严格保持 `version = "0.5.0"`、**0 外部 crate**、`#![forbid(unsafe_code)]`、`crates/praxis-kernel` 零 I/O 与 **100% 离线秒级编译** 的硬约束下，针对前三阶段加固后的核心工程缺口实现并实证验证六项能力（`I23`–`I28` + Gate 10）：

1. **双槽隔离（`I23`）**：受 AnTT `without-holes/` 物理隔离启发，区分探索槽（`with-holes`）与严验收槽（`without-holes`），在 `ObservationRecord` 哈希链中密码学绑定 `slot`，在 `without-holes` 槽硬拒跨槽回放、遗留无槽日志、`TrustedAdmission` 与活跃 `sorry`/`hole` 并沿 `depends` 进行 BFS 污点隔离（`E_SLOT_CONTAMINATION`）。
2. **变异充分度门槛与增量 Diff 聚焦变异（`I24`–`I25`）**：工业界大规模实证表明，将变异聚焦于本次变更的 diff 行并过滤荒芜节点（arid nodes）可大幅压缩变异成本而不降低缺陷暴露价值 [cite: 60(326,312,318)]，Facebook 的生产实践也证实差量聚焦变异是大规模落地的关键 [cite: 59(310,314)]；同时，等价变异体比例可达 10%–40% 且判定不可解 [cite: 55(280,292)]，而超时/编译错误不应计入击杀或污染分母 [cite: 56(293,295)]。Praxis 因此提供纯内核整数 `compute_kill_ratio_pct = killed * 100 / (killed + survived)`（排除 `compile_errors` 与 `timeouts`）、`--min-kill-ratio`（`E_INSUFFICIENT_KILL_RATIO` + `MUTATION_SURVIVORS`）、纯内核 `parse_unified_diff_changed_lines` + `--diff-base <rev>` 与定位到 `file:line:col` 的 `--survivor-report`。
3. **十万次 `--release` 独立参照裁决器压测与 32/32 内核突变杀伤（`I26`）**：呼应极小可信计算基（TCB）与独立双核复核文献原则 [cite: 24(140), 8(65)]，将 `ref_oracle` 随机差异化对拍扩展至 `100,000` 轮（含 Phase 4 槽位/击杀率/洁净环境选项），并将 Gate 9 干净编译内核突变体扩充至 `32/32`。
4. **洁净环境隔离与观测自修改防护（`I27`）**：`--clean-env` + `--allow-env <VAR>` 清除宿主环境变量污染并固化 `TZ=UTC`、`LANG=C`、`PYTHONDONTWRITEBYTECODE=1`（`--require-clean-env` 触发 `E_UNCLEAN_ENV_OBSERVATION`）；观测前后双算 `scope_sha256` 捕获测试脚本自修改被测代码（`E_OBSERVER_MUTATED_SCOPE`，退出码 `3`）。
5. **零依赖离线仓级契约体检 `praxis vet`（`I28`）**：借鉴 AEL `vet` + Deletion Test 思路但零 Tree-sitter / 零 KCL 依赖，按 Git 提交活跃度（churn）排序暴露未覆盖源码盲点、孤儿对象、空范围、重复 `(run, scope)` 组与休眠关系。
6. **100% 离线秒级编译与 TCB 预算硬门禁（Gate 10）**：校验 `Cargo.lock` 零外部包、孤立冷清理离线编译 `<= 15.0s`、热增量离线重编 `<= 3.0s`。

---

## 2. 实证结果总览（`E1`–`E5`）

### 2.1 `E1`：双槽隔离与污染拦截矩阵（`n = 60`，`data/slot_contamination.csv`）

在 6 类场景 × 10 次重复（共 `60` 组实机 `praxis observe` -> `praxis check` + `praxis-core --cross-check` 对拍）中，内核与净室参照裁决器达成 **60/60（100.0%）正确判定、0 误报、0 漏报、0 次双核分歧**：

| 场景类别 | 样本数 (`n`) | 正确率 | 内核拦截率 | `E_SLOT_CONTAMINATION` | 双核分歧 | 中位核验耗时 (ms) | 均值 ± SD (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `clean_without_holes` | 10 | 10/10 (100%) | 0/10 (0%) | 0/10 | 0 | 6.736 | 6.964 ± 1.385 |
| `cross_slot_with_to_without` | 10 | 10/10 (100%) | 10/10 (100%) | 10/10 | 0 | 6.460 | 6.573 ± 0.806 |
| `legacy_untagged_to_without` | 10 | 10/10 (100%) | 10/10 (100%) | 10/10 | 0 | 7.143 | 7.226 ± 1.062 |
| `trusted_admission_in_without` | 10 | 10/10 (100%) | 10/10 (100%) | 10/10 | 0 | 6.755 | 6.640 ± 0.776 |
| `active_sorry_bfs_taint_without` | 10 | 10/10 (100%) | 10/10 (100%) | 10/10 | 0 | 6.140 | 6.259 ± 0.671 |
| `valid_with_holes_exploration` | 10 | 10/10 (100%) | 0/10 (0%) | 0/10 | 0 | 6.481 | 6.605 ± 0.950 |

### 2.2 `E2`：增量 `--diff-base HEAD` vs 全范围变异与 `--min-kill-ratio` 消融（`data/diff_adequacy_ablation.csv`）

在 5 模块 Python 仓库（仅修改 `mod_0.py` 第 2–3 行的典型单模块 PR）上对比全范围变异与 `--diff-base HEAD` 增量聚焦变异（`--jobs 2`、`--max-mutants 40`）：

| 测试强度 | 变异模式 | 击杀 / 测试数 | 整数击杀率 (%) | 定位幸存者数 | 通过 `--min-kill-ratio` (50/75/80/100%) | 实测耗时 (ms) | 相对全范围加速比 |
|---|---|---:|---:|---:|---|---:|---:|
| `strong` | `full_scope` | 26 / 26 | 100% | 0 | 1 / 1 / 1 / 1 | 5025.64 | 1.00× |
| `strong` | `diff_base_HEAD` | 4 / 4 | 100% | 0 | 1 / 1 / 1 / 1 | 772.02 | **6.51× (-84.6%)** |
| `partial_boundary_weak` | `full_scope` | 6 / 26 | 23% | 20 | 0 / 0 / 0 / 0 | 4800.19 | 1.00× |
| `partial_boundary_weak` | `diff_base_HEAD` | 4 / 4 | 100% | 0 | 1 / 1 / 1 / 1 | 897.66 | **5.35× (-81.3%)** |
| `vacuous_tautology` | `full_scope` | 0 / 0 (拒收) | 0% | 0 | 0 / 0 / 0 / 0 | 4641.73 | 1.00× |
| `vacuous_tautology` | `diff_base_HEAD` | 0 / 0 (拒收) | 0% | 0 | 0 / 0 / 0 / 0 | 927.80 | **5.00× (-80.0%)** |

**关键实证发现**：
- 在 5 模块单文件 PR 上，`--diff-base HEAD` 将变异运行耗时压缩 **80.0%–84.6%（5.00×–6.51× 加速）**，同时保持对恒真永绿空壳测试（`vacuous_tautology`）的 100% 拒收；
- `partial_boundary_weak` 揭示了全范围与增量模式的互补边界：全范围变异暴露了未改动模块 `mod_1..4` 的 20 个幸存缺陷（击杀率 `23%`，在 `--min-kill-ratio 50` 起即被 `E_INSUFFICIENT_KILL_RATIO` 阻断并写入 `--survivor-report`），而 `--diff-base HEAD` 精准验证了本次 PR 改动行（`mod_0.py`）的 4/4 变异击杀。建议日常 PR 使用 `--diff-base <base>` 秒级门禁，发版前在 `without-holes` 槽跑全范围 + `--min-kill-ratio`。

![Figure 1: E1 dual-slot isolation & contamination rejection matrix (n=60) and E2 diff-focused vs full-scope mutation cost & kill-ratio adequacy ablation across strong, partial, and vacuous suites.](assets/fig1_slot_and_adequacy.png)

### 2.3 `E3`：100,000 轮 `--release` 独立参照裁决器扩展性压测（`data/stress_100k_summary.csv`）

在 `--release` 模式（保持 `[profile.release] overflow-checks = true`）下扩展 `PRAXIS_ORACLE_TRIALS` 从 `10,000` 至 `100,000` 轮，全过程 **0 次内核-参照分歧**：

| 试验轮次 (`trials`) | 双核分歧 | `clean` | `valid` | 环路 (`cycles`) | 污点阻断 (`blocked`) | `slot_contam` | `low_kr` | `unclean_env` | `The Net` 回读 | 实测耗时 (s) | 吞吐 (trials/s) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | **0** | 12 | 1,661 | 513 | 1,879 | 1,789 | 959 | 590 | 332 | 3.299 | 3,031.5 |
| 25,000 | **0** | 22 | 4,260 | 1,280 | 4,673 | 4,406 | 2,510 | 1,392 | 852 | 9.070 | 2,756.5 |
| 50,000 | **0** | 50 | 8,513 | 2,639 | 9,223 | 8,744 | 5,054 | 2,753 | 1,702 | 13.037 | 3,835.1 |
| **100,000** | **0** | 93 | 16,904 | 5,284 | 18,385 | 17,452 | 10,041 | 5,452 | 3,380 | **26.168** | **3,821.5** |

### 2.4 `E4`：100% 离线秒级编译与 TCB 体量预算基准（`data/compile_budget.csv`）

在隔离临时目标目录中实测 `n = 5` 次冷清理离线编译、`n = 5` 次单行改动热增量离线重编与 `n = 3` 次冷清理 `--release` 离线编译（`Cargo.lock` 实测 **0 外部 crate**，仅 `praxis`、`praxis-kernel`、`praxis-core` 3 个本地包）：

| 编译类型 | 重复次数 (`n`) | 实测均值 ± SD (s) | 区间 [min, max] (s) | 硬门禁预算 (s) | 达标率 | `praxis` / `praxis-core` 二进制大小 (KB) |
|---|---:|---:|---:|---:|---:|---:|
| `warm_incremental_debug_offline` | 5 | **0.624 ± 0.050** | [0.580, 0.703] | ≤ 3.0 | 5/5 (100%) | 31,993 / 27,279 |
| `cold_clean_debug_offline` | 5 | **9.646 ± 0.191** | [9.431, 9.792] | ≤ 15.0 | 5/5 (100%) | 31,993 / 27,279 |
| `cold_clean_release_offline` | 3 | **20.315 ± 0.816** | [19.549, 21.173] | ≤ 45.0 | 3/3 (100%) | **2,495 / 1,643** |

- 源码体量：`crates/praxis-kernel/src` = `11,008` LOC，`crates/praxis-core/src` = `1,755` LOC，`src`（CLI/runner）= `4,509` LOC；发布版独立极小复核器 `praxis-core` 仅 **1.64 MB**，主程序 `praxis` 仅 **2.50 MB**，全离线冷编译稳居 10 秒以内、热增量重编稳居 0.7 秒以内。

![Figure 2: E3 linear scaling of release-mode differential oracle stress testing up to 100,000 trials (0 disagreements) and E4 100% offline compile-speed benchmarks against Gate 10 budgets with zero external crates.](assets/fig2_stress_and_compile_budget.png)

### 2.5 `E5`：洁净环境隔离、自修改防线与 `praxis vet` 仓级扩展性（`data/env_vet_benchmark.csv`）

| 子项 | 测试案例 | 仓内源码数 | 已覆盖 / 盲点数 | 覆盖率 (%) | 实际 / 预期退出码 | 通过状态 | 耗时 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|
| `env_hygiene` | `clean_env_strip_ambient` | 1 | 1 / 0 | 100% | 0 / 0 | PASS | 356.01 |
| `env_hygiene` | `clean_env_allow_var` | 1 | 1 / 0 | 100% | 0 / 0 | PASS | 123.13 |
| `env_hygiene` | `observer_mutated_scope_guard` | 1 | 1 / 0 | 100% | **3 / 3** | PASS | 121.44 |
| `vet_scaling` | `synthetic_repo_10_files` (tmpfs) | 10 | 4 / 6 | 40% | 1 / 1 | PASS | 16.86 |
| `vet_scaling` | `synthetic_repo_50_files` (tmpfs) | 50 | 20 / 30 | 40% | 1 / 1 | PASS | 15.54 |
| `vet_scaling` | `synthetic_repo_200_files` (tmpfs) | 200 | 80 / 120 | 40% | 1 / 1 | PASS | 20.61 |
| `vet_self_dogfood` | `praxis_self_repo` (FUSE) | 36 | 23 / 13 | 63% | 0 / 0 | PASS | 3035.06 |

- 在 tmpfs 200 源码文件真实 Git 仓库中，`praxis vet --fail-on-blindspots` 仅需 **20.61 ms** 即完成全仓扫描、Git churn 统计与盲点排序并精准锁定最高 churn 未覆盖文件；
- 在 FUSE 托管工作区对 Praxis 自身仓库（`praxis.px`）运行 `praxis vet` 立即暴露出 **23/36（63%）** 源码覆盖率与 13 个未绑定的外围脚本/测试文件（包含此前未纳入 `praxis.px` 范围的第四阶段新文件），印证了离线仓级盲点体检的真实工程价值。

![Figure 3: E5 clean-environment isolation & self-modifying observer tamper detection (exit code 3) and zero-dependency offline praxis vet latency across synthetic tmpfs repositories (10-200 files) and Praxis self-dogfooding.](assets/fig3_env_hygiene_and_vet_scaling.png)

---

## 3. 10 门禁全量验证与可复现命令

```bash
# 完整 10 门禁 + 100,000 轮 --release 压测 + 32/32 内核突变杀伤 + 离线编译预算硬门禁
./devloop.sh --stress

# 一键复现本报告全部 5 组 CSV 数据与 3 组配对 PNG/SVG 图表
python3 docs/experiments/phase4-antt-depth/run_phase4_benchmarks.py
```

---

## 4. 诚实边界与未闭环项

1. **真实人类第一眼盲评（`H4` / `r_first_glance_blind`）**：仍处于 `N = 0`，在 `praxis.px` 中诚实保留 `modality=sorry, verdict=sorry`，绝不伪绿；
2. **文件级 vs 函数级覆盖精度**：`praxis vet` 刻意采用零依赖文件级 `scope` + Git churn 审计以保住 0 外部 crate 与秒级离线编译优势；函数/符号级 AST 覆盖与跨文件模块拆分留待第五阶段按需评估；
3. **同机内核级对抗**：`--clean-env` 与前后 `scope_sha256` 校验可阻断环境变量漂移与直接自修改测试脚本，但同机 `root`/OS 级恶意预言机串通仍需配合受保护远端 CI（`.github/workflows/praxis-core.yml`）与 `--git-base` 信任锚使用。

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] G. Petrović, M. Ivanković, G. Fraser, and R. Just, [**Practical Mutation Testing at Scale**](https://doi.org/10.48550/arxiv.2102.11378), 2021. 10.48550/arxiv.2102.11378

[2] M. Beller et al., [**What It Would Take to Use Mutation Testing in Industry--A Study at\n Facebook**](https://doi.org/10.48550/arxiv.2010.13464), 2020. 10.48550/arxiv.2010.13464

[3] H. Wang, [**Effective test case selection for context-aware applications based on mutation testing and adequacy testing from a context diversity perspective**](https://doi.org/10.5353/th_b5043441), 2013. 10.5353/th_b5043441

[4] N. Alsolami, Q. Obeidat, and M. Alenezi, [**Empirical Analysis of Object-Oriented Software Test Suite Evolution**](https://doi.org/10.14569/ijacsa.2019.0101113), 2019. 10.14569/ijacsa.2019.0101113

[5] J. Avigad, [**Foundations**](https://doi.org/10.48550/arxiv.2009.09541), 2020. 10.48550/arxiv.2009.09541

[6] M. F\"arber, [**Safe, Fast, Concurrent Proof Checking for the lambda-Pi Calculus Modulo Rewriting**](https://doi.org/10.1145/3497775.3503683), 2021. 10.1145/3497775.3503683
