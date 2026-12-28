# Praxis（PX 0.5.0）第七阶段实证消融与跨体系对照报告

> **实证基线**：本报告全部定量数据均由 `/home/sandbox/workspace/praxis/docs/experiments/phase7-ael-ablation/run_phase7_ablation.py` 驱动**真实编译后的 Rust Release 二进制**（`praxis` + 独立内核验证器 `praxis-core --cross-check`，`overflow-checks = true`、`0` 外部 crate、100% 离线）实机测得，零模拟、零硬编码；四体系（`0xff-ai/ael`、`anthropics/rattle`+`AnTT`、`leanprover/lean4`、`mouriya-s-lab/SSoT`）架构事实严格引自源码级审计报告 `four_systems_audit/audit_report.md`。

---

## 1. 核心实证结论（Executive Summary）

1. **融合静态契约治理与实时实证见证缺一不可（E1，`N = 24` 场景 $\times$ `6` 配置 = `144` 次实机裁决，`0` 次双实现分歧）**：
   - **完整 Praxis Phase 7 (`P0`)** 达成 **16/16（100.0%）攻击拦截率（TPR）**、**0/8（0.0%）良性误报率（FPR）**、**0/3（0.0%）同文件无关修改误报过期率（False Staleness）**、**100.0% F1**，中位裁决耗时 **32.90 ms**。
   - **模拟 AEL 纯静态范式 (`P4`)** 在结构/签名/架构边界/钩子/Unicode 攻击上保持 `0.0%` 误报，但**漏检全部 6/6 语义与实证类攻击（F1 家族 0% 拦截，总 TPR 62.50%、F1 76.92%）**：函数体掏空而签名不变（`ATK_01`）、永真测试壳（`ATK_02`）、`|| true` 吞错（`ATK_03`）、纸面绿灯无实测日志（`ATK_04`）、数值 `NaN` 静默泄漏（`ATK_05`）、CPU 伪冒 `cuda`（`ATK_06`）。
   - **模拟纯执行验证范式 (`P5`)** 拦住全部 `6/6` 运行时实证攻击，但**漏检全部 7/7 仓库级契约与结构治理攻击（F2 家族 0%、F3 家族 0%，总 TPR 56.25%、F1 64.29%）**，且在同文件无关修改上触发 **3/3（100.0%）误报过期（总 FPR 37.50%）**。
2. **第七阶段每项新增机制在留一消融（LOO）中均产生正交、不可替代的边际贡献（E1 & E2）**：
   - 消融细粒度锚定（`P1`）：总 TPR 跌至 **75.00%（12/16）**，FPR 飙升至 **37.50%（3/8）**，无关编辑误报过期率从 **0.0%** 恶化至 **100.0%（3/3）**（验证 **H7-A**）。四语言（Rust / Python / TypeScript / Go）独立对照（E2）同样呈现 `4/4` 一致性：整文件哈希在四语言上均为 `100%` 误报过期且 `0%` 检出破坏性签名变更，锚定模式在四语言上均为 `0%` 误报过期、`100%` 检出函数体篡改、`100%` 阻断破坏性签名变更。
   - 消融 3 级 `SignatureCompat`（`P2`）：当测试同步更新导致执行全绿时，漏检全部破坏性参数个数与返回类型变更（`ATK_07`、`ATK_08`），TPR 跌至 **87.50%（14/16）**（验证 **H7-B**）。
   - 消融 `--sync-claims` 护栏（`P3`）：无法守住未决 `sorry` 声明不被自动同步覆盖（`ATK_14`），TPR 跌至 **93.75%（15/16）**。
3. **大仓库扩展与不可信缓存隔离（E3，`50` $\to$ `2,000` 源码文件 + `60` 诱饵文件）**：
   - 在 `2,000` 个多语言源码文件规模下（并行扫描 + 重型目录 `node_modules/`、`target/`、`vendor/` 100% 剪枝），`praxis vet` 冷启动 **115.76 ms**、热缓存中位数 **93.27 ms**、单文件修改局部失效 **106.68 ms**、`--no-cache` **108.03 ms**（热缓存加速比 **1.05x–1.16x**）。
   - 所有 5 档规模（`50 / 200 / 500 / 1,000 / 2,000`）均达成 **100% 逐字节输出等价**（`cold == warm == --no-cache` 且 `1-edit == --no-cache`），且损坏 `.praxis/repo_index.v1.tsv` 绝不影响 `praxis-core --cross-check` 裁决。
4. **TCB 与零依赖约束（E4）**：
   - 外部 crate 仍严格为 **`0`**；`praxis-kernel` **20,558 LOC**（纯函数、零 I/O、`#![forbid(unsafe_code)]`），独立内核验证器 `praxis-core` **2,145 LOC**，宿主 CLI **9,982 LOC**，集成测试 **8,531 LOC**。

---

## 2. 跨体系架构定位对照（基于四仓库源码级审计）

| 维度 | Praxis（PX 0.5.0 Phase 7） | AEL (`0xff-ai/ael`) | Rattle / AnTT (`anthropics/rattle`) | Lean 4 (`leanprover/lean4`) | SSoT (`mouriya-s-lab/SSoT`) |
|---|---|---|---|---|---|
| **外部依赖与运行时** | **0 外部 crate**（纯 Rust stdlib，100% 离线） | 20 crate + KCL `v0.13.4` + 12 个 Tree-sitter C/C++ 绑定 + `gix` + Bun/Vite | 4 第三方 crate 白名单（`libc`/`mimalloc`/`serde_json`/`num-bigint`） | C++/Lean 原生栈 + 极少底层库（`mimalloc`/`cadical`） | 5 重异构运行时（TS/Bun + Java VDMJ + LikeC4 + Quint + Rust/Skia） |
| **细粒度代码锚定与签名分级** | 零递归迭代 `@px-label` + 4 语言符号签名 + 3 级 `SignatureCompat` | 12 语言 Tree-sitter AST + `SignatureCompat` | 无（面向自研语言编译器与 ELF 机器码） | 无外部多语言仓库锚定 | 正则/反射胶水（无原生多语言符号签名器） |
| **真实执行实证与防空壳** | **有**：`.obs.jsonl` 哈希链 + 5 算子变异目击 + 数值/设备硬门禁 | **无**（不执行测试、不钉普通函数体、改坏算法签名不变即绿） | **有**（形式化证明到 x86 机器码，但存 `main` OOM 与 `x86-CLAIM` 接缝） | **有**（内核逻辑证明，面向封闭形式语言） | 有限（VDMJ/Quint 规格级模拟，不验真实代码执行） |
| **大仓库加速与 TCB 隔离** | 无守护进程 `std::thread::scope` + 不可信 `.praxis/repo_index.v1.tsv`（`praxis-core` 不读缓存） | Per-Worktree UDS Daemon + 内容哈希 `FileData` 缓存 | `.oantt` DAG 缓存 + 双槽隔离（历史 31 个假命题中 21 个来自缓存层） | 5 轨传递哈希（`.olean`/`.olean.private`） | 三层全链重编 + 2,744 行 `explain.ts` 同步机 |
| **人类可读契约与防投机红线** | 单源内联 `explain`/`review`/`onboard` + `rejected_alternatives` + `change` 窗口 + `.pins` 零漂移 `--sync-claims` | `contract`/`vet`/`review`/`change` + 风险分级 R0–R4 + 双轨盲测 | `The Net` 双向回读 + `TrustedAdmission` 硬门禁 + `CLAIM.md` 账本 | `FileWorker` 交互式 LSP + Fail-Closed 公理收集 | 1.46 MB 展示层 + 独立 `explain/` 第二真相源 |

---

## 3. E1：跨范式与第七阶段留一消融（`N = 24` $\times$ `6` 配置）

原始数据见 `data/e1_paradigm_ablation_summary.csv` 与 `data/e1_paradigm_ablation_matrix.csv`（全部 `144` 次裁决均经过真实二进制执行，且所有含锚定/无锚定基线配置均各自原生建库观察，消除哈希混杂）。

| 配置 (`config_id`) | 说明 | TP (个) | FN (个) | TN (个) | FP (个) | 攻击拦截率 TPR (%) | 良性误报率 FPR (%) | F1 (%) | 无关编辑误报过期 (%) | 中位耗时 (ms) | 双实现分歧 (次) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `P0_full_praxis_p7` | Full Praxis Phase 7 (Static + Empirical + Oracle) | 16 | 0 | 8 | 0 | **100.0** | **0.0** | **100.00** | **0.0** | 32.90 | 0 |
| `P1_no_anchors` | Ablate Anchors (Whole-File Scope Only) | 12 | 4 | 5 | 3 | 75.0 | 37.5 | 77.42 | 100.0 | 23.52 | 0 |
| `P2_no_sig_compat` | Ablate SignatureCompat (No 3-Level Diff) | 14 | 2 | 8 | 0 | 87.5 | 0.0 | 93.33 | 0.0 | 4.55 | 0 |
| `P3_no_sync_guard` | Ablate Sync-Claims Pin/Sorry Guard | 15 | 1 | 8 | 0 | 93.75 | 0.0 | 96.77 | 0.0 | 33.97 | 0 |
| `P4_ael_static_only` | AEL-Style Static-Only (No Live Obs/Mutation/Numerics) | 10 | 6 | 8 | 0 | 62.5 | 0.0 | 76.92 | 0.0 | 30.58 | 0 |
| `P5_exec_only_no_repo` | Execution-Only (No Vet/Forbids/Anchors/SigDiff/Hooks) | 9 | 7 | 5 | 3 | 56.25 | 37.5 | 64.29 | 100.0 | 4.06 | 0 |

![Figure 1: Cross-paradigm and leave-one-out ablation across 24 real repositories (16 adversarial attacks in 4 threat families + 8 benign scenarios including 3 same-file unrelated edits).](assets/fig1_cross_paradigm_ablation.png)

### 按威胁家族拆解（来自 `e1_paradigm_ablation_matrix.csv`）
- **F1 语义与实证攻击（6 场景：`ATK_01`–`ATK_06`）**：`P0`/`P1`/`P2`/`P3`/`P5` 均达到 **100%（6/6）**；**`P4`（AEL 风格纯静态）为 0%（0/6）**，证明仅靠静态 AST 与架构图谱无法防范签名不变的算法掏空、永真测试、数值 `NaN` 与设备伪造。
- **F2 锚定与签名兼容攻击（4 场景：`ATK_07`–`ATK_10`）**：`P0`/`P3`/`P4` 为 **100%（4/4）**；`P2`（去 `SignatureCompat`）跌至 **50%（2/4）**（漏过参数增删与返回类型破坏）；`P1`/`P5`（去锚定）跌至 **0%（0/4）**（当测试随之改名或通过时，整文件模式无法发现公开符号删除或未闭合 `@px-label`）。
- **F3 架构边界、盲点与钩子篡改（3 场景：`ATK_11`–`ATK_13`）**：`P0`–`P4` 均为 **100%（3/3）**；**`P5`（纯执行）为 0%（0/3）**，证明脱离仓库级 `vet`/`forbids` 与 SHA-256 钩子校验的纯测试验证会漏过跨层越界依赖、影子盲点文件与被静默篡改的 pre-commit 钩子。
- **F4 同步护栏与防欺骗（3 场景：`ATK_14`–`ATK_16`）**：`P0`/`P1`/`P2`/`P4`/`P5` 为 **100%（3/3）**；`P3`（去 `--sync-claims` 守卫）跌至 **67%（2/3）**（漏过 `sorry` 自动升级）。
- **B-Churn 同文件无关编辑通过率（3 场景：`BEN_02`/`BEN_03`/`BEN_08`）**：`P0`/`P2`/`P3`/`P4` 均为 **100%（3/3 无误报）**；`P1`/`P5` 均为 **0%（3/3 全部误报过期）**。

---

## 4. E2：四语言细粒度锚定精度对照（`Rust / Python / TypeScript / Go`）

原始数据见 `data/e2_anchor_multilang.csv`（每门语言分别在 `whole_file_scope` 与 `anchored_scope` 下执行 3 类真实编辑 + `praxis-core --cross-check` + `praxis diff --base HEAD --fail-on breaking`）：

| 语言 | 模式 | 无关编辑误报过期 (`0`=无误报) | 函数体篡改检出 (`1`=检出) | 破坏性签名变更阻断 (`1`=阻断) | `check` 耗时 (ms) | `diff` 耗时 (ms) |
|---|---|---:|---:|---:|---:|---:|
| Rust | `whole_file_scope` | 1 | 1 | 0 | 3.35 | 15.06 |
| Rust | `anchored_scope` | **0** | **1** | **1** | 3.48 | 25.69 |
| Python | `whole_file_scope` | 1 | 1 | 0 | 6.04 | 19.26 |
| Python | `anchored_scope` | **0** | **1** | **1** | 3.57 | 24.27 |
| TypeScript | `whole_file_scope` | 1 | 1 | 0 | 4.58 | 17.53 |
| TypeScript | `anchored_scope` | **0** | **1** | **1** | 3.58 | 21.91 |
| Go | `whole_file_scope` | 1 | 1 | 0 | 3.30 | 15.37 |
| Go | `anchored_scope` | **0** | **1** | **1** | 3.69 | 23.17 |

![Figure 2: Multi-language anchor granularity comparison across Rust, Python, TypeScript, and Go showing 0% false staleness and 100% body-drift and breaking-signature detection.](assets/fig2_anchor_granularity_multilang.png)

实测表明：纯 Rust 零递归状态机在四门主流语言上实现了与 Tree-sitter 方案同向的细粒度隔离收益（`check` 耗时均在 **3.48–3.69 ms**、`diff` 在 **21.91–25.69 ms**），且无需任何 C/C++ 原生绑定或外部 crate。

---

## 5. E3：大仓库扩展性与并行索引缓存消融（`50`–`2,000` 源码文件）

原始数据见 `data/e3_large_repo_scaling.csv`（每档规模均混入 `60` 个位于 `node_modules/`、`target/`、`vendor/` 的重型诱饵源码文件，全部在 `/tmp` 本地文件系统下实测）：

| 源码文件数 (`N`) | 实际扫描数 (`scanned`) | 冷建缓存 `cold` (ms) | 热命中中位数 `warm` (ms, `n=3`) | 单文件修改 `1-edit` (ms) | 无缓存并行 `--no-cache` (ms, `n=3`) | 热缓存加速比 (`x`) | `cold/warm/nocache` 字节一致 | `1-edit` 失效一致 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50 | 50 | 12.97 | 12.14 | 11.46 | 12.79 | 1.05x | 1/1 | 1/1 |
| 200 | 200 | 21.03 | 24.53 | 26.17 | 26.21 | 1.07x | 1/1 | 1/1 |
| 500 | 500 | 36.09 | 31.13 | 31.52 | 34.25 | 1.10x | 1/1 | 1/1 |
| 1,000 | 1,000 | 71.23 | 52.46 | 58.85 | 56.29 | 1.07x | 1/1 | 1/1 |
| 2,000 | 2,000 | 115.76 | 93.27 | 106.68 | 108.03 | 1.16x | 1/1 | 1/1 |

![Figure 3: Large-repository vet latency scaling from 50 to 2,000 source files (with 60 pruned vendor/build decoys) and warm cache speedup under strict 100% byte-identical output parity.](assets/fig3_large_repo_scaling_and_cache.png)

### 诚实性能观察与下一步优化边界
- **绝对吞吐优异**：在 2,000 个多语言源码文件规模下，完整 `praxis vet`（含 `forbids` 依赖分析与盲点检测）热态仅需 **93.27 ms**（冷态 **115.76 ms**），所有 60 个重型诱饵目录文件均被 100% 剪枝（`scanned == N`），且缓存损坏后 `praxis-core --cross-check` 不受丝毫影响（参见 `tests/phase7_ael_p0_usability.rs::p7_5`）。
- **为何当前热缓存加速比仅 `1.05x–1.16x`**：在当前实现中，`scan_repo_index` 已经命中 `.praxis/repo_index.v1.tsv` 并跳过索引重算，但 `praxis vet` 在下一步调用 `collect_vet_file_contents` 时仍会重读一遍源文件内容以扫描 `forbids` 导入边。这一实证测量直接指出下一阶段（Phase 8）的明确优化点：将 `forbids` 边提取直接消费缓存中的 `local_imports` 索引（并以 `--no-cache` 保持逐字节等价校验），即可在不进入 TCB 的前提下进一步拉大热缓存加速比。

---

## 6. E4：TCB 体量、工作流开销与已知局限

原始数据见 `data/e4_workflow_and_footprint.csv`：

| 指标 | 实测值 | 单位 |
|---|---:|---|
| `crates/praxis-kernel`（零 I/O 纯内核） | 20,558 | LOC |
| `crates/praxis-core`（独立极简验证器 + `ref_oracle`） | 2,145 | LOC |
| `src/`（宿主 CLI、观测器、钩子与缓存） | 9,982 | LOC |
| `tests/`（端到端与红队集成测试） | 8,531 | LOC |
| 外部 Cargo crate 依赖数 | **0** | count |
| Praxis 自身仓库 `vet`（位于云端 FUSE `vmstorage`） | 9,790.75 | ms |
| Praxis 自身仓库 `review`（位于云端 FUSE `vmstorage`） | 9,638.40 | ms |
| Praxis 自身仓库 `onboard`（位于云端 FUSE `vmstorage`） | 1,308.98 | ms |
| 自身仓库命令退出码 | `vet=0, review=0, onboard=0` | rc |

### 诚实局限与尚未闭合的外部实证缺口
1. **云端 FUSE 存储放大了多 subject 重复读取开销**：E3 在本地 `/tmp` tmpfs 上 2,000 文件仅需 `93.27 ms`，而 E4 在 `/home/sandbox/workspace/praxis`（云端 FUSE `vmstorage`）上运行 `vet`/`review` 耗时约 `9.6–9.8 s`，主因是 `praxis.px` 包含 30+ 个 `subject` 且多个 `subject` 的 `scope` 重复引用相同核心文件（如 `crates/praxis-kernel/src/praxis.rs`），`populate_artifacts_from_dir` 尚未做单次调用内读缓存去重。
2. **仅支持 4 门主流语言的迭代签名解析器**：相比 AEL 的 12 语言 Tree-sitter AST，Praxis Phase 7 零递归状态机覆盖 Rust / Python / TypeScript / Go 的 `@px-label` 与顶层函数/方法签名；复杂宏展开、重载签名或其余 8 门语言需通过 `@px-label` 显式区域锚定兜底。
3. **无真实 GPU 硬件运行**：当前沙盒为 CPU-only 环境，CUDA/MPS/ROCm 硬件设备门禁通过合成/离线进程测试与 CPU 实测验证，未在真实物理 GPU 上运行。
4. **人类受试者首眼盲测（`H4` / `r_first_glance_blind`）仍为 `N = 0`**：依据 `docs/THEORY.md §5.2` 门禁 1，该关系在 `specs/05_real_world_gaps.px` 中继续诚实保留 `verdict=sorry`，绝不以机器测试替代真人评估。

---

## 7. 一键离线复现

```bash
cd /home/sandbox/workspace/praxis
RUSTUP_HOME=/tmp/rustup CARGO_HOME=/tmp/cargo PATH="/tmp/cargo/bin:$PATH" \
  CARGO_TARGET_DIR=/tmp/praxis_target \
  python3 docs/experiments/phase7-ael-ablation/run_phase7_ablation.py
```
