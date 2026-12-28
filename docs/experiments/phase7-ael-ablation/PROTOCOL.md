# Praxis（PX 0.5.0）第七阶段跨体系对照与受控消融实验方案（Pre-Registered Protocol）

> **状态**：实验协议与自动化离线复现脚本 `docs/experiments/phase7-ael-ablation/run_phase7_ablation.py` 已冻结落盘；待云端沙盒 VM 恢复空闲后执行实测并自动填入 `data/*.csv` 与 `assets/fig1..fig3.{png,svg}`，**当前文档不预填任何未实测运行结果**。

---

## 1. 研究问题与对照定位（基于源码级四体系审计）

依据本地完整源码审计报告 `four_systems_audit/audit_report.md`（对 `0xff-ai/ael`、`anthropics/rattle`+`AnTT`、`leanprover/lean4`、`mouriya-s-lab/SSoT` 逐仓实证核验），四套系统与 Praxis Phase 7 在架构取舍上呈现互补边界：

| 维度 | Praxis（PX 0.5.0 Phase 7） | AEL (`0xff-ai/ael`) | Rattle / AnTT (`anthropics/rattle`) | Lean 4 (`leanprover/lean4`) | SSoT (`mouriya-s-lab/SSoT`) |
|---|---|---|---|---|---|
| **外部依赖与运行时** | **0 外部 crate**（纯 Rust stdlib，100% 离线编译） | 20 crate + KCL `v0.13.4` + 12 个 Tree-sitter C/C++ 绑定 + `gix` + Bun/Vite | 4 个第三方 crate 白名单（`libc`/`mimalloc`/`serde_json`/`num-bigint`） | C++/Lean 原生栈 + 极少底层库（`mimalloc`/`cadical`） | 5 重异构运行时（TS/Bun + Java VDMJ + LikeC4 + Quint + Rust/Skia） |
| **细粒度代码锚定与签名分级** | 零递归迭代 `@px-label` + 4 语言符号签名 + 3 级 `SignatureCompat` | 12 语言 Tree-sitter AST + `SignatureCompat` | 无（面向自研语言编译器与 ELF 机器码） | 无外部多语言仓库锚定 | 正则/私有反射胶水（无原生多语言符号签名器） |
| **真实执行实证与变异防空壳** | **有**：`.obs.jsonl` 哈希链 + 5 算子变异目击 + 数值/设备硬门禁 | **无**（绝不执行测试、不钉普通函数体、改坏算法签名不变即绿） | **有**（形式化证明到 x86 机器码，但仍存 `main` OOM 与 `x86-CLAIM` 实测接缝） | **有**（内核逻辑证明，默认面向封闭语形而非实测回归） | 有限（VDMJ/Quint 规格级模拟，不验真实生产代码执行） |
| **大仓库增量加速与 TCB 隔离** | 无守护进程 `std::thread::scope` + 不可信 `.praxis/repo_index.v1.tsv`（`praxis-core` 绝不读缓存） | Per-Worktree UDS Daemon + 内容哈希 `FileData` 缓存 | `.oantt` DAG 缓存 + 双槽隔离（但历史 31 个假命题中 21 个来自缓存层） | 5 轨传递哈希（`.olean`/`.olean.private`） | 三层全链重编 + 2,744 行 `explain.ts` 同步机 |
| **人类可读契约与防投机红线** | 单源内联 `explain`/`handback`（`The Net` 双向回读）+ `rejected_alternatives` + `change` 窗口 + `.pins` 零漂移 `--sync-claims` | `contract`/`vet`/`review`/`change` + 风险分级 R0–R4 + 双轨盲测 | `The Net` 打印回读 + `TrustedAdmission` 3 处硬门禁 + `CLAIM.md` 公开账本 | `FileWorker` 交互式 LSP + Fail-Closed 公理收集 | 1.46 MB 展示层 + 独立 `explain/` 第二真相源 + 100 文件双语 Skill |

> 上表中 AEL、Rattle/AnTT、Lean 4、SSoT 全部结构事实严格引自 `four_systems_audit/audit_report.md` 逐仓源码审计；Praxis Phase 7 的实时 LOC、编译时间、吞吐与拦截率将全部由 `run_phase7_ablation.py` 与 `./devloop.sh` 实机测出。

---

## 2. 四组实证消融实验设计（`E1`–`E4`）

### `E1`：跨范式与第七阶段留一消融（`N = 24` 真实仓库场景 $\times$ `6` 配置 = `144` 次实机裁决）
全部 6 组配置均直接驱动真实编译后的 `praxis` 与 `praxis-core --cross-check`，在同一批 16 个对抗场景（4 大攻击家族）+ 8 个良性场景（含 3 个同文件无关代码修改场景）上实测 `TP / FN / TN / FP / TPR / FPR / F1 / False-Staleness (%) / Median Wall-Time (ms) / Oracle Disagreements`：

1. **`P0_full_praxis_p7`（完整第七阶段）**：全量开启锚定、`SignatureCompat`、`--sync-claims` 零漂移守卫、`vet`/`forbids`、`hook verify`、实证日志与变异目击、`praxis-core --cross-check`。
2. **`P1_no_anchors`（消融细粒度锚定）**：退回整文件 `scope_sha256`。检验假设 **H7-A**：整文件模式会在同文件无关修改（`BEN_02`/`BEN_03`/`BEN_08`）上触发高误报（False Staleness），且漏检删除符号/未闭合标签（`ATK_09`/`ATK_10`）。
3. **`P2_no_sig_compat`（消融 3 级签名兼容）**：关闭 `SignatureCompat` 分级检查。检验假设 **H7-B**：当测试随之更新导致执行全绿时，破坏性参数个数/返回类型变更（`ATK_07`/`ATK_08`）将静默漏过。
4. **`P3_no_sync_guard`（消融 `--sync-claims` 护栏）**：验证关闭 `sorry` 保护与 `.pins` 零漂移回读校验后的回归风险（`ATK_14` + Gate 9 `M48`）。
5. **`P4_ael_static_only`（模拟 AEL 纯静态范式）**：仅保留静态锚定、`SignatureCompat`、`vet`/`forbids` 与钩子校验，关闭实证日志、变异见证与数值/设备硬门禁。检验假设 **H7-C**：纯静态结构约束无法拦住签名不变的函数体掏空（`ATK_01`）、永真测试壳（`ATK_02`）、`|| true` 吞错（`ATK_03`）、纸面绿灯（`ATK_04`）、数值 `NaN`（`ATK_05`）与伪造 GPU 设备（`ATK_06`）。
6. **`P5_exec_only_no_repo`（模拟纯执行验证范式）**：仅保留实证观测与 `praxis-core` 检查，关闭 `vet`/`forbids`、细粒度锚定、`SignatureCompat` 与 `hook verify`。检验假设 **H7-D**：缺少仓库级结构治理会漏检架构越界依赖（`ATK_11`）、未覆盖盲点文件（`ATK_12`）、钩子篡改（`ATK_13`）、破坏性签名演进（`ATK_07`/`ATK_08`），同时在无关编辑上遭受整文件误报。

### `E2`：四语言细粒度锚定精度对照（`Rust / Python / TypeScript / Go` $\times$ `2` 模式 $\times$ `3` 类变更）
在 4 种支持语言上对照 `whole_file_scope` vs. `anchored_scope`：
- 同文件无关编辑是否误报过期（目标：`whole_file = 100%` 误报 vs. `anchored = 0%` 误报）；
- 锚定函数体内修改（签名不变）是否 100% 触发 `E_STALE_OBSERVATION` 且 `praxis-core --cross-check` 零分歧；
- 破坏性签名改动是否 100% 被 `diff --base HEAD --fail-on breaking` 阻断。

### `E3`：大仓库扩展性与并行索引缓存消融（`50` / `200` / `500` / `1,000` / `2,000` 源码文件 + 60 个重型诱饵目录文件）
实测 `praxis vet` 在五档规模下的：
- `cold_ms`（冷建 `.praxis/repo_index.v1.tsv`）、`warm_median_ms`（3 次热命中）、`one_edit_ms`（单文件改动局部失效）、`nocache_median_ms`（`--no-cache` 全量重扫）；
- 校验 `cold == warm == --no-cache` 与 `1-edit warm == --no-cache` **100% 逐字节一致**；
- 校验 `node_modules/`、`target/`、`vendor/` 诱饵文件 100% 剪枝；
- 校验损坏 `.praxis/repo_index.v1.tsv` 绝不影响 `praxis-core --cross-check`（缓存严格隔离在 TCB 之外）。

### `E4`：TCB 体量与工作流实时开销审计
实测并输出 `crates/praxis-kernel`、`crates/praxis-core`、`src`、`tests` 精确 LOC、`Cargo.lock` 外部包数（硬要求 `0`），以及 Praxis 自身仓库上 `vet`、`review`、`onboard` 的真实墙钟耗时（ms）。

---

## 3. 一键复现命令（沙盒恢复后执行）

```bash
cd /home/sandbox/workspace/praxis
RUSTUP_HOME=/tmp/rustup CARGO_HOME=/tmp/cargo PATH="/tmp/cargo/bin:$PATH" \
  CARGO_TARGET_DIR=/tmp/praxis_target \
  python3 docs/experiments/phase7-ael-ablation/run_phase7_ablation.py
```

执行完成后将产出：
- `data/e1_paradigm_ablation_matrix.csv`、`data/e1_paradigm_ablation_summary.csv`
- `data/e2_anchor_multilang.csv`
- `data/e3_large_repo_scaling.csv`
- `data/e4_workflow_and_footprint.csv`
- `assets/fig1_cross_paradigm_ablation.{png,svg}`、`assets/fig2_anchor_granularity_multilang.{png,svg}`、`assets/fig3_large_repo_scaling_and_cache.{png,svg}`
