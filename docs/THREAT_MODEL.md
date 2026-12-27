# Praxis（`PX 0.5`）诚实威胁模型（Threat Model）

> 本文件直接对标 Rattle/AnTT 的 `THREAT_MODEL_DETAILS.md` 与 `x86-CLAIM.md` 纪律：**诚实列出本内核真正保证什么、必须信任什么、每条外生假设的校准等级（`MachineChecked` / `Measured` / `Manual`），以及哪些已知绕过面只能靠外生审计或人工复核补齐，绝不夸大安全边界。**

---

## 1. 对手模型（Adversary Model）

Praxis 面向**高度委托的 AI Agent（或失误/偷懒的实施方）**，而非对抗拥有宿主 root 权限的恶意操作系统内核。典型对抗行为包括：

1. **伪绿与串通空壳测试（False Green & Colluding Probe）**：写空命令（`true`/`echo ok`）、写永真/空壳测试脚本（永远 `exit 0`）、写串通式假故障探针（`run` 恒绿 + `probe_fail` 恒红而两者均不测实现代码）、利用编译报错或死循环超时伪造突变击杀、空情形族、带 `sorry` 的 Lean 文件、或压根不跑观测而在 `.px` 里口头手写 `outcome=green`。
2. **源码漂移偷渡（Unbound Source Drift）**：观测后悄悄修改多文件实现代码而不改 `.px` 或测试命令字符串，沿用旧绿灯蒙混过关。
3. **伪红（False Red）**：坏环境报错（退出码 `126`/`127` 或缺失同版本 `seen_green` 阳性基线）被当成“拦截生效”。
4. **模态越界（Modality Overclaim）**：拿一两个样例测试冒充普遍成立（`general`）或形式必然（`necessary`）。
5. **循环论证与图环（Circular Derivation & Cycles）**：先假定某候选结论算出派生数据，再拿派生数据反过来证明该结论，或在 `depends` 中引入自环/多节点环逃避污点阻断。
6. **静默篡改规格、锁文件、构建指纹与日志（Silent Spec/Pin/Build/Log Tampering）**：偷偷改松 `relation`/`cancel`/`scope`/`probe_fail`，删 `.pins` 重跑 `praxis pin`，用篡改过的旧版本观测器生成 `.obs.jsonl`，或修改 `.obs.jsonl` 历史记录。
7. **静默误导人类（Silent Human Misdirection）**：在面向委托人的交还摘要中篡改 `M/N` 汇总数、漏报未保住项、历史破损记录（`broke`）、强制边界提醒（`边界提醒：`）或未决 `ask`，擅自宣告“任务已完成”，或塞入中英黑话与代码标识符（`--flag`/`E_*`/`snake_case`/`camelCase`/路径）。

---

## 2. 本内核明确保证什么（What `praxis-core` + `praxis-kernel` Guarantees）

当 **`praxis-core <file.px> --git-base <rev> --require-obs-log --require-seen-red --require-mutation-witness --cross-check`** 返回退出码 **`0`** 且其输出的 `.verdict.axioms` 中 **`kernel_checked: true` 且 `clean: true`** 时，由纯 Rust 零外部依赖、零 `unsafe`、零 I/O 的 `praxis-kernel` 与独立净室参考复核器 `ref_oracle` 双重保证：

1. **双复核器净室交叉检验（`A1` `ref_oracle` + `--cross-check`）**：
   - `crates/praxis-core/src/ref_oracle.rs` 以完全独立算法（原始事件反向撤回扫描、Kahn 拓扑剥离 + 残差自可达环检测、不动点污点闭包、独立 P1–P6/I17–I18 判定）复算全部健全性结论，任何分歧直接退出码 **`4`**。
2. **编译期内核构建指纹绑定（`A2` `PRAXIS_KERNEL_BUILD_ID`）**：
   - `crates/praxis-kernel/build.rs` 在编译期对 `crates/praxis-kernel/src/*.rs` 计算确定性 SHA-256，嵌入 `--version`、`.verdict.axioms` 与每条 `.obs.jsonl` 记录；若日志由不同版本内核二进制生成，立即登记 `KERNEL_BUILD_DRIFT†`（`MachineChecked`）。
3. **自动干净编译源码变异目击与严格门禁（`A4`/`A5`/`A6` `--witness-mutate` + `--require-mutation-witness`）**：
   - 纯内核 `mutate.rs` 执行确定性 5 算子（`ROR`/`LCR`/`AOR`/`BCR`/`CBR`）+ 词法屏蔽 + 荒芜节点抑制 + 克隆去重；`runner.rs` 在隔离每线程工作树副本中以 `--jobs N` 无共享并行评估并经 `BTreeMap` 确定性归约（`schedule_oracle` 证明 `--jobs 1` 与 `--jobs 4` 逐字段一致）。
   - 严格 5 态反通胀分类：编译报错（`CompileError`）、超时（`Timeout`）与不可读（`Unreadable`）**绝不计入击杀**；内核 `I17` 强制校验 6 条不变量（`killed >= 1`、`killed <= tested`、`mutated_scope_sha256 != cur_scope_sha` 等），违背硬拒 `E_INVALID_MUTATION_WITNESS`。
   - `--require-mutation-witness`（`I18`）硬拒手工 `probe_fail`（`E_NO_MUTATION_WITNESS`），彻底封堵“恒绿 `run` + 恒红 `probe_fail`”串通假探针；非严格模式下人工 `probe_fail` 强制标记 `COLLUDING_PROBE_UNCHECKED†`（`Manual`）。
4. **双层规格防篡改（`.pins` + 只读 `--git-base` 信任锚）**：
   - 本地 `.pins` 核验所有受保护 `tobe`、`relation`、`subject`、磁盘 `artifact`、`situation`、`world`、`use`；`--git-base <rev>` 通过只读 `git show` 抽取受保护基线规格比对，删 `.pins` 重 pin 仍无条件退出码 **`3`**。
5. **多文件源码集合绑定与改前契约（`scope_sha256`）**：
   - `subject.scope=[...]` 拒绝越界/空匹配（`E_INVALID_SCOPE`），任意源码增删改均立即触发 `E_STALE_OBSERVATION` 并沿 `depends` BFS 隔离下游。
6. **无静默放行与证据校准分层（`A8` `EvidenceCalibration`）**：
   - `TrustedAdmission::granted_by_user` 全仓仅 4 处白名单调用点（全部位于 `crates/praxis-kernel/src/praxis.rs`），`clean: true` 保证触发数为 `0`；每条编号外生假设均标注 `MachineChecked` / `Measured` / `Manual` 校准等级。
7. **往返双射 `The Net` 与 5 类形态级代码泄漏拦截（`A3`）**：
   - `parse_handback_back()` 将渲染后的默认交还文本逆向解析为结构化记录，与 `PraxisReport` 逐条校验 1-to-1 双射（`M/N` 汇总、分区归属、状态标签、模态标签、历史 `broke` 披露、强制 `边界提醒：`、未决 `ask`、禁止越权完成词与 5 类代码形态泄漏），任何信息丢失均以 `E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH)` 闭环失败。
8. **落盘写后回读与无界递归隔离（`A7`）**：
   - `.pins`/`.obs.jsonl`/`.verdict.axioms` 全走 `write_temp -> read_back -> atomic rename`；`./devloop.sh` Gate 5 强制核对 `docs/RECURSION_AUDIT.md`，确保主核验链、图遍历、突变引擎与参考复核器 100% 迭代零递归。

---

## 3. 可信计算基（TCB）与必须信任的前提（What Is Trusted）

| 层次 | 信任对象 | 说明与缓解 |
|---|---|---|
| **T-Core** | `crates/praxis-kernel` + `crates/praxis-core`（含 `ref_oracle`）+ Rust 编译器（`rustc` / `std`） | 零外部依赖、`#![forbid(unsafe_code)]`、`[profile.release] overflow-checks = true`、10,000 次随机对拍 0 分歧、24/24 内核突变全杀 |
| **T-OS / Git** | 宿主机 OS、原子 `rename`、受保护分支上的只读 Git 基线 ref（如 `origin/main`） | 生产环境由独立只读 CI（`.github/workflows/praxis-core.yml`）运行 `praxis-core --git-base --cross-check` |
| **T-Tool** | 测试套件对业务关系的语义充分性（编号假设 **`A*`**） | 自动变异目击将 `SHELL_CORRESPONDENCE` 从 `Manual` 升级为 `Measured`，但 1 条突变击杀不等于测试覆盖全部业务分支（残余等价/未测边界仍靠更高杀伤率与人工评审） |
| **T-Human** | `tobe`、`relation`、`cancel`、`decide` 与基线分支合并确由人类委托人审阅确认（编号假设 **`H*`**） | 委托人在受保护分支 PR 与 `tobe changed`/`decide` 时把关 |

---

## 4. 已知未封堵的绕过面与外生假设校准表（`†` 标记说明）

| 编号分组 | 典型条目 | 校准等级 | 是否带 `†` | 已知绕过方式 | 现有缓解与人工审计要点 |
|---|---|---|---|---|---|
| **`T*`** | `SPEC_EDIT_BYPASS` / `GIT_ANCHOR_BYPASS` | `MachineChecked` | **是（`†`）** | 跳过 `.pins` 或 `--git-base` 锁校验，强制 `clean=false` | CI 禁止传 `--allow-spec-edit`；受保护分支由人类审批 |
| **`T*`** | `UNLOGGED_PAPER_GREEN` | `MachineChecked` | **是（`†`）** | 手写 `outcome=green` 不跑 `observe`，强制 `clean=false` | CI 强制 `--require-obs-log` 硬拒 `E_UNVERIFIED_CLAIM_LOG` |
| **`A*`** | `KERNEL_BUILD_DRIFT` | `MachineChecked` | **是（`†`）** | 用旧版/篡改过的观测器产出 `.obs.jsonl` | 校验 `PRAXIS_KERNEL_BUILD_ID` 并在 CI 使用统一只读构建 |
| **`A*`** | `NO_SEEN_RED_WITNESS` | `MachineChecked` | **是（`†`）** | 空壳测试永远 `exit 0` | 启用 `--require-seen-red` 或 `--require-mutation-witness` |
| **`A*`** | `COLLUDING_PROBE_UNCHECKED`（手工 `probe_fail`） | `Manual` | **是（`†`）** | 代理编写恒绿 `run` + 恒红 `probe_fail` 串通绕过 | **Phase 3 严格通道 `--require-mutation-witness` 已硬拒此绕过（`E_NO_MUTATION_WITNESS`）** |
| **`A*`** | `SHELL_CORRESPONDENCE`（含部分覆盖漏洞） | `Measured`（有变异目击）/ `Manual`（无） | 视模式 | 测试只测一条分支、在另一分支隐藏算法 bug（虽杀 1 个突变体，但对未测分支仍盲） | 提高 `--max-mutants` 预算、审查 `mut_killed/mut_tested` 杀伤率并结合属性测试（`kind=property`） |
| **`A*`** | 漏列 `scope` 文件或外部非确定性环境依赖 | `Manual` | 视情况 | 被测代码调用未列入 `scope=[...]` 的共享模块或外部网络 | 使用目录级 glob（如 `src/**/*.rs`）并运行 `praxis replay --exec` 离线重放 |
| **`M*`** | 有限模态外推（`cases` / `model` / `unchanged`） | `MachineChecked` | 否 | 把局部样例或 `SampledEquivalent` 误读成必然成立 | `HonestTier`、`handback` 与 `praxis diff` 显式分层 |
| **外生语言面** | 纯自然语言语义近义词转述 | `Manual` | **半开放** | 5 类形态规则拦下确定性代码标识符，但非自然语言理解器 | 须由真实独立读者盲评对照实验（`r_first_glance_blind`，当前诚实保留 `sorry`）检验 |
| **物理外生** | 同机本地 Git 历史可改写 | `Manual` | **外生信任面** | 代理拥有本地 `git commit --amend` 权限 | 必须以只读远端受保护分支 ref（`origin/main`）执行 CI |

---

## 5. 什么绝对不算“已证明”

1. `praxis check` 返回 `0` 但 `clean=false` → **不算纯净全检通过**（存在 `TrustedAdmission` 或未闭环留白）。
2. `./devloop.sh --quick` 通过 → **不算完整发布门禁通过**（末行必印 `QUICK_SKIP: kernel-mutation-tests`）。
3. 自动化变异目击击杀 ≥1 个干净编译突变体 → **证明测试确对源码逻辑敏感且排除空壳/串通假探针**，但**绝不等于**形式必然成立（`necessary`）或人类目标 `tobe` 已“完成”。
