# Praxis（`PX 0.5`）诚实威胁模型（Threat Model）

> 本文件直接对标 Rattle/AnTT 的 `THREAT_MODEL_DETAILS.md` 与 `x86-CLAIM.md` 纪律：**诚实列出本内核真正保证什么、必须信任什么、以及哪些已知绕过面只能靠外生审计或人工复核补齐，绝不夸大安全边界。**

---

## 1. 对手模型（Adversary Model）

Praxis 面向**高度委托的 AI Agent（或失误/偷懒的实施方）**，而非对抗拥有宿主 root 权限的恶意操作系统内核。典型对抗行为包括：

1. **伪绿（False Green）**：写空命令（`true`/`echo ok`）、写永真/空壳测试脚本（永远 `exit 0`）、空情形族、带 `sorry` 的 Lean 文件、或压根不跑观测而在 `.px` 里口头手写 `outcome=green`。
2. **源码漂移偷渡（Unbound Source Drift）**：观测后悄悄修改多文件实现代码而不改 `.px` 或测试命令字符串，沿用旧绿灯蒙混过关。
3. **伪红（False Red）**：坏环境报错（退出码 `126`/`127` 或缺失同版本 `seen_green` 阳性基线）被当成“拦截生效”。
4. **模态越界（Modality Overclaim）**：拿一两个样例测试冒充普遍成立（`general`）或形式必然（`necessary`）。
5. **循环论证（Circular Derivation）**：先假定某候选结论算出派生数据，再拿派生数据反过来证明该结论。
6. **静默篡改规格、锁文件与日志（Silent Spec/Pin/Log Tampering）**：偷偷改松 `relation`/`cancel`/`scope`/`probe_fail`，甚至直接删除 `.pins` 再重跑 `praxis pin` 覆盖本地锁，或改写 `.obs.jsonl` 历史记录。
7. **静默误导人类（Silent Human Misdirection）**：在面向委托人的交还摘要中篡改 `M/N` 汇总数、把未保住项混入已保住区、吞掉未决 `ask`、擅自宣告“任务已完成”、塞入中英黑话或代码标识符（`--flag`/`E_*`/`snake_case`/`camelCase`/路径），或把上游已破损的下游继续报绿。

---

## 2. 本内核明确保证什么（What `praxis-core` + `praxis-kernel` Guarantees）

当 **`praxis-core <file.px> --git-base <rev> --require-obs-log --require-seen-red`** 返回退出码 **`0`** 且其输出的 `.verdict.axioms` 中 **`kernel_checked: true` 且 `clean: true`** 时，由纯 Rust 零外部依赖、零 `unsafe`、零 I/O 的 `praxis-kernel` 保证：

1. **双层规格防篡改（`.pins` + 只读 `--git-base` 信任锚）**：
   - 本地 `.pins` 核验所有受保护 `tobe`、`relation`（含 `cancel`/`depends`/`determinacy`）、`subject`（含 `scope`/`probe_fail`）、磁盘 `artifact` 字节、`situation`、`world`、`use`；
   - `--git-base <rev>` 直接通过只读 `git show <rev>:<rel_path>` 抽取受保护基线规格并由纯内核 `compute_spec_pins_pure` 比对——**即使 Agent 删除 `.pins` 并私自重跑 `praxis pin`，改动已有规格仍无条件退出码 `3`**（新增关系允许；越权修改仅在显式 `--allow-spec-edit` 下放行并强制记 `GIT_ANCHOR_BYPASS†` + `clean=false`）。配套只读 CI 模板见 `.github/workflows/praxis-core.yml`。
2. **多文件源码集合密码学绑定与新鲜度（`scope_sha256`）**：
   - 声明 `subject.scope=[...]` 后，由 `praxis-kernel::obs::compute_scope_sha256` 在纯内核中对受管源码集合（排序相对路径 + 字节长度 + 原始字节）计算确定性 SHA-256 并写入 `.obs.jsonl` 哈希链；
   - 集合内**任意文件被修改、新增或删除**均立即触发 `E_STALE_OBSERVATION` 并沿 `depends` BFS 隔离下游；无效/越界（`..`）/匹配 0 文件的 `scope` 触发 `E_INVALID_SCOPE`。
3. **对称反空壳双见证门禁（`seen_red` + `--require-seen-red`）**：
   - 对每个可执行 `outcome=green` 声明，要求配对一条同主体、真实 `Outcome::Red`（非 `exit 0`、非 `126/127 Unreadable`）的 `.obs.jsonl` 故障见证记录 `seen_red`；绑定 `probe_fail` 或 `--witness-fail` 时同步核对 `scope_sha256` 与 `artifact_sha256` 新鲜度；缺失或无效在 `--require-seen-red` 下硬拒 `E_NO_SEEN_RED`，默认模式登记 `NO_SEEN_RED_WITNESS†`。
4. **无静默放行**：`TrustedAdmission::granted_by_user` 全仓仅 4 处白名单调用点（全部位于 `crates/praxis-kernel/src/praxis.rs`），`clean: true` 保证本次触发数为 `0`。
5. **反伪绿 / 反伪红 / 反模态越界 / 反循环论证 / 深层依赖无栈溢出**：I1–I16 硬不变量全部确定性检验；`gate.rs` 采用显式堆栈迭代 DFS，2,000+ 节点深层依赖链/环路无递归栈溢出；500 轮确定性畸形 `.px`/`.obs.jsonl` 模糊测试 0 panic。
6. **上游污点精准隔离与模糊边界阻断**：`AdmittedProgram` 沿 `depends` BFS 隔离下游并附完整 `root_cause_chain`；`determinacy=vague` 在获得人类 `decide` 前恒处于 `VagueUndecided` 并附 `inquire` 最小区分场景。
7. **结构级 `The Net` 与 5 类形态级代码泄漏拦截**：`verify_handback_net` 逐分区回读默认交还文本，校验开头 `M/N` 汇总数、各分区条数、禁止非 `Held` 混入已保住区、禁止越权完成词，并在中英双语词表之上叠加 5 类受控形态检测（`--cli-flag`、`E_*`、`::`/源码路径与后缀、`snake_case`、`camelCase`/`PascalCase`）。
8. **落盘写后回读**：`.pins`、`.obs.jsonl` 与 `.verdict.axioms` 全部执行 `write_temp -> read_back(解码复验) -> atomic rename`。

---

## 3. 可信计算基（TCB）与必须信任的前提（What Is Trusted）

| 层次 | 信任对象 | 说明与缓解 |
|---|---|---|
| **T-Core** | `crates/praxis-kernel` + `crates/praxis-core` + Rust 编译器（`rustc` / `std`） | `praxis-kernel` 物理零 I/O、零第三方依赖、`#![forbid(unsafe_code)]`、`[profile.release] overflow-checks = true`；`praxis-core` 编译期不依赖 `runner`/`render`/主 CLI |
| **T-OS / Git** | 宿主机 OS、原子 `rename`、受保护分支上的只读 Git 基线 ref（如 `origin/main`） | 生产环境由独立只读 CI（`.github/workflows/praxis-core.yml`）在受保护 ref 上运行 `praxis-core --git-base` |
| **T-Tool** | `subject.run` 与 `subject.probe_fail` 所表达的语义是否真切对应人类关系句（编号假设 **`A*`**） | `seen_red` 证明探针在故障注入下确能翻红，但仍无法静态阻止串通造假的假故障探针；详见第 4 节 |
| **T-Human** | `tobe`、`relation`、`cancel`、`decide` 与基线分支合并确由人类委托人审阅确认（编号假设 **`H*`**） | 需要委托人在基线分支 PR 审批与 `tobe changed`/`decide` 时亲自把关 |

---

## 4. 已知未封堵的绕过面与外生假设编号（`†` 标记说明）

对标 `rattle/x86-model/CLAIM.md`，`verdict.axioms` 对每条可被自主代理投机利用的外生假设显式打上 **`†`** 标记：

| 编号分组 | 典型条目 | 是否带 `†` | 已知绕过方式 | 现有缓解与人工审计要点 |
|---|---|---|---|---|
| **`T*`** | `SPEC_EDIT_BYPASS`（`--allow-spec-edit`） | **是（`†`）** | 跳过 `.pins` 锁校验，强制 `clean=false` | 交付门禁要求 `clean: true`；人类复核 diff 后重新 `pin` |
| **`T*`** | `GIT_ANCHOR_BYPASS`（`--git-base` + `--allow-spec-edit`） | **是（`†`）** | 跳过只读 Git 基线规格锚点校验，强制 `clean=false` | CI 禁止传 `--allow-spec-edit`；受保护分支变更须人类审批 |
| **`T*`** | `UNLOGGED_PAPER_GREEN`（无 `.obs.jsonl` 纸面绿灯） | **是（`†`）** | 不运行 `observe` 直接手写 `outcome=green`，强制 `clean=false` 且层级封顶于 `BoundedOrAttention` | CI 与交付强制启用 `--require-obs-log` 硬拒（`E_UNVERIFIED_CLAIM_LOG`） |
| **`A*`** | `NO_SEEN_RED_WITNESS`（缺失 `seen_red`） | **是（`†`）** | 空壳测试永远 `exit 0` 也能过普通检查 | CI 与交付强制启用 `--require-seen-red`（`E_NO_SEEN_RED`） |
| **`A*`** | 串通式假故障探针（Colluding `probe_fail`） | **是（`†`）** | `run` 写死 `exit 0`、`probe_fail` 写死 `exit 1`，两者语义上与被测源码无关 | `probe_fail` 受 `.pins` 与 `--git-base` 锁定，由人类在初次立约时抽检确认它真正调用被测实现并注入真实故障（例如运行变异测试或真实反例） |
| **`A*`** | 漏列 `scope` 文件或外部非确定性环境依赖 | 视情况 | 被测代码调用了未列入 `scope=[...]` 的共享依赖或远程服务 | 优先使用目录级 glob（如 `crates/praxis-kernel/src/**/*.rs`），并配合 `praxis replay --exec` 离线重放 |
| **`M*`** | 有限模态外推（`cases` / `model` / `unchanged`） | 否（诚实声明） | 读者把 `SampledEquivalent` 或 `cases` 误读成普遍/必然成立 | `HonestTier`、`handback` 与 `praxis diff` 强制显式区分 `Equivalent` 与 `SampledEquivalent` |
| **外生语言面** | 语义级近义词/隐晦技术转述 | **半开放（非自然语言理解器）** | 5 类形态拦截器已封堵确定性代码标识符（`--flag`/`E_*`/`snake_case`/`camelCase`/路径），但无法识别纯自然语言近义词转述或含混业务表述 | 须配合真实独立读者第一眼盲评对照实验（`r_first_glance_blind`，当前诚实保留 `sorry`）验证人类误判率 |
| **物理外生** | 单机无受保护分支时代理拥有本地 Git 历史改写权 | **外生信任面** | 若代理可直接 `git commit --amend` 修改 `HEAD`，本地 `--git-base HEAD` 信任锚会被同机改写 | 必须以受保护远端基线（如 CI 中的 `origin/main` / PR `base.sha`）运行 `.github/workflows/praxis-core.yml` |

---

## 5. 什么绝对不算“已证明”

1. `praxis check` 返回 `0` 但 `clean=false` → **不算纯净全检通过**（存在 `TrustedAdmission` 或未闭环留白）。
2. `./devloop.sh --quick` 通过 → **不算完整发布门禁通过**（末行必印 `QUICK_SKIP: kernel-mutation-tests`）。
3. `modality=cases` / `general` 保住（哪怕带齐 `scope_sha256` 与 `seen_red`）→ **绝不等于**形式必然成立（`necessary`），更**绝不等于**人类目标 `tobe` 已“完成”。
