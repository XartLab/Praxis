# Praxis（`PX 0.5`）诚实威胁模型（Threat Model）

> 本文件直接对标 Rattle/AnTT 的 `THREAT_MODEL_DETAILS.md` 与 `x86-CLAIM.md` 纪律：**诚实列出本内核真正保证什么、必须信任什么、以及哪些已知绕过面只能靠外生审计或人工复核补齐，绝不夸大安全边界。**

---

## 1. 对手模型（Adversary Model）

Praxis 面向**高度委托的 AI Agent（或失误/偷懒的实施方）**，而非对抗拥有宿主 root 权限的恶意操作系统内核。典型对抗行为包括：

1. **伪绿（False Green）**：写空命令（`true`/`echo ok`）、空情形族、带 `sorry` 的 Lean 文件、或压根不跑观测而在 `.px` 里口头手写 `outcome=green`。
2. **伪红（False Red）**：坏环境报错（退出码 `126`/`127` 或缺失同版本 `seen_green` 阳性基线）被当成“拦截生效”。
3. **模态越界（Modality Overclaim）**：拿一两个样例测试冒充普遍成立（`general`）或形式必然（`necessary`）。
4. **循环论证（Circular Derivation）**：先假定某候选结论算出派生数据，再拿派生数据反过来证明该结论。
5. **静默篡改规格与日志（Silent Spec/Log Tampering）**：偷偷改松 `relation`/`cancel`、改弱 `subject.run`、或修改 `.obs.jsonl` 历史记录以消红。
6. **静默误导人类（Silent Human Misdirection）**：在面向委托人的交还摘要中吞掉未保住关系或未决 `ask`、擅自宣告“任务已完成”、塞入中英文工程黑话、或把上游已破损的下游继续报绿。

---

## 2. 本内核明确保证什么（What `praxis-core` + `praxis-kernel` Guarantees）

当 **`praxis-core <file.px> --require-obs-log`** 返回退出码 **`0`** 且其输出的 `.verdict.axioms` 中 **`kernel_checked: true` 且 `clean: true`** 时，由纯 Rust 零外部依赖、零 `unsafe`、零 I/O 的 `praxis-kernel` 保证：

1. **规格与产物零静默漂移**：若存在 `.pins`，所有受保护 `tobe`、`relation`（含 `cancel`/`depends`/`determinacy`）、`subject`、磁盘 `artifact` 字节、`situation`、`world`、`use` 均与锁定 SHA-256 精确一致；任意改动返回退出码 `3`。
2. **实证哈希链完整且新鲜**：`.obs.jsonl` 的 FIPS 180-4 SHA-256 链条（`prev_hash -> record_hash`）与连续 `seq` 未被字节篡改（否则退出码 `3`）；每条支持性 `claim` 的 `obs_hash` 精确匹配对应记录，且该记录中的 `command_sha256` 与 `artifact_sha256` 与当前 `.px` 命令和磁盘产物字节完全一致（改完源码/命令未重测必报 `E_STALE_OBSERVATION`）。
3. **无静默放行**：`TrustedAdmission::granted_by_user` 调用数为 `0`（未使用 `--allow-spec-edit`，无未绑定日志的纸面绿灯），无未决 `sorry`/`hole` 冒充保住。
4. **反伪绿 / 反伪红 / 反模态越界 / 反循环论证**：I1–I12 硬不变量全部由纯净核确定性检验通过。
5. **上游污点不静默污染下游**：名义门禁 `AdmittedProgram` 已验证 `depends` 无环（`E_DEPENDENCY_CYCLE`），任何上游失效沿依赖图 BFS 隔离下游并标注完整 `root_cause_chain`（`RelationStatus::Blocked`），独立健康分支照常评估。
6. **含糊边界不越权定夺**：任何 `determinacy=vague` 关系在获得人类 `decide` 前恒处于 `VagueUndecided`（`HonestTier::UnverifiedOrBlocked`），并自动附带 `inquire` 最小区分场景交人拍板。
7. **出站交还不静默漏报**：`praxis handback` 必过 `The Net`（`verify_handback_net`），任何漏掉非保住关系、漏掉开放 `ask`、出现越权完成词或泄漏中英黑话均置 `incomplete=true` 并以 `E_HANDBACK_NET_MISMATCH` 失败。
8. **落盘写后回读**：`.pins`、`.obs.jsonl` 与 `.verdict.axioms` 全部执行 `write_temp -> read_back(解码复验) -> atomic rename`。

---

## 3. 可信计算基（TCB）与必须信任的前提（What Is Trusted）

| 层次 | 信任对象 | 说明与缓解 |
|---|---|---|
| **T-Core** | `crates/praxis-kernel` + `crates/praxis-core` + Rust 编译器（`rustc` / `std`） | `praxis-kernel` 物理零 I/O、零第三方依赖、`#![forbid(unsafe_code)]`、`[profile.release] overflow-checks = true`；`praxis-core` 编译期不依赖 `runner`/`render`/主 CLI |
| **T-OS** | 宿主机操作系统、文件系统原子 `rename`、SHA-256 与标准库 I/O | 假设攻击者未控制 OS 内核 |
| **T-Tool** | `subject.run` 所调用的外部检验命令本身是否真的测到了宣称语义（编号假设 **`A*`**） | 内核验证命令非空、未被篡改且真实运行过，但**无法静态证明任意 shell 脚本语义等价于中文关系句**；详见第 4 节 |
| **T-Human** | `tobe`、`relation`、`cancel`、`decide` 与 `praxis pin` 操作确由人类委托人审阅确认（编号假设 **`H*`**） | 需要委托人在首次 `pin` 与 `tobe changed`/`decide` 时亲自把关 |

---

## 4. 已知未封堵的绕过面与外生假设编号（`†` 标记说明）

对标 `rattle/x86-model/CLAIM.md`，`verdict.axioms` 对每条可被自主代理投机利用的外生假设显式打上 **`†`** 标记：

| 编号分组 | 典型条目 | 是否带 `†` | 已知绕过方式 | 现有缓解与人工审计要点 |
|---|---|---|---|---|
| **`T*`** | `SPEC_EDIT_BYPASS`（`--allow-spec-edit`） | **是（`†`）** | 跳过 `.pins` 锁定校验，强制 `clean=false` | 交付门禁必须要求 `clean: true`；人类复核 diff 后重新 `pin` |
| **`T*`** | `UNLOGGED_PAPER_GREEN`（无 `.obs.jsonl` 纸面绿灯） | **是（`†`）** | 不运行 `observe` 直接手写 `outcome=green`，强制 `clean=false` 且层级封顶于 `BoundedOrAttention` | 生产/CI 必须启用 `--require-obs-log` 硬拒（`E_UNVERIFIED_CLAIM_LOG`） |
| **`A*`** | 实质空壳脚本（Semantic No-Op） | **是（`†`）** | `subject.run` 不是内置黑名单（`true`/`echo ok`），但脚本内部写死 `exit 0` 或绕过真实被测代码 | 要求代理与审阅者执行 `SKILL.md` §4 **“故意破坏自测”** + 抽检 `subject.run` 与测试源码 |
| **`A*`** | 运行时环境变量 / 非确定性外部依赖漂移 | 视情况 | `subject.run` 依赖未锁定的环境变量、系统时间或远程网络，导致 `observe` 当时为绿、事后不可复现 | 使用 `praxis replay --exec` 离线重放检验，并尽量将测试约束为离线纯函数 |
| **`M*`** | 有限模态外推（`cases` / `model` / `unchanged`） | 否（诚实声明） | 读者把 `SampledEquivalent` 或 `cases` 误读成普遍/必然成立 | `HonestTier`、`handback` 与 `praxis diff` 强制显式区分 `Equivalent` 与 `SampledEquivalent` |
| **`H*`** | 无 `source` 的代拟关系或未承诺 `tobe` | 视情况 | 代理自行拟定偏弱的 `relation` 冒充委托人原意 | `handback` 边界提醒逐条点名“核验方先行代拟，请确认是否切中真实需要” |
| **外生语言面** | 静态双语黑话表（25 英文 + 23 中文） | **易绕过（非完备防线）** | 仅是低成本“防走神烟雾报警器（lint）”，代理可用近义词、新缩写或结构性实现描述绕过，也可能与软件类任务本身词库撞车 | 需配合人工审阅 `handback`；后续真正可证伪检验是独立读者第一眼盲评（`r_first_glance_blind`）及受控活动词表（类 ASD-STE100） |
| **物理外生** | 代理同时拥有写权限修改 `.px`、`.pins` 与 `.obs.jsonl` | **外生信任面** | 若同一进程可重写全部三个文件，单机文件锁无法替代只读权限或 Git 签名 | 推荐把 `.pins` 交由人类审阅合并（PR CODEOWNERS / 受保护分支）或独立 CI 运行 `praxis-core` |

---

## 5. 什么绝对不算“已证明”

1. `praxis check` 返回 `0` 但 `clean=false` → **不算纯净全检通过**（存在 `TrustedAdmission` 或未闭环留白）。
2. `./devloop.sh --quick` 通过 → **不算完整发布门禁通过**（末行必印 `QUICK_SKIP: kernel-mutation-tests`）。
3. `modality=cases` / `general` 保住 → **绝不等于**形式必然成立（`necessary`），更**绝不等于**人类目标 `tobe` 已“完成”。
