# Praxis (PX 0.4) 统一最小内核重构与实证研究方案

## 1. 研究目标与哲学轴心（纠偏后的定位）

本轮重构与研究不再沿用旧文档中零散拼凑的功能标签，而是以**实践性、历史性与人的生存方式**为根本轴心，重新界定“形式化内核”在人与工具/Agent 协作项目中的正当边界：

1. **人的生存方式与实践性（上手 → 中断 → 形式化作为情境资源）**：
   - 在实践哲学与具身认知视角下，人原初地处于“为了……（in-order-to）”的实践关涉结构之中，器具在顺畅运作中呈**上手状态（*Zuhandenheit*）**，而非主客对立的孤立静观对象（*Vorhandenheit*）[cite: 15(96,97,101), 17(100)]。认知科学实验证实，工具受扰时会触发从“上手”向“不上手（*unready-to-hand*）”的注意力与行为跃迁，彻底失灵才落入抽离的对象化审视 [cite: 16(92,95,98)]。
   - 因此，**形式化绝不是对人类生存与实践的穷尽建模或替代**。一切形式化描述本质上只是工作的局部表征，只能充当情境行动的**资源（resources for situated action）**，而真正把任务接续下去始终依赖情境中的连接工作（articulation work）[cite: 6(46,47,48)]。Winograd & Flores 亦明确指出计算机并非具身社会存在者，无法进入人类的意义本身，且“决断（resolution）”是对处境的探索而非算法“选择” [cite: 2(19,24)]。相反，将人类意图与理由硬塞进封闭分类表（如 *The Coordinator*，以及当前仓库中 `project.px` 与无空格散文记录 `evolution`），会将形式系统异化为规训与填表负担，扼杀框架外的真实实践与对话 [cite: 2(26,28,30)]。
2. **历史性（时间中的共同演化、痕迹不可篡改与中断重开）**：
   - 实证田野研究表明，形式化协调物与非正式实践在时间中共同演化 [cite: 6(50)]；短期内绕过形式痕迹的权宜变通（workarounds）虽然局部省事，却会在历史演进中掩盖真实弱点、削弱系统重新协商与纠偏的能力 [cite: 6(60)]。
   - 对应到工程内核：**历史痕迹（观测、派生关系、人的处境签收）只能追加、不可抹改；而当前项目能否继续、哪里发生中断（breakdown），随当下实践处境与用途动态重算**。
3. **本轮直接工程目标**：
   - **砍碎 GPT 的 8 套割裂微语法与 46%+ 样例硬编码/自检官僚壳子**（当前 `origin/px/collect` 分支 `src/` 达 2,806 行，存在 8 套互不兼容的 `.px` 方言及多处字符串拼假源码再重解析的脏实现）；
   - 建立一套**单一、极小、零冗余的 PX 0.4 内核**，在同一个形式化模型下无特例地覆盖既往全部真实问题（Grasp323 判据区分、TDX 分笔口径冲突与循环论证、`61000ms` 不可区分退化、跨轮撤回与重开）；
   - 为下一阶段基于**真实公开数据、无天花板效应**的严格实证对照实验（PX vs 纯文字）奠定可审计的实验基础设施。

---

## 2. 学术文献锚定与数学底座映射

遵循“先锚定公开学术文献，不拍脑袋重造轮子”的原则，PX 0.4 内核严格对接四块成熟形式化理论，并明确各自边界：

| 实践/历史性工程诉求 | 锚定的学术理论底座 | 关键理论结果与对 PX 0.4 的直接约束 |
|---|---|---|
| **机器核验与人类生存决断严格分离** | **De Bruijn 准则 / 小内核证明认证**（Dedukti Rust 内核；ProofCert FPC）[cite: 7(62,74), 8(65,70,72)] | 内核代码量应压至数百行量级、零副作用、与外部不受信任的 Agent/脚本完全解耦；外部提案必须提交可核查对象，内核只判“在声明范围内是否无分歧/是否冲突”，**绝不自动推导人类的实践签收（`commit`）**。 |
| **历史痕迹可追溯、阻断循环论证** | **数据溯源电路与博弈溯源**（ProvSQL 半环算术电路；非单调差集不可能性定理；无环博弈溯源）[cite: 3(31,39), 4(33,35), 5(41,42,45)] | 2011 年不可能性定理证明非单调差集不存在通用单一半环语义 [cite: 3(31,39)]，解释了为何在正 Horn 求解器上强打 `forbid` 补丁必然崩溃。PX 0.4 恢复并升级内容寻址 **Provenance DAG**，严格区分**独立根观测**与**依赖某候选假设的派生事实**，结构化阻断 `use-02` 第 5 轮型循环论证。 |
| **冲突时不误杀、精准定位最小矛盾** | **极小不可满足子集（MUS）与极小修正集（MCS）对偶理论** [cite: ks_5e1d6910_2] [cite: ks_5e1d6910_3] [cite: ks_5e1d6910_7] [cite: ks_5e1d6910_9] [cite: ks_5e1d6910_10] [cite: ks_5e1d6910_11] | 单纯句法级极大一致子集具有强句法依赖性 [cite: ks_5e1d6910_7]，非单调系统也不能直接照搬单调命题逻辑算法 [cite: ks_5e1d6910_3]。PX 0.4 在**语义候选世界空间 $W$** 上执行证据过滤：当 $W(E)=\emptyset$ 时精确抽取**极小冲突证据子集（MUS / nogood）**并分解互不干扰的局部范围，避免 GPT 式“冲突即一刀切搁置”误杀稳健用途。 |
| **按当下用途停止追问与最小区分探针** | **等价类判定（ECD）与自适应次模 $EC^2$** [cite: 1(1,2,4,6,7,9,15)] | 将候选世界按当前用途 `ask` 划分为等价类 $\mathcal{H}=\biguplus_i \mathcal{H}_i$，幸存世界全部落入同一等价类即立刻“上手继续” [cite: 1(2,9)]。采用 $EC^2$ 自适应策略可获得 $O(\log |\mathcal{H}|)$（精确界 $2\ln(1/p_{\min})+1$）近似最优保障，规避广义二分搜索 $n/2$ 倍退化 [cite: 1(6,7,15)]，一套算法统一替代 `handoff.rs`、`challenge.rs` 与 `collect.rs`。 |

---

## 3. PX 0.4 单一最小内核架构与清理清单

### 3.1 大清理范围（去冗余、去硬编码、去填表官僚化）

将 GPT 遗留代码按“历史归档 vs 彻底重构”清晰切分（旧实验存档 `docs/experiments/` 保持原样只读以尊重历史性）：

- **移除出核心源码的模块（合计约 1,900+ 行割裂代码）**：
  - `src/project/`（503 行）+ `project.px` + `project.lock` + `.ael/` + `verify-ael.sh`：剥离仿 AEL 元检查与锁文件官僚税；
  - `src/handoff.rs` + `src/binding.rs` + `src/judgment.rs`（511 行）：移除全部 Grasp323 硬编码常量（`MODELS`、`59000/61000`、`faulty_demo`），Grasp323 回归为标准 `.px` 案例文件；
  - `src/schema.rs` + `src/construct.rs` + `src/evolution.rs`（388 行）：移除把中文散文塞进无空格 `Text` 字段的名义 OOP 填表器；
  - `src/usage.rs`（247 行）+ `src/challenge.rs`（211 行）+ `src/collect.rs`（224 行）：由单一内核的 `provenance` + `worlds` + `inquire` 三模块统一取代，彻底消灭“运行时拼假源码字符串再重解析”的脏代码。

### 3.2 PX 0.4 统一核心 IR 与单一语法（目标体积：~600–800 行零依赖核心）

内核内部仅维护**一个统一不可变数据模型（IR）**与**四个正交核心操作**，支持单套干净语法（支持带引号字符串、精确有理数/定点数、整数、布尔与符号，不再限制无空格单词）：

1. **模块一：`history`（不可变事件日志与内容寻址溯源 DAG）**
   - 四类原语：
     - `observe <id> <attr>=<val> [source=<tag>]`：独立观测事件（根证据）；
     - `derive <id> from <parent_ids...> [assuming <world_ids...>] -> <attr>=<val>`：派生记录，显式绑定上游父节点与隐含假设，携带内容哈希；
     - `retract <event_id> [as <id>]`：撤回事件（追加记录，不删除历史）；
     - `commit <id> by <actor> on <use_id> [under <context>]`：人类在具体处境下作出的显式实践签收（不可被任何自动规则推导）。
   - **不变量（循环论证拦截）**：若某条观测/派生节点在其溯源祖先中依赖于候选世界集合的真子集假设（如 `use-02` 第 5 轮中由假定 `R` 算出的 `volume=10`），内核自动将其标记为 `circular/assumed`，拒绝将其作为独立筛选证据去淘汰其他候选世界。

2. **模块二：`space`（候选世界与用途定义）**
   - `world <id> { <attr>=<val>, ... }`：声明具体情境下的有限候选解释/规则/口径（可附可选先验权重与探针采集成本）；
   - `require <capability_id>` / `have <capability_id>`：保留接手处境条件（缺失必要能力或观测源直接判为 `UNSUPPORTED`，不会因“无反例”而误判通过）；
   - `use <name> ask <attrs...> [probes <attrs...>] [needs <caps...>]`：声明具体实践用途所关心的目标属性 `ask` 与可选追问维度 `probes`。

3. **模块三：`eval`（四态中断评估 + 精确 MUS 冲突分解）**
   - 对给定 `use` 与当前活动历史，计算有效独立证据集 $E$ 及其过滤后的幸存世界集 $W(E) = \{w \in W \mid w \models E\}$，返回严格四态之一：
     1. **`UNSUPPORTED`**：`needs` 中声明的接手能力或前提缺失；
     2. **`CONFLICT`**：$W(E) = \emptyset$，调用增量基数优先 MUS 求解器输出**全部极小冲突证据子集（MUS）**，同时基于不相交范围检查哪些不依赖涉事属性的用途仍可保持安全（例如 TDX 冲突时 `High` 若仅依赖无冲突的原始页面边界则明确报告为局部稳健）；
     3. **`READY`（可上手继续）**：$W(E) \neq \emptyset$ 且所有幸存世界在 `ask` 属性上取值完全一致（$|u(W(E))| = 1$），输出一致取值与实际起效的支撑证据集；
     4. **`BREAKDOWN`（中断 / 待复核）**：$|u(W(E))| > 1$，输出最小反例证人对（见证不同 `ask` 值的两个具体幸存世界）以及当前各等价类分布。
   - **单前提敏感性提示**：可选列出“仅撤回某一条独立观测时哪些原本 `READY` 的用途会转为 `BREAKDOWN`”，仅作历史脆弱性预警，不篡改当前判定。

4. **模块四：`inquire`（统一等价类区分规划：自适应 + 批量）**
   - 当某 `use` 处于 `BREAKDOWN` 时，基于幸存世界集 $W(E)$ 在 `ask` 上诱导的等价类划分 $\mathcal{H} = \biguplus_i \mathcal{H}_i$：
     - **`adaptive`（自适应追问）**：小规模空间（如 $|W| \le 64$）支持精确极小极大深度决策树；更大规模自动启用 **$EC^2$（Equivalence Class Edge Cutting）次模贪心算法**（支持自定义探针成本与先验权重）；当某些不同等价类在全部 `probes` 上均不可区分时，**合法输出 `INDISTINGUISHABLE` 叶子节点及残余分歧**（彻底根治 Grasp323 在 `before >= 54546 ms` 时崩溃或与 `judge` 矛盾的缺陷）；
     - **`batch`（批量采集方案）**：直接对跨等价类世界对求解极小区分探针命中集（无需任何字符串造假借壳）。

---

## 4. 验证策略、工具链与实证对照（Step 2 → Step 3）

### 4.1 内核正确性验证与回归测试矩阵（Step 2 交付验收）
1. **统一覆盖既有全部案例（零领域硬编码）**：
   - **案例 A（Grasp323 计时规则与 61 秒边界）**：用纯 `.px` 表达 4 条候选规则，复现 2 问区分树、按用途停止追问（预测 61s→61s 仅需 2 问而非全辨识 3 问），并在 `before = 61000 ms` 边界上正确输出 `INDISTINGUISHABLE` 叶节点而非崩溃；
   - **案例 B（TDX 分笔重发 + 漏单扩展）**：复现 `use-02` 全部 5 轮真值，包括第 3 轮由 `volume=10` 自动淘汰 `G` 并连带确定 `Count/Buy/VWAP`、以及 `fraction (11.75)` 扩展下 `amount=150` 仍欠定时自动给出下一步追问 `receipt`；
   - **案例 C（循环论证拦截）**：结构化复现 `use-02` 第 5 轮——`derive vol10 assuming R -> volume=10` 自动被溯源检查拦截，无法淘汰 `G`，彻底脱离 `#` 注释；
   - **案例 D（多冲突 MUS 分解）**：复现 `+TotalTen +TotalFourteen` 冲突并精确返回 MUS `{TotalTen, TotalFourteen}`，同时验证三元重叠冲突（`forbid A B` 与 `forbid B C`）与跨极大一致子集稳健结论不被误杀；
   - **案例 E（人类公理边界 K2）**：属性测试断言任何规则/证据组合都无法自动构造 `commit` 节点。
2. **形式化性质测试（Property-based / Exhaustive Small-Space Oracle）**：
   - 在随机生成的小规模世界表与证据集上，将内核的 MUS 输出、四态判定、批量极小覆盖集、自适应 $EC^2$ 与暴力枚举参考预言机逐项比对，确认零偏差。

### 4.2 实证基准实验设计（Step 3 预告，在内核稳定后开展）
针对 `inheritance-01`（均分 3.00 vs 3.00）与 `use-02`（20/20 天花板效应且 PX 冗余 3.27 倍）的失败教训，Step 3 将基于**公开真实数据集**（如公开临床/流行病学或金融/社会科学口径冲突数据集，包含多源指标口径差异、缺失/重采样假设、嵌套派生链与隐蔽循环依赖，规模超出心算阈值）设计**预注册对照实验**：
- 对比组：纯文字交接 vs PX 0.4 结构化交接（严格控制交接字符/时间预算）；
- 核心指标：虚假确定率（false certainty）、冲突漏报率、循环论证误采率、以及人的总核验与返工耗时。

---

## 5. 环境与版本管理现实约束（待你确认）

1. **Git 版本管理**：已实测当前项目工作区文件系统不支持 `mmap`，因此不能直接把 `.git/` 放在 `praxis/` 内部。已验证**分离式 Git 目录方案**（工作树在 `praxis/`，Git 元数据目录位于本地临时盘，并在每次关键提交后导出单文件 `praxis/praxis.bundle` 存入项目 Files 以永久保留完整提交历史与分支）完全可行。
2. **内核实现语言与编译工具链选择**：已核查当前沙箱未预装 `rustc`/`cargo` 与 `node`，预装了 `python3`（`/venv/bin/python3`）和 `gcc`/`g++`。执行 Step 2 重构前需你拍板采用哪条工程路线：
   - **路线 A（推荐，Rust 零依赖内核）**：批准后在沙箱安装 Rust 工具链，将 PX 0.4 单一最小内核直接用纯标准库 Rust 重写并跑通全套 `cargo test`，保持原仓库零外部 crate 依赖定位；
   - **路线 B（先 Python 3 极速验证内核与实验，再固化 Rust）**：直接利用现成 Python 3 零依赖标准库先落地 PX 0.4 内核与全部属性测试及 Step 3 真实数据实证实验，确认内核原语经受住真实实证检验后再一次性移植为 Rust。

---

## 6. 交付物清单（批准执行后产出）

- `praxis/` 下清理重构后的 PX 0.4 单一最小内核源码与全套自动化测试；
- `praxis/examples/v04/` 统一表达 Grasp323、TDX 多轮干预、循环论证拦截与 MUS 冲突分解的标准样例；
- `praxis/docs/KERNEL_SPEC_v04.md` 简洁的 PX 0.4 语法与形式化语义规范（无 GPT 冗长免责话术）；
- `praxis/praxis.bundle` 包含从原始 `origin/px/collect` 到 `px/v04-kernel` 完整提交历史的便携 Git 归档包。

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] H. Puthussery, [**Ways of Being of Equipment: A Heideggerian Enquiry into Design Process**](https://doi.org/10.12726/tjp.21.3), 2019. 10.12726/tjp.21.3

[2] [**An exploration of a hermeneutic of empathy for epistemological approaches to design thinking**](https://openalex.org/W7000430603), 2023.

[3] D. Dotov, L. Nie, and A. Chemero, [**A Demonstration of the Transition from Ready-to-Hand to Unready-to-Hand**](https://doi.org/10.1371/journal.pone.0009433), 2010. 10.1371/journal.pone.0009433

[4] M. F. Giskeødegård, K. Kjersem, and P. G. Almklov, [**The Legacy of Coordinative Practice: How the Mesh of Formal and Informal Articulation Work Through Time Affects a Shipyard in Transition**](https://doi.org/10.1007/s10606-023-09479-2), 2023. 10.1007/s10606-023-09479-2

[5] M. A. Mages, [**Uber and Language/Action Theory**](https://doi.org/10.21606/drs.2016.293), 2016. 10.21606/drs.2016.293

[6] T. Libal and M. Volpe, [**A general proof certification framework for modal logic**](https://doi.org/10.1017/s0960129518000440), *Mathematical Structures in Computer Science*, 2019. 10.1017/s0960129518000440

[7] M. F\"arber, [**Safe, Fast, Concurrent Proof Checking for the lambda-Pi Calculus Modulo Rewriting**](https://doi.org/10.1145/3497775.3503683), 2021. 10.1145/3497775.3503683

[8] Y. Amsterdamer, D. Deutch, and V. Tannen, [**On the Limitations of Provenance for Queries With Difference**](https://doi.org/10.48550/arxiv.1105.2255), 2011. 10.48550/arxiv.1105.2255

[9] P. Senellart, [**On the Impact of Provenance Semiring Theory on the Design of a Provenance-Aware Database System**](https://doi.org/10.4230/oasics.tannen.9), 2024. 10.4230/oasics.tannen.9

[10] S. Bowers, Y. Xia, and B. Ludäscher, [**On the Structure of Game Provenance and its Applications**](https://doi.org/10.48550/arxiv.2410.05094), 2024. 10.48550/arxiv.2410.05094

[11] D. Ray, D. Golovin, A. Krause, and C. F. Camerer, [**Bayesian Rapid Optimal Adaptive Design (BROAD): Method and application distinguishing models of risky choice**](https://doi.org/10.31219/osf.io/utvbz), 2019. 10.31219/osf.io/utvbz
