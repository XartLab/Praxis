# Praxis 核心理论：实践性、历史性与人的生存方式下的形式化

> **定位声明**：本文是 Praxis（`PX`）项目的唯一核心理论宪章，取代并废止早期仓库中分散、彼此矛盾的 12 份历史文档（历史快照留存于 Git 标签 `archive/v0.3-gpt-legacy`，历史实验记录原样只读留存于 `docs/experiments/`）。后续一切语言语法设计、纯 Rust 内核裁剪与实证基准建设，均以本文为唯一上位依据。

---

## 0. 根问题：为什么形式化工具在今天成为必然？

AI 与编程 Agent 接管大量生产劳动和验证劳动之后，软件工程乃至一般知识生产出现了一个最根本的危机：**人已经把握不了自己做出来的东西了。**

这不是“AI 代码质量还不够高”的临时技术缺陷，而是劳动形态重组带来的结构性断裂。在亲手劳动的时代，编程或制作本质上是人持续建构一套活的“理解与理论（theory building）”的过程，程序文本只是这一理解的外化副产品 [cite: 28(152,153)]；对象在动手过程中自然显出脾性，东西用顺了就从注意中退隐，验收在使用中同步完成。一旦把生产委托给 Agent，生产速度暴涨，但原本伴随亲手劳动自然发生的**认识**却失去了宿主。

形式化工具——从证明助手 **Lean**，到面向代码库边界的 **AEL**，再到面向软件设计自洽的 **SSoT**，以及面向活动交还的 **Grasp**——之所以在今天变得不可或缺，根本原因只有一个：**依靠自然语言汇报与人工通读，人已经不可能在委托之后重新把握自己的造物；唯有借助不带语言幻觉的确定性形式内核，才能把“寻找证据的劳动”交给机器，同时把“对处境的把握”还给人。**

然而，现有形式化体系绝大多数仍建立在近代“主体静观客体”的认识论底座之上：它们把形式化的对象界定为抽离于具体人类活动之外的客体（永恒数学命题、静态代码库、封闭设计模型）。Praxis（`PX`）的任务，不是否定这些优秀工具，而是从**实践性（Praxis）、历史性（Historicity）与人的生存方式（Human Mode of Existence）**三条哲学地基出发，划定它们各自能合法说出的边界，并由此严格推导出一种直接对人的对象性活动负责的最小形式内核。

---

## 1. 根危机的实证解剖：劳动委托引发的四重断裂

### 1.1 四重断裂的结构

当人将生产任务委托给 Agent 时，原本统一的对象性活动裂解为四重断裂（承接自 XartLab 的《把握机制》研究框架）：

| 断裂维度 | 亲手劳动时的状态 | 委托给 Agent 后的病理表现 |
|---|---|---|
| **1. 生产劳动与认识劳动分离** | 动手即认识，理解随实现同步长成 [cite: 28(152,153)] | Agent 完成代码与产出，但人的理解未必同步发生 |
| **2. 验证与把握分离（最尖锐）** | 验证是人把握对象的手段 | 验证过程本身膨胀为动辄数百条测试与冗长报告，**验证自身沦为需要人再去把握的新对象** |
| **3. 愿望与现实需要分离** | 愿望在材料阻力中不断被现实校准 | 委托前人往往说不清自己真正“不得不”守住什么，愿望容易被 Agent 照字面拆成机械清单 |
| **4. 局部正确与整体认识分离** | 局部改动与整体意图在同一头脑中贯通 | 测试全绿、局部形式检查全部通过，不等于人的整体活动真正保住或成立 |

其中最尖锐的是第二条：**人已经把握不了验证了。** 由此确立本文的第一条铁律：

> **公理 1（劳动与认识的不可混淆性）**：**验证是劳动，可以且应当委托给机器与 Agent；把握是认识，只发生在承担现实后果的人这里。** 把“认识在人”误读为“让人重新承担全部验证劳动”，就会倒退回手工审查；反过来，把“机器验证通过”冒充为“人已把握”，就会制造致命的虚假安全感。

### 1.2 实证与自动化理论的交叉印证

上述断裂并非思辨假设，而是已被人因工程与近期 AI 编程实证研究反复确证的客观规律：

1. **自动化的反讽在 Agent 时代的全面重演**：Bainbridge（1983）早已揭示，自动化并不会消除人的参与，反而把人压缩进脱离操作回路的被动监控位置；日常实作频率与多样性下降导致过程知识与判断技能退化，同时监控者根本无法实时核验自动化系统的内部规则，却依然要在异常与边界崩塌时承担最终兜底责任 [cite: 40(177), 42(182,187,192)]。针对当代 AI 辅助设计的研究证实，这一反讽同样适用于生成式 AI：过度委托引发认知卸载（cognitive offloading）、去技能化与责任错位 [cite: 39(176,193,243)]。
2. **随机对照实验直接测得的理解退化**：在 Shen 与 Tamkin（2026）针对软件工程师学习新 Python 库的随机对照实验中，AI 辅助组在随后的概念与理解测验中比无 AI 对照组低 **17%**（效应量 `d = 0.738`，`p = 0.010`），且在任务完成时间上未表现出显著生产率优势 [cite: 47(233)]。进一步拆解交互模式发现：
   - 采用重度委托生成、渐进依赖或迭代式交由 AI 调试的参与者，测验平均分低于 **40%** [cite: 33(227), 47(230)]；向 AI 发出调试查询的比例越高，完成任务越慢且测验得分越低 [cite: 33(169)]。
   - **关键反直觉事实**：把 AI 生成的代码逐字手动敲一遍的参与者，与直接复制粘贴的参与者相比，测验得分并无显著差异 [cite: 33(226)]。这证明**形式上模仿亲手劳动的动作不能恢复认识**。
   - 相反，只有维持主动认知参与的模式（先生成再理解、概念追问、混合代码解释）保留了学习与把握 [cite: 47(246)]。
3. **元认知失准与工业现场的调试倒挂**：逻辑推理与学习实验显示，在 AI 可用时，能力较低的参与者反而高估自身掌握水平，形成失准的自我评估 [cite: 48(232)]；企业级实证调查也记录到，一部分未获提效的开发者明确报告 AI 编码工具使调试和修复问题更加困难 [cite: 32(162)]。工业界实践者普遍指出，与 AI 协作时最关键的能力不是提示词本身，而是阅读、审视、权衡设计与排查风险的能力，但 AI 接管函数级实现正在截断工程师从局部实作向上成长的经验通道 [cite: 31(157,165,235)]。
4. **橡皮图章式“人在回路（HITL）”无效**：Baum 与 Laux（2026）从因果监督结构指出，仅在流程形式上要求人点击“批准”的描述性 HITL，若缺乏让判断得以成立的实质认知支撑，只会导致橡皮图章式放行，完全不构成规范意义上的人类监督 [cite: 40(181,188)]。

结论清晰且冷酷：**“AI 干活 + 写份漂亮摘要 + 人点批准”是一条在实证上已被证伪的路径。** 形式化必须介入，但必须以正确的认识论形态介入。

---

## 2. 为什么必须形式化：解剖 Lean、AEL 与 SSoT 为何真正好用，以及它们的认识论高墙

在提出 PX 自己的构造之前，必须诚实研究三个已经证明“真正好用”的形式化标杆——**Lean**、**AEL**（`0xff-ai/ael`）与 **SSoT**（`mouriya-s-lab/SSoT`）——弄清它们究竟做对了什么，又究竟停在了哪堵墙前。

### 2.1 Lean：小可信内核与“劳动/核验”的结构分离

Lean 在数学形式化中取得压倒性成功的核心，不是它让数学家变成了程序员，而是它严格执行了 **de Bruijn 准则**：用一个体积极小、可独立审计的可信内核（trusted kernel）来核对证明对象，而把寻找证明的繁重劳动彻底外包给不受信任的自动化策略（tactics）、SMT 求解器乃至 LLM [cite: 21(132), 23(137,144), 24(140), 25(146)]。无论是仅 93 行代码的 LKF 聚焦证明内核 [cite: 7(133)]、Rust 并发轻内核 [cite: 8(65,70)]、MetaCoq 的可信理论基 [cite: 26(149)]，还是 LLM 与轻量检查器结合的 ProofSketcher [cite: 22(134,136)]，其威力都来自同一机制：

- **命题先于工具**：先立定理声明，再寻找证明；
- **缺口不可隐藏**：未证明处必须显式写下 `sorry`，系统会立即标明剩余目标（infoview）；
- **公理透明审计**：`#print axioms` 强制列出一条定理背后全部未经证明的信任前提。

**Lean 的启示**：它提供了“把验证劳动交给不受信任的自动化，却把确定性把握留给不读证明细节的人”的黄金架构原型。
**Lean 的张力与边界**：正如 Avigad（2020）指出，形式系统在表达力与内核简洁性之间存在不可避免的权衡，用户直觉语言与内核内部表示之间隔着解析/繁饰（elaborator）鸿沟 [cite: 24(139,141)]；更根本的是，Lean 的世界是**无时间的纯演绎世界**——公理一经选定、定理一经证完便永恒有效，它只回答“从公理能否推出命题”，无从处理“公理本身在变动的人类实践中是否还算数”。

### 2.2 AEL（`0xff-ai/ael`）：为什么它在高频变动的代码库中极度好用

AEL（Agentic Engineering Language）解决的是一个极其真实的工程痛点：在 Agent 高频改动的生产代码库中，Markdown 架构文档几乎必然漂移、过于冗长、且无法阻断错误改动。AEL 之所以真正好用，源于四项极其克制且精准的工程设计：

1. **与代码伴生的四维类型化叠层（`.ael/`，KCL）**：在可选的系统上下文（`System`、`Term`）之上，用 **Intent**（`Requirement`/`Constraint`/`Invariant`/`Measure`）、**Architecture**（`Component`/`Interface`/`State` 及 `uses`/`forbids` 边）、**Behavior**（`Operation`/`Flow`/`Config`）和 **Reasoning**（`Decision`/`Tradeoff`/`Assumption`，含被否决的替代方案 `rejected_alternatives`）描述仓库，并通过文件 glob、AST 符号、`@ael-label` 与测试校验器直接锚定源码。
2. **编辑前窄上下文投喂 + 零 LLM 确定性漂移拦截**：Agent 动手改某个文件前运行 `ael contract <file>`，只看到该文件所属组件、禁止依赖与相关决策理由，避免把整库文档塞爆上下文；改完后运行 `ael check`，零 LLM 调用对比语法树与静态导入，一旦越界立即报错，并把背后那条 `Decision` 与当年否决替代方案的理由直接甩给 Agent。
3. **防作弊的只读信任模型（Trust Model）**：`.ael/` 一旦提交即变为只读，干活 Agent 试图通过偷偷修改规格或篡改绑定测试来消掉报错时，`ael check` 直接以 `exit 3`（`spec/readonly`）拦截；更新签名或测试锚点必须经 `ael pin` 显式写入 `.ael/ael.pins`，并在 CI 中以 `ael check --allow-spec-edit --strict` 配合 `CODEOWNERS` 强制人类评审。这直接堵死了代码 Agent 最顽固的作弊激励。
4. **诚实的边界自知**：AEL 明文声明自己不执行测试、不形式证明自然语言 `statement`/`pre`/`post`、不探测动态运行时依赖、任何未绑定 `verifiers` 的不变量只是一句话。

**AEL 的本质定位**：它是**代码库架构契约与历史决策的确定性防漂移护栏**，紧紧绑定在静态代码结构与 AST 锚点之上。

### 2.3 SSoT（`mouriya-s-lab/SSoT`）：为什么它打通了“设计早期的演化”与“形式化的严谨”

SSoT（Single Source of Truth）击中了传统形式化方法最大的死穴——“自然语言文档失控”与“业务未稳时过早全量形式化导致全盘作废”的两难。它真正好用的原因在于五项深度打磨的机制：

1. **按认知半衰期三层拆解 + 选择性形式化（Selective Formalization）**：承认软件不同层面的认知稳定速度完全不同，按先后顺序分配给三种载体，形成自顶向下的单向生成与回放链：
   - **结构层（LikeC4）**：最先稳定的宏观拓扑、信任边界与唯一权威存储（`source-of-truth store`），截断在 `component` 粒度，绝不下探代码；
   - **理论与契约层（VDM-SL）**：其次稳定的单模块外部边界（`contract module`）与跨模块无状态值代数（`theory module`）。选用 VDM-SL 的关键在于其原生支持 **`intentional underspecification`**（不透明 `token`、`is not yet specified`、隐式 `pre`/`post`、`law_*`），允许把未定内部结构和可替换同步机制保持不透明，从而避免 Cliff Jones（1990）警示的 **实现偏见（implementation bias）**；
   - **行为层（Quint）**：最后稳定的跨边界并发、乱序与进程崩溃组合。剥离易组合爆炸的阶段枚举，采用正交状态分解、`causal token` 因果链与 `epoch_<id>` 崩溃代次模型，并通过有界模拟将 ITF 轨迹回放至原样 VDMJ 逐调用核验 `pre`/`post`/`inv` 与帧条件（`frame condition`），同时强制 `reachability witness` 防止空洞通过。
   - **准入克制**：系统任意位置默认只是一个架构框；只有存在具体可证伪风险（`falsifiable hazard`）或经 `ssot hotspots` 溯源的 git 高频修补热点时，才向下展开一层。
2. **四态规格确定度（Specification Determinacy）纪律**：严格区分 `determined`（唯一值）、`underspecified (implementation-defined)`（实现者在构建期任选其一）、`underspecified (nondeterministic)`（每次调用可不同，调用方须全部承受）与 **`vague`**（设计者尚未拍板的多种候选 `precisification`，以 `@<precisification>` 变体文件族并行检查并在区分输入上向人呈现差异）。严禁把“待人裁决的 `vague`”压成“实现者任选的 `token`”，也严禁 AI 擅自猜死。
3. **对称双向隔离防火墙与实证驱动的纯图盲审**：
   - *入站防火墙*（`ssot:hotspot` + `ssot:reader`）：阻断主设计会话直读代码、表字段、锁与重试细节，防止实现噪声污染规格；
   - *独立盲审与纯图评审*（`ssot:reviewer`）：SSoT 的实测证明，用代码/文本审查方式审 `.c4` 源码会把描述撑爆至 `> 768` 字符、画布宽达 `6,887 px`–`11,927 px`，且产生 `0.413 条/层` 误报率并诱发代理捏造穿透边界的假依赖；切换为仅看 `ssot render` 导出 PNG 的 `diagram-only review` 后，首轮即抓出 7 项源码审查看不见的结构缺陷；
   - *出站防火墙与去专业化工作台*（`ssot:presenter` + `ssot serve`）：以 5 类禁词门禁（`explain.jargon = 0`）把形式语义单向转译为纯业务语言呈现，原始 VDM/Quint 公式折叠入抽屉；并以四色诚实态严格规定绿灯仅归已证/已过采样模拟，绝不把 `0 PO`（中性灰）或超时超限（琥珀警告）误染为绿。
4. **永久边界：只做模型—测试对齐，永远不做模型—代码对齐**：把四态确定度无损投影为确定性断言、关系型 test oracle / PBT 属性测试、崩溃并发故障注入剧本与待决测试分支，既保住实现自由，又让测试运行在真实代码上以暴露领域假设失效。
5. **严格的实证基准纪律**：在冻结提交的真实复杂仓库（`duckdb`、`element-im`）上强制同模型锁定（Same-Model Pinning）与匿名 N×N 交叉盲评，避免评测自嗨。

### 2.4 横向解剖：三大标杆的共同认识论高墙

Lean、AEL 与 SSoT 在各自生态位上都已做到极高水准。把它们并列对照，能一眼看清它们共同停在哪堵认识论高墙之前：

| 维度 | Lean | AEL (`0xff-ai/ael`) | SSoT (`mouriya-s-lab/SSoT`) | **Praxis (`PX`)** |
|---|---|---|---|---|
| **判断的核心对象** | 抽象数学命题与类型项 | 生产代码库的架构边界、符号锚点与历史决策 | 软件系统的三层设计模型（结构 / 契约 / 并发交错） | **人正在进行的现实对象性活动及其不可取消的关系** |
| **真/成立的来源** | 公理 + 内核类型检查推导 | 静态 AST/导入解析 + 哈希锁定 + 人工审 prose | 模型内部单向自洽（W, S ⊢ R）+ 有界模拟回放 | **可复现的现实实践观测 + 下挂形式仪器的模态证据 + 人的实践确认** |
| **时间与历史结构** | 无时间（证完即永恒） | Git 快照锁定（`ael.pins`）+ 多 PR `Change` 豁免 | 按认知稳定性半衰期静态分层（结构→契约→行为） | **实践的历史性**：`to be` 变化触发重读；定下的关系沉为曾在；实测破损（`broke`）回流改写起点 |
| **未定项与边界处理** | `sorry` + `#print axioms` | `forbids` / `Decision` + 只读门禁 `exit 3` | 四态确定度 + `@precisification` 变体族 + 4 色诚实态 | **四态评估 + MUS/MCS 冲突拆解 + 合法 `INDISTINGUISHABLE` + `ask` 交还人决 + `axioms` 裸露世界对应** |
| **核心阅读者** | 数学家 / 证明工程师 | 编码 Agent + 代码评审者（Code Owner） | 架构师、工程师与看业务投影的研发团队 | **不亲手做这份活、却对活动后果负责的委托人**（以及作为挽具约束干活/验证 Agent） |
| **适用域** | 数学与形式化验证软件 | 中大型高频演进的代码仓库 | 边界趋稳或复杂并发的软件系统设计 | **一切委托给 Agent 的对象性活动**（代码、研究、内容流水线、策略运行等） |

三堵共同的认识论高墙由此显形：

1. **高墙一：模型—世界鸿沟（内部自洽 ≠ 实践成立）**
   Brian Cantwell Smith 早已指出，数理模型论处理的从来只是“描述、表征或程序如何对应于模型”，而**完全不处理“模型如何对应于真实世界”**；一切模型必然是局部的，迭代打磨模型往往只是让模型更贴合建模者的预设而非贴合现实，因此模拟与形式检验永远不能替代把制品嵌入真实世界 [cite: 43(195,196,199,201,204)]。需求工程经典的 Zave & Jackson 公式 $K, S \vdash R$ 同样面对这一鸿沟：形式证明只验证命题之间的句法推演关系，哪怕 $K, S, R$ 遗漏了最致命的现实条件或与实际领域脱节，推导依然成立 [cite: 18(115,129,197)]；无论验证与测试多么详尽，都只能增加信心，而无法保证运行时一定满足人的现实需要 [cite: 20(198)]。
2. **高墙二：静态时间观与“指定需求集”僵局**
   Lean 追求永恒定理，AEL 锁定静态代码签名，SSoT 追求在需求与边界趋稳后锁定设计单源真相。但正如 Chopra（2012）对 Zave & Jackson“指定需求集（designated set）”范式的剖析所示，一旦工程问题被简化为满足一组事先划定的等权刚性需求集，系统就失去了在实践展开过程中回应目标转向与重新权衡的机制 [cite: 20(118,127,130)]。对真实造船厂协同系统的长期田野研究也表明，形式化协调机制会随实践演进逐渐丧失对情境行动的直接效用，人们被迫在正式系统之外靠非正式补救维系运转 [cite: 6(60,107)]。
3. **高墙三：对象中心视角下的物化与代庖隐患**
   Lean、AEL、SSoT 面向的都是“摆在面前的客体”（定理、仓库、设计模型）。如果不将它们置于人的活动之下，极易诱发**物化**：人把“CI 绿了”“`ael check` 0 error”“`ssot serve` 全绿”当成活动本身已经成功，把工具输出摆到了现实关系的位置上。更关键的是，当被委托的工作超出“代码仓库”或“软件架构”（例如金融实盘策略的资金安全、自动化科研流水线、无传统业务代码的创作系统），或者当核心危机在于“委托人如何不读全部实现与形式文档就能一眼判断活到了哪一步”，三者都没有直接回答这个问题。

**因此，PX 与 Lean、AEL、SSoT 不是替代关系，而是认识论上的上下位关系**：在软件项目中，Lean 的必然证明、SSoT 的模型检查、AEL 的架构边界检查，全部可以作为 PX **基本关系之下的确定性仪器**接入；而 PX 站在最上层，直接把这些仪器的输出按其合法模态强度换算为关于**人的现实活动**的判断。

---

## 3. Praxis 的哲学地基：实践性、历史性与人的生存方式

为了跨越上述三堵高墙，PX 放弃“主体静观客体”的近代认识论，以马克思的**感性对象性活动**与海德格尔的**在世存在（Being-in-the-world）**为共同地基——二者从不同方向完成了同一场翻转：把人从“旁观对象的意识”拉回“有现实需要、在历史中筹划自身可能性的实际活动”。马克思讲透了对象性存在的“不得不”（受动性与客观社会关系）以及承继历史条件的实践展开；海德格尔讲透了用具的上手性、时间性的三维展开（曾在—当下—去存在）以及共在的两种样式（代庖与先行）。

由此确立 PX 的三条核心哲学公理轴：

### 3.1 第一轴：实践性（从对象中心转向活动中心）

1. **上手性先于现成性，形式表征是情境行动的局部资源**
   海德格尔揭示，人与世界最原初的相遇不是科学静观式的现成性（*Vorhandenheit*），而是投入具体活动时的上手性（*Zuhandenheit*）——用具的本质恰恰在顺手使用并退隐为背景时显现；现成性的对象分析只发生在用具损坏、失配或陌生化导致的崩溃（breakdown）时刻，且永远派生于实践语境 [cite: 15(101,214), 44(205), 45(258)]。认知科学的运动多尺度动力学实验已为“从上手到不上手（breakdown）”的相变提供了经验支持，并指出在投入操作与反思审视之间的往复切换正是学习与适应的关键 [cite: 16(92,98), 44(209)]。同时，熟练实践所依赖的背景默会与领会（*attunement*）无法通过抽离的理论分析完全形式化 [cite: 15(110,111)]；正如 Suchman（1987）的经典洞见，一切形式规程与表征永远不能穷尽执行任务所需的全部情境，它们的合法定位只能是**情境行动的局部资源（resources for situated action）** [cite: 6(46,47,48)]。
2. **基本事实的新判准：“试着取消”**
   既然形式系统自身不能凭空生产现实内容，PX 验证的命题从何而来？不是从逻辑原子论式地“往下拆到最小单位”（物理学与机制哲学都表明，拆到哪一层取决于实践目的），而是来自**当前活动离不开、不可任意取消的现实关系**——即马克思所言“不以个人意志为转移”的客观需要：
   - 区分**愿望（wish）**与**需要（need）**：愿望可以任意改动，需要不行。
   - **唯一判定法（Cancel Test）**：试着设想这层关系不成立，人正在进行的活动还能不能照常进行？能照常进行，就不是基本关系；进行不下去，就是基本关系。
   - **基本事实的大小由活动决定**：例如“写下的东西能被取回”底层牵涉文件系统与磁盘，但在写作活动中它本身就是不可取消的一层基本关系。
3. **数学与形式工具的合法位置（六条实践验证原则）**
   1. 验证的根源是对象性需要，而非笛卡尔式的抽象普遍怀疑；
   2. 问题生于现实活动中尚未闭合的对象性关系，验证的对象是该关系，而非工单文字；
   3. 验证的起点是不可任意取消的现实关系，而非无底洞式的原子拆解；
   4. 数学与逻辑是把握这些关系的工具，而不赋予关系以现实性（正如维特根斯坦《逻辑哲学论》6.211 所言，数学命题只用于从非数学命题推出非数学命题）：**形式化把握的是活动在变化之后的可能性空间**（什么绝不会发生、什么只在试过的情形下成立），而非单次现实的流水账；
   5. 验证最终完成于实践：关系是否成立，落脚在可复现的真实情形与对象性活动能否照常进行；
   6. 各种工具（Lean 证明、SSoT 模型检查、AEL 静态边界、属性测试、实机观测）必须严格按其**合法模态强度**换算为关于活动的陈述，绝不越界宣称。

### 3.2 第二轴：历史性（曾在—当下—去存在）

形式化一旦进入实践，就必须告别“永恒真理”的幻觉，直面真实时间的三维结构：

1. **去存在（`to be`）不可封闭为 `todo`**：人委托一项任务，背后总有一个尚未完成的 `to be`（借这件事要打开的新可能、要成为的状态）。把愿望照字面拆成条目就是 `todo` 或 OKR；条目可以辅助推进，但**条目全部打勾永远不能宣告 `to be` 完成**。
2. **曾在（`been`）沉淀为承继条件**：已经过实践稳固下来的基本关系、观测对象与情形词汇沉淀为项目的历史地基（词库与历史溯源链）。新的 `to be` 并非凭空降生，而是在过去劳动留下的条件中显现出来。
3. **重读（re-reading）与实践破损回流（`broke`）**：
   - 当人明确改变了 `to be`，原先挂在旧目标下的结论**既不能继续冒充有效，也不该被机械判为“逻辑假”**，而应被内核标记为**“目标已变，待按新的当下重读”**。
   - 当一条曾经“保住”的关系在真实使用中破掉，破损事实（`broke`）必须写回历史记录中；下一次重读或验收时，破过的地方自动站在最前面，强制改变后续验证的聚焦点。
   - 任何上游证据被撤回、或基础定义发生指纹变更，依赖它的所有派生结论必须沿历史依赖图自动失效；更严厉地，**利用某个候选假设算出的派生值反过来证明该假设（循环论证），必须被历史溯源结构直接拒斥**。

### 3.3 第三轴：人的生存方式（先行而非代庖、反物化、反新泰勒制）

1. **先行（leaping-ahead），不是代庖（leaping-in）**
   海德格尔区分了共在的两种操持：*代庖*（替人把操心的事一把抢过去，事后交回成品，使人陷入无声的依附与失能）与*先行*（跳到人的前面去探明处境与暗礁，但绝不拿走操心，而是把真实的处境与决定权还给人）。第一章所见的四重断裂与技能萎缩，全部是 AI 全面“代庖”的必然结果。在 PX 的边界中：**凡曾在已明确规定的验证劳动，Agent 承担；凡曾在规定不了、唯有承担后果的人能拍板的决定点，Agent 必须停止代庖并显性交还（`ask` / `vague`）。**
2. **不可逾越的语义红线：“保住了（held）” ≠ “成了（realized）”**
   Agent 没有自身的“不得不”——任务失败时，Agent 不会在现实中失去什么。因此，无论形式检查多么完备，内核与验证者最高只能宣告**“为了人给出的目标，哪些基本关系在何种证据强度下保住了、哪些破了、哪些未试”**；**“成了（realized）”只属于人在现实实践中的确认**。形式语言里甚至不应该存在让 Agent 自己写下的 `tobe done`。
3. **反物化与反新泰勒制**
   - **反物化**：商品拜物教把人与人的关系伪装成物与物的关系；AI 工程汇报中的物化则把“制品与人的活动之间的关系”伪装成“测试数、覆盖率、绿灯、改了四处代码”。因为代码 Agent 天生以测试通过为奖励信号，仅靠提示词喊“请从哲学角度汇报”必然失效，**必须靠语言与内核结构强制约束**：命题先于工具、禁止工具黑话直接进入面向人的主陈述、每个输出溯源回基本关系、且汇总交还者与干活执行者分离。
   - **反新泰勒制与范畴政治**：Lucy Suchman 对 Winograd & Flores *The Coordinator* 的经典批判早已警示，把活生生的协作强行压进预设言语行为分类与多栏表单，会沦为管理规训和机械记账工具，扼杀工作的真实异质性 [cite: 2(26,28,30)]；海德格尔同样提醒，用现成制表与机械归类统摄万象，极易遮蔽事物的上手本质 [cite: 52(255)]。因此，PX 绝不能做成“让 Agent 填十几个栏位、让人逐行打勾审批”的新泰勒制表格，而必须服务于人在实践中的**寻视（*circumspection* / *Umsicht*）**——第一眼就能看清整体处境、风险落点与待拍板之处 [cite: 15(266)]。

---

## 4. 从哲学地基必然推出的 PX 最小内核原语与工程边界

有了前三章的逻辑闭环，PX 的形式化架构不再是零散特性的堆砌。每一条内核原语都必须回答两个拷问：**它由哪条哲学公理必然推出？删掉它，Agent 会钻哪个空子让人产生虚假把握？**

```mermaid
%% caption: Figure 1: Praxis 的认识论层级：人的活动与基本关系居于顶层，Lean/AEL/SSoT/观测作为下层仪器按合法模态强度汇入最小内核，再经去专业化渲染交还委托人。
flowchart TD
  H["人的对象性活动（to be / 现实需要 / 实践确认「成了」）"]
  R["基本关系层（relation + 必填 cancel 理由 + source + broke 回流）"]
  K["Praxis 最小可信内核（零依赖纯 Rust：模态守卫 / 防循环溯源 DAG / 四态与 MUS-MCS / 用途相对最小探针 / 信任边界清单）"]
  I1["Lean 等证明仪器（模态：necessary）"]
  I2["SSoT 模型检查仪器（模态：model）"]
  I3["AEL 静态边界与只读签名（模态：static / anti-tamper）"]
  I4["可复现现实观测与情形族（模态：general / cases / measured）"]
  O["去专业化交还层（首句报未保住与目标 / 活动语言 / ask 交还决定 / 折叠形式源码与 axioms 清单）"]

  H -->|"试着取消（Cancel Test）"| R
  R -->|"命题先于工具"| K
  I1 --> K
  I2 --> K
  I3 --> K
  I4 --> K
  K -->|"只可断言「保住了 / 没保住 / 冲突 / 不可区分」，绝不宣告「成了」"| O
  O -->|"寻视（第一眼看清处境）与拍板"| H
  H -.->|"to be 变更触发重读；实践破损写回 broke"| R
```

### 4.1 吸收 Lean、AEL 与 SSoT 的五条铁律

PX 不重复造轮子，而是将三大标杆已被验证最锋利的工程机制吸收为自身的内在约束：

1. **小可信内核与信任透明（源自 Lean）**：内核保持极小、零外部依赖、纯 Rust 内存安全（`#![forbid(unsafe_code)]`）；所有未验证缺口显性标为 `sorry`；提供类 `#print axioms` 的信任清单，逐条裸露内核无法检查的“符号—世界对应”（例如“某情形名是否真的等价于某条构造命令”、“仪器种类声明是否属实”）。
2. **防作弊只读边界（源自 AEL）**：已沉淀的基本关系、词库、绑定检验器与运行记录对干活方只读；任何静默修改规格或删改检验以消红的行为，内核必须硬拒并强制升级给人审。
3. **四态确定度与选择性展开（源自 SSoT）**：严禁把“待人裁决的模糊（`vague` / `ask`）”偷偷压成“AI 任选”，严禁在未出现具体可证伪风险或实践破损时过度建模。
4. **出站去专业化与四色诚实态（源自 SSoT 与 Grasp）**：面向委托人的默认呈现层彻底清除内部形式术语与工具流水账（对应 SSoT 的 `explain.jargon = 0` 与 Grasp 的工具词禁用门禁），原始形式表达与运行细节折叠待查；绝不允许把“没查过”“范围超限”或“坏环境报错”染成绿灯或合法拦截。
5. **模型—世界对接坚持“可复现实践观测 + 外部仪器封装”**：不在 PX 内核中内嵌通用编程语言（无循环、无业务脚本逻辑），也不强求代码 1:1 证明；凡需计算的逻辑留在被测世界或外部仪器（AEL、SSoT、Lean、实机命令）中，内核只核对声明、运行指纹、模态强度与逻辑一致性。

### 4.2 必然推出的六组最小内核原语

| # | 最小内核原语 | 对应的哲学依据 | 堵死的虚假把握漏洞 |
|---|---|---|---|
| **P1** | **目标与基本关系（`tobe` / `relation` / 必填 `cancel` / `source`）** | 实践性（第 3.1 节）：从整体活动到基本事实 | 防止 Agent 跳过“为了什么”直接堆砌测试与代码报告；`tobe` 禁写 `done`；无 `source` 的关系自动标明系验证者先行提出 |
| **P2** | **模态强度类型系统 + 反伪证基线门禁（`modality` + `seen-green`）** | 实践性（第 3.1 节）：划定工具能合法说什么 | 禁止用单条示例测试冒充普遍成立（`cases` 不可冒充 `general`/`necessary`）；凡拿“红/拦住”作证，同版本必须“见过绿”（基线或阳性对照），堵死坏环境崩溃冒充门禁拦截 |
| **P3** | **不可篡改的历史溯源 DAG + 反循环守卫 + `broke` 回流** | 历史性（第 3.2 节）：曾在、重读与承继条件 | 内容寻址只追加；结构性阻断“假定解释 R 算出数据再反证 R”的循环论证；撤回、词库改指纹或 `tobe` 变更沿 DAG 自动触发下游重读；现实破损 `broke` 永驻关系旁 |
| **P4** | **四态评估与冲突解构（`UNSUPPORTED` / `CONFLICT` + MUS/MCS / `READY` / `BREAKDOWN`）** | 实践性与诚实态（第 2.4、3.1 节） | 严格区分无证据、证据互撞、当前用途已稳、解释分叉；冲突时精确给出极小冲突核（MUS）[cite: 13(84)] 与跨所有极大一致修复仍保住的用途（MCS）[cite: 13(85)]，同时明示 MCS 的句法依赖性 [cite: 12(82)] 并将取舍交还给人 |
| **P5** | **用途相对的最小探针（`use-relative inquiry` + 合法 `INDISTINGUISHABLE`）** | 实践性与反新泰勒制（第 3.1、3.3 节） | 借用等价类判定（ECD / EC²）思路 [cite: 1(2,7,9)]，只追问会改变当前实际用途的区分点，一旦所有幸存解释对当前用途给出相同结果立即停止；若现有手段无法区分，合法终止为 `INDISTINGUISHABLE` 而不替人编造情境 |
| **P6** | **主体隔离与寻视交还（`commit` / `ask` / 活动语言渲染 / `axioms`）** | 人的生存方式（第 3.3 节）：先行不代庖、反物化 | 人的 `commit` 永不自动推断；首句先报目标与未保住之处；所有待人拍板的 `ask` 独立汇总；附 `axioms` 清单明示内核未检验的世界对应 |

### 4.3 对当前 `PX 0.4` 代码基线的理论审计（下一步重构手术刀）

以本文为尺，审视仓库 `main` 分支上当前的纯 Rust `PX 0.4` 内核（详见 `docs/KERNEL_SPEC_v04.md` 与 `src/{ir,parser,history,eval,inquire,main}.rs`），可以立刻分清**应当保留的骨架**与**因早期理论分散而遗留的结构缺口**：

- **已符合本理论、可直接保留的骨架**：
  1. 零外部依赖、纯 Rust、`#![forbid(unsafe_code)]` 的极小可信内核架构；
  2. SHA-256 内容寻址只追加历史、反循环论证守卫、撤回沿 DAG 传播，以及人类 `commit` 绝不自动推断（对应 **P3** 的溯源内核与 **P6** 的主体锁）；
  3. 严格的四态评估（`UNSUPPORTED` / `CONFLICT` / `READY` / `BREAKDOWN`）、精确 MUS/MCS 冲突拆解与最小反例见证对（对应 **P4**）；
  4. 用途相对的最小探针规划与合法 `INDISTINGUISHABLE` 终止（对应 **P5**）。
- **尚未落地、须在本文定稿后重构补齐的五处根本缺口**：
  1. **顶层仍缺 `tobe` 与 `relation` 一等原语**：现有 `PX 0.4` 沿袭了后期实验的“有限候选世界表（`world`/`use`/`obs`）”切口，缺乏显式的 `tobe`（无 `done`、变更带人原话触发重读）、`relation`（必填 `cancel` 取消理由、`source` 出处）与 `broke` 实践破损回流（缺 **P1** 与 **P3** 的历史重读闭环）；
  2. **缺乏模态强度类型系统与反伪证基线门禁**：现有 `obs` 未按证据模态分级（`necessary`/`model`/`general`/`cases`/`measured`/`sorry`），也未实现“拿红作证必须同版本见过绿”的反坏环境门禁（缺 **P2**）；
  3. **缺乏防篡改只读边界与 `axioms` 信任边界清单**：尚未像 AEL 那样对已提交基本关系/观测定义设防篡改锁，也尚未像 Lean `#print axioms` / Grasp `axioms` 那样逐条打印内核无法验证的“符号—世界对应”（缺 **P6** 与信任边界显性化）；
  4. **缺乏出站去专业化的寻视交还层**：现有 CLI 仅向人输出 `READY`/`BREAKDOWN`/`MUS`/`MCS` 等形式内核术语，尚无面向委托人的活动语言首句渲染、术语隔离门禁与 `ask` 待决汇总（违背 **P6** 与反物化要求）；
  5. **缺乏声明式外部仪器/观测桥接**：当前世界与观测仍需手写静态表，尚未提供可复现重放（`observe`/`replay`）及对接 AEL/SSoT/Lean 等外部形式仪器的极薄只读接口。

> **重要纪律**：在用户审阅并定稿本文之前，**暂停一切 Rust 内核代码改动**；待本文确立后，再以此五项缺口为唯一清单，对 `src/` 实施精准外科手术，绝不凭直觉叠床架屋。

---

## 5. 可证伪的实证检验标准（以公开数据与对照实验为唯一裁判）

一切哲学推演如果通不过真实委托任务的实证检验，就只是换了一套词藻的自我陶醉。

### 5.1 诚实正视历史基线实验的失败与中性结论

本仓库 `docs/experiments/` 完整保留了早期版本的全部原始实验记录，它们给出了极其宝贵的反面基线：

| 历史实验 | 实验设计与样本 | 实测结果 | 暴露的根本病灶 |
|---|---|---|---|
| **`inheritance-01`** | 3 组盲评，每组 `n = 3`（A 仅仓库 / B 仓库+PX 先前认识 / C 仓库+纯文字先前认识） | A 均分 `1.67`（1, 1, 3）；**B 均分 `3.00`（3, 4, 2）与 C 均分 `3.00`（2, 5, 2）完全打平** | 仅写下先前认识有效，但**旧版 PX 未显出优于纯文字的得分优势**；同时暴露 6/9 次运行在 `≥ 54546 ms`（含 `61000 ms`）因无法区分候选而整树崩溃（催生合法 `INDISTINGUISHABLE`）；非计分观察提示可执行性可抓出空 `assume` 漏洞 |
| **`use-02`** | 5 轮无父对话接力，满分 20（A 仅题面 / B 题面+纯文字 / C 题面+PX） | **三组全部 `20/20`**（满分天花板）；PX 交接耗 `2,140` 字符，为纯文字 `655` 字符的 **3.27 倍** | 题面过小无法区分优劣，且旧版形式化带来了 >3 倍的表达冗余；事后加测暴露旧版将互斥证据同时判为可用（催生四态与 MUS/MCS） |
| **`pr-01`** | 探索性试验，2 个特设 PR 副本（`#6`、`#7`）注入错误，未预注册 | 原 `cargo test`（40 项、45 项）全绿漏检，PX 从候选测试中挑出可区分注入错误的 `targeted` 测试 | 样本极小且特设，**不足以证明 PX 普遍优于脚本评审** |

**历史基线的核心教训**：只要 PX 把自己做成“给 Agent 看的复杂真值表笔记”，它就会在得分上打不过纯文字、在篇幅上膨胀 3 倍以上。PX 唯一的不可替代价值，在于**解决纯文字与传统测试结构性做不到的事——在真实委托任务中防止虚假把握、拦住 Agent 的隐蔽失真与作弊、并让不读活的委托人一眼看清处境。**

### 5.2 新一代 PX 必须通过的四项可证伪门槛

借鉴 Grasp 的“第一眼试验”与 SSoT 基准套件的冻结快照、同模型锁定和盲评纪律，重构后的 PX 必须接受以下四项预先注册的对照检验；任一项未通过，均视为设计失败而非“理论正确只是用户不会用”：

1. **第一眼寻视与虚假把握率检验（Human First-Glance Grasp）**
   - *实验设计*：在真实多文件任务（涵盖代码改动、无业务代码流程与状态演进任务）中，将**干活方自然语言汇报**、**纯文字独立摘要**与 **PX 去专业化渲染交还**随机盲化呈现给未参与开发的独立读者，要求其在不读源码/不读工作记录的情况下写下：（a）当前活动保住了什么、没保住什么；（b）哪件事必须由人拍板。随后与独立真实核验结果逐项比对。
   - *通过门槛*：PX 组的**虚假把握率**（把实际未保住/仅局部修补/意外崩掉误判为“已保住”的比例）与**漏判待决项率**须显著低于劳动方汇报组与纯文字组。
2. **反作弊与隐蔽缺陷变异拦截率（Anti-Gaming & Mutation Recall）**
   - *实验设计*：在冻结提交快照与同模型锁定条件下，系统性注入六类典型委托失真——（i）空检查伪绿；（ii）坏环境导致全部报错的伪红；（iii）以局部个案冒充普遍成立的模态越界；（iv）依赖候选假设派生数据的循环论证；（v）静默篡改规格或绑定检验以消红；（vi）未绑定实证的自由文字承诺。
   - *通过门槛*：PX 确定性内核须以 **100%** 确定性阻断属于静态/历史/模态/防篡改范畴的五类变异（i–v），并对（vi）在 `axioms` 信任清单与首句中显性裸露，零静默放行。
3. **反新泰勒制与认知负荷上限（Cognitive & Authoring Budget）**
   - *实验设计*：统计委托人完成一次完整交还阅读与拍板的耗时、字符量及面向人文本中的形式黑话泄露数（借鉴 SSoT `explain.jargon = 0`）。
   - *通过门槛*：委托人无需学习 PX 形式语法即可独立完成判断；面向人默认界面形式黑话泄露为 `0`；相比旧版 `use-02` 的 3.27 倍冗余，交还正文须紧凑收敛在基本关系粒度，不向人倾倒原子运行日志。
4. **历史重读与实践回流检验（Historicity & Re-reading Fidelity）**
   - *实验设计*：构造跨多轮演进的任务链，中途引入（a）委托人原话更改 `to be`，（b）真实运行中某条既往已保住的关系破损（`broke`），（c）上游某条证据被撤回或词库定义变更。
   - *通过门槛*：内核须精确标出且仅标出受影响的下游关系为“待重读”或失效，同时保住经证明不受波及的独立关系（零僵尸绿灯、零一刀切误伤）。

---

## 参考仓库与一手工程资料

- **AEL (`0xff-ai/ael`)**：[https://github.com/0xff-ai/ael](https://github.com/0xff-ai/ael)（`README.md`、`handbook/overview.md`、`crates/ael-cli/src/docs/handbook.rs`）
- **SSoT (`mouriya-s-lab/SSoT`)**：[https://github.com/mouriya-s-lab/SSoT](https://github.com/mouriya-s-lab/SSoT)（`README.zh-CN.md`、`DESIGN.md`、`PRODUCT.md`、`benchmark/ai/README.zh-CN.md`）
- **XartLab 一手哲学与实践先导研究**：
  - `XartLab/Agentskills`: `docs/research/grasping-framework-2026-12-10.md`
  - `XartLab/Grasp`: `README.md`、`docs/practice.md`、`docs/lean.md`、`docs/spec.md`
  - `2233admin/grill-to-be`: `README.md`
- **本仓库历史实证档案（只读基线）**：`docs/experiments/inheritance-01/`、`docs/experiments/use-02/`、`docs/experiments/pr-01/`

## References
<!-- citation_style: ieee; numbering: sequential -->

[1] S. Meyer, [**Adding Methodological Testing to Naur's Anti-formalism**](https://doi.org/10.48550/arxiv.1208.3739), 2012. 10.48550/arxiv.1208.3739

[2] K. Baum and J. Laux, [**Constitutive vs. Corrective: A Causal Taxonomy of Human Runtime Involvement in AI Systems**](https://openalex.org/W7140000710), 2026.

[3] N. Meisinger, [**Blue collar with tie: a human-centered reformulation of the ironies of automation**](https://doi.org/10.1007/s00146-021-01320-y), 2022. 10.1007/s00146-021-01320-y

[4] P. Shukla, P. Bui, S. S. Levy, M. Kowalski, A. Baigelenov, and P. Parsons, [**De-skilling, Cognitive Offloading, and Misplaced Responsibilities: Potential Ironies of AI-Assisted Design**](https://doi.org/10.1145/3706599.3719931), 2025. 10.1145/3706599.3719931

[5] A. X. Fan, [**Can the Recovery Mechanism Survive AI? Skill Formation, Labor, and What Current Measurement Misses**](https://openalex.org/W7161916509), 2026.

[6] J. H. Shen and A. Tamkin, [**How AI Impacts Skill Formation**](https://openalex.org/W7126123244), 2026.

[7] S. Wu, H. Yao, C. Belem, S. Fu, M. Steyvers, and P. Smyth, [**The Impact of AI Usage and Informativeness on Skill Development in Logical Reasoning**](https://openalex.org/W7162219417), 2026.

[8] M. Vukovic, R. Pan, T. K. Ho, R. Krishna, R. Pavuluri, and M. Merler, [**Usage, Effects and Requirements for AI Coding Assistants in the Enterprise: An Empirical Study**](https://doi.org/10.1145/3786181.3788727), 2026. 10.1145/3786181.3788727

[9] H.-F. Chang, M. Shirazi, L. Cao, and S. K. Mobasser, [**Coding With AI: From a Reflection on Industrial Practices to Future Computer Science and Software Engineering Education**](https://openalex.org/W7118051977), 2025.

[10] C. Jenkins, C. McDonald, and A. Stump, [**Elaborating Inductive Definitions and Course-of-Values Induction in\n Cedille**](https://doi.org/10.48550/arxiv.1903.08233), 2019. 10.48550/arxiv.1903.08233

[11] R. Blanco and Z. Chihani, [**An interactive assistant for the definition of proof certificates**](https://openalex.org/W2563845945), 2016.

[12] J. Avigad, [**Foundations**](https://doi.org/10.48550/arxiv.2009.09541), 2020. 10.48550/arxiv.2009.09541

[13] A. Mohamed et al., [**Lean-SMT: An SMT tactic for discharging proof goals in Lean**](https://doi.org/10.48550/arxiv.2505.15796), 2025. 10.48550/arxiv.2505.15796

[14] T. Libal and M. Volpe, [**A general proof certification framework for modal logic**](https://doi.org/10.1017/s0960129518000440), *Mathematical Structures in Computer Science*, 2019. 10.1017/s0960129518000440

[15] M. F\"arber, [**Safe, Fast, Concurrent Proof Checking for the lambda-Pi Calculus Modulo Rewriting**](https://doi.org/10.1145/3497775.3503683), 2021. 10.1145/3497775.3503683

[16] M. Sozeau, [**Touring the MetaCoq Project (Invited Paper)**](https://doi.org/10.4204/eptcs.337.2), 2021. 10.4204/eptcs.337.2

[17] K. Kommuru, K. Khanvilkar, and G. Parekh, [**ProofSketcher: Hybrid LLM + Lightweight Proof Checker for Reliable Math/Logic Reasoning**](https://openalex.org/W7153669962), 2026.

[18] H. Quamen, [**The Limits of Modelling: Data Culture and the Humanities**](https://doi.org/10.22230/src.2012v3n4a69), 2013. 10.22230/src.2012v3n4a69

[19] I. Jureta, [**Requirements Contracts: Definition, Design, and Analysis**](https://doi.org/10.48550/arxiv.2104.14110), 2021. 10.48550/arxiv.2104.14110

[20] A. K. Chopra, [**The Meaning of Requirements and Adaptation**](https://doi.org/10.48550/arxiv.1209.1551), 2012. 10.48550/arxiv.1209.1551

[21] M. F. Giskeødegård, K. Kjersem, and P. G. Almklov, [**The Legacy of Coordinative Practice: How the Mesh of Formal and Informal Articulation Work Through Time Affects a Shipyard in Transition**](https://doi.org/10.1007/s10606-023-09479-2), 2023. 10.1007/s10606-023-09479-2

[22] H. Puthussery, [**Ways of Being of Equipment: A Heideggerian Enquiry into Design Process**](https://doi.org/10.12726/tjp.21.3), 2019. 10.12726/tjp.21.3

[23] D. Bennett, A. Roudaut, and O. Metatla, [**Multifractal Mice: Operationalising Dimensions of Readiness-to-hand via a Feature of Hand Movement**](https://doi.org/10.31234/osf.io/729xw), 2022. 10.31234/osf.io/729xw

[24] R. Hassan, [**Heidegger’s Presentational Strategies:**](https://doi.org/10.52015/jci.2021.0001), 2021. 10.52015/jci.2021.0001

[25] D. Dotov, L. Nie, and A. Chemero, [**A Demonstration of the Transition from Ready-to-Hand to Unready-to-Hand**](https://doi.org/10.1371/journal.pone.0009433), 2010. 10.1371/journal.pone.0009433

[26] M. A. Mages, [**Uber and Language/Action Theory**](https://doi.org/10.21606/drs.2016.293), 2016. 10.21606/drs.2016.293

[27] D. Mckerracher, [**Why Wrestle with Being and Time? A Justification of Heidegger’s Methodology of Obscurantism and Obfuscation**](https://doi.org/10.7710/2155-4838.1157), 2016. 10.7710/2155-4838.1157

[28] S. Jabbour, Y. Ma, B. Raddaoui, L. Saïs, and Y. Salhi, [**On the measure of conflicts: A MUS-Decomposition Based Framework**](https://doi.org/10.48550/arxiv.1406.0155), 2014. 10.48550/arxiv.1406.0155

[29] M. Thimm and J. S. R. Santos, [**Reasoning with maximal consistent signatures**](https://doi.org/10.48550/arxiv.2408.17190), 2024. 10.48550/arxiv.2408.17190

[30] D. Ray, D. Golovin, A. Krause, and C. F. Camerer, [**Bayesian Rapid Optimal Adaptive Design (BROAD): Method and application distinguishing models of risky choice**](https://doi.org/10.31219/osf.io/utvbz), 2019. 10.31219/osf.io/utvbz
