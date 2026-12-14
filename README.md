# Praxis · 人走了，工作还能继续吗？

**[从研究问题生成采集方案](docs/COLLECT.md)**　打开离线试验台第 04 页，比较增加一种历史和改变研究用途会怎样影响采集。
**[PR 验收实验](docs/experiments/pr-01/README.md)**　运行 `cargo test --offline --test pr_acceptance`，检查两位评审发现的问题及两个刻意注入错误的对照用例。
**[能推翻哪一句？](docs/CHALLENGE.md)**　用同样的观测找不同的答案，再看哪一项新观测值得核实。
**[两份证据冲突时，哪些工作能继续？](docs/EVOLUTION.md#重新检验-c5)**　运行 `cargo run --offline --quiet -- intervene examples/conflict.px +TotalTen then +TotalFourteen then -TotalTen`，或打开试验台 03 页下方的 C5。

**[PX 怎样修改自己](docs/EVOLUTION.md)**　用两份类型声明和两份构造记录，检查新设计沿用了什么。当前仅 CLI 支持。

**[TDX 干预实验](docs/TDX.md)**　同一份分笔，撤掉分页依据，哪项研究还可以继续？打开试验台第 03 页，或运行 `cargo run --offline --quiet -- intervene examples/tdx.px -Seam`。

**[本地试验台 · 两分钟上手](docs/MVP.md)**　用离线网页编辑 PX、核对推导并运行计时样例。
**[用 PX 查询本项目的工程规格](docs/PROJECT.md)**　从 `cargo run --offline --quiet -- project map` 开始。
[修改 PX 实现前，查看可选的 AEL 工程检查与四个反例](docs/AEL.md)。运行 PX 本身不需要 AEL。


我们想让一个人在精力投入相同的情况下，做成过去需要许多专业团队协作才能做成的事。第一个问题很小。**原作者离开后，接手的人手里要有什么，才有可能继续工作？**

**[第一课 · 换了工具，旧成果还能用吗？](docs/LESSON-01.md)**　先用两个读数做判断，再对照五次实验。

[设计思想与取舍](docs/WHY.md) · [手算用的例子](examples/handoff.px) · [接手指南](AGENTS.md) · [0.2 实验记录](proof/report.json)

## 一分钟，先自己判一次

假设你接手一个验收工具。四条候选规则对同一组情境各有“通过”或“拒绝”的预测。你要找出能区分这些规则的问题。你手里已经有一个会读预测表、生成问题的工具。

上游今天就要离开，可以留下三样东西。

| 物件 | 能拿它做什么 |
| --- | --- |
| Predictions · 预测表 | 直接交给你手里的提问工具 |
| Timing · 计时记录 | 生成预测表所需的原料 |
| Generator · 生成工具 | 读入计时记录，按约定的候选规则生成预测表 |

**如果上游只能留一样东西，你选哪样？如果预测表丢了呢？**

<details>
<summary>想好后点开，核对你的判断</summary>

只留一样就选预测表。表丢了就同时拿走计时记录和生成工具。两种方案各自再少一样都会断掉。三样全拿当然也能做，但有冗余。

再把你手里的提问工具拿走。此时上游哪怕三样都留下，也没法按这套规则产出问题。**接手者已有的能力也是交接条件。**

</details>

## 用自己的语言写出这个实验

[handoff.px](examples/handoff.px) 里，declare 列出允许使用的名字，不授予能力。其余四种写法分别表示已有、想得到、可补充和依赖关系。箭头左边是产物，右边的条件需要同时具备。这里的 want 只描述一个具体产物，整个项目的愿望仍要靠人判断。

安装 Rust 和 Cargo 后，在仓库根目录运行。无需模型、Python、Node 或第三方 crate。

```sh
cargo run --offline --quiet -- examples/handoff.px
cargo test --offline
```

预期输出

```text
目标 Questions（只检查声明的依赖）
可补充 Predictions
可补充 Generator + Timing
```

把例子复制一份，删掉 `have Ask` 再运行。预期出现“现有候选不足”。再把规则里的 Ask 改成 Aks，或把 offer Predictions 改成 offer Predicitons。两者应当报行号和未定义名称。只要有 declare 就检查全部名字。旧写法省略 declare 时，have、offer 和规则左端会引入新名字，因此无法识别声明本身的拼错。

## 一份观测，两个判断

运行 `cargo run --offline --quiet -- judge examples/judge.px`。打开[判定样例](examples/judge.px)，只改一行再运行。

| 比较 | 改了什么 | 结果 |
| --- | --- | --- |
| A → B | 保持不能变慢，改后从 21.689 秒变到 25 秒 | 通过变拒绝 |
| B → C | 保持 25 秒，改用最多 60 秒 | 拒绝变通过 |

把 Slow 的改前读数改为 22000，第一行比较会提示问题树需重算。固定版本的 questions 只用改前读数和内置的四种候选规则来生成问题树。判定另读改后耗时和选中的规则。重算提示表示输入变了，即使最终文件碰巧相同也要复核。

[判定器](src/judgment.rs) 支持 method Q questions、tau 名字 判据、observe 名字 单位 改前 改后、judge 名字 方法 判据名 观测名、compare 判定名 判定名。按顺序声明。单位可选 ms 或 s，判据可选 strict、relative、minute、both。命令退出码 0 表示成功计算，包括算出拒绝。它没有记录任何人的签收。

## 让接手者交出一份可以核对的推导

[规格](examples/handoff.px) 由出题者给出。接手者可以在单独的文件里写下自己的方案。下面是[从计时记录重建](examples/rebuild.proof.px)的完整推导。

```text
assume Timing
assume Generator
derive Predictions from Timing Generator
derive Questions from Predictions Ask
```

前两行说“如果拿到计时和生成工具”。后两行说“先用它们得到预测表，再用预测表和手上的提问工具得到问题树”。Ask 来自规格的 have。对照[直接交表](examples/direct.proof.px)，同一目标需要不同的外部条件。

```sh
cargo run --offline --quiet -- check examples/handoff.px examples/rebuild.proof.px
cargo run --offline --quiet -- check examples/handoff.px examples/direct.proof.px
```

从重建推导的副本中删掉第一行，检查器应在新的第 2 行指出缺少 Timing。把它改成 `assume Questions` 也会失败，接手者不能把目标直接当作已知条件。

[检查器](src/proof.rs) 只信你传入的规格。assume 只能选 offer，每次 derive 必须与一条规则完全匹配，且每个前提已经出现或来自 have。条件可重复使用，顺序无关。检查器拒绝重复、循环自证和与目标无关的步骤。检查指定推导不枚举替代方案，不保证全局最优，不检查真实文件，也不会执行工具。请独立保管规格，程序无法阻止同时改写两个文件的人。

## 我们走到了哪里

| 能说到哪一步 | 依据 |
| --- | --- |
| 0.2 在一个样本上，接手程序用预测表重建了相同的问题树 | [比对记录](proof/report.json) 中 original 和 rebuilt 相同，拿掉表时记录了阻塞 |
| 0.3 开发版用 Rust 检查声明，可以找出两组不含多余物件的候选交接方案 | [实现和测试](src/main.rs)。第二条已在历史样本上复建，详见[设计与实测](docs/HANDOFF.md) |
| 换一个 Agent 能否在没有作者解释的情况下完成新工作，人的负担是否真的减轻 | 仍待独立实验。上面的题也不能替你回答这个问题 |

**运行第二条路径**　`cargo run --offline --quiet -- rebuild examples/handoff.px examples/timing.ms`。输出两行 JSON，第一行是预测表，第二行是问题树。

**新命令 run**　核对指定推导并按步骤使用内置工具。见[第一课](docs/LESSON-01.md)和[实验测试](tests/units.rs)。

**下一项实验**　换一份来源和单位都可追溯的数据，测试数据自身标错单位时如何识别。保留此前的判断及其输入，不用新结论覆盖旧记录。

旧版 Python 和 JavaScript 文件保留用于追溯。[0.2 复现方式](docs/legacy-0.2.md) 仅适用于旧版，新的 Rust 检查器不执行旧脚本。
