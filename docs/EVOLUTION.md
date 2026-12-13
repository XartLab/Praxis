# 接手时如何复查一次设计变化

在仓库根运行。第二条命令复查本次 PX 的设计选择，第三条复查当时提出的设计。

```sh
cargo build --offline
cd examples/evolution
../../target/debug/praxis inspect base.px first.px horn:Design
../../target/debug/praxis extend base.px first.px horn:Design extension.px next.px typed:Revision
../../target/debug/praxis extend base.px first.px original:Design extension.px next.px candidate:Proposal
```

打开 [base.px](../examples/evolution/base.px) 和 [extension.px](../examples/evolution/extension.px)。Design 要有依据。Revision 继承它，增加对旧设计的引用。Proposal 又增加一项待做的试验。这些名称都由 PX 文件定义。换成爬虫、来源、用途，也可以沿用同一个 Rust 检查器。

[旧记录](../examples/evolution/first.px)和[新增记录](../examples/evolution/next.px)放在不同文件里。每次都先检查整个输入，再只展示目标依赖的记录。指定 horn 时，不应混入分页冲突。把第一条 inspect 的 horn:Design 改成 trial:Design，可以看到观察不能冒充设计。删掉 previous=original 会缺字段。改成 previous=horn 仍然类型正确，但第三条命令会拒绝，因为它要求接续 original。

## 这次采用的最小语法

每行一个 type 或 let，文件分别传入。名字以 ASCII 字母起始，后续允许字母、数字和下划线。井号开始注释。Text 是非空单词，不支持空格。其余字段是对前项的引用，允许子类型。类型可前向引用，支持单继承，禁止继承环和字段覆盖。目标类型由调用者指定。extend 把两份输入分别追加，拒绝重名，重查旧项引用链并要求新项直接或间接引用旧项。它只检查依赖存在，不解释哪条边意味着取代。

这借鉴了 [AEL 的领域扩展](https://github.com/2233admin/ael/tree/35b44825e80e4780a3f8f4cdb07541c476c47593/ontology/ael) 和 [Lean 的独立核查](https://lean-lang.org/doc/reference/latest/Elaboration-and-Compilation/)。目前是具名记录检查，没有依赖类型、证明归约、宏或通用约束。新入口不会改变旧的 check、project 和 intervene。

## 试着推翻它

回仓库根运行以下命令。

```sh
target/debug/praxis intervene examples/tdx.px -Seam
target/debug/praxis intervene docs/experiments/use-02/raw/C5/case.px +TotalTen +TotalFourteen
```

前者保住 High。后者仍把 Count 判为新增可用。这是当时的反例，原件没有声明互斥。新实验保留原件作对照。试验文字即使改成胡话也能过类型检查。PX 不读取 source 指向的材料，也无法识别有人在运行前改写了基线。复核时另从 Git 取回原件。两段历史是本轮回写，原始 C5 材料保留在 45a96f3。

## 重新检验 C5

[新样例](../examples/conflict.px) 在原始规格前加了一条有效声明。两个总量都声称独立、同口径、同范围。若口径不同，就没有根据添加这条约束。

```px
forbid TotalTen TotalFourteen
```

在仓库根运行以下命令，第二条追溯这轮实验的设计依据。

```sh
target/debug/praxis intervene examples/conflict.px +TotalTen then +TotalFourteen then -TotalTen
target/debug/praxis extend examples/evolution/base.px examples/evolution/first.px original:Design examples/evolution/extension.px examples/evolution/next.px c5result:TrialResult
```

| 手头的独立读数 | 最高价 | 笔数 | 原因 |
|---|---|---|---|
| 无 | 可用 | 缺条件 | 两种候选历史都有最高价 12 |
| 10 手 | 可用 | 可用 | 仅在两种历史穷尽可能性的假设下，可推出 4 笔 |
| 10 和 14 手 | 可用 | 依据冲突 | 同时暂搁两份读数，保留独立路径 |
| 撤掉 10 手 | 可用 | 重新可用 | 现在只剩支持 6 笔的读数 |

表里的数值来自[手算用的两种历史](experiments/use-02/raw/C5/case.px)。intervene 只检查用途的支持条件。再撤掉 14 手，笔数会回到缺条件。每个 then 开启下一轮，上一轮结果保留在输出中，命令不覆写文件。

forbid 只适用于 intervene，至少列两个不同的、不能由规则推出的 have 或 offer 输入。列三个名字表示三者不能全在，允许任意两个同时成立。发生冲突时先暂搁所有触发组的输入，重新搜索每种用途的可行路径。若原本有路径，且暂搁后全部失效，才报告依据冲突。独立路径可以保住原用途。补充建议排除会触发新冲突的组合，撤回证据需要显式干预。多个冲突重叠时，这种处理可能过于保守。

[回归测试](../tests/intervene.rs)同时运行新旧规格。[演进记录](../examples/evolution/next.px)追加了一项试验结果。记录的类型检查不会执行测试，样例也不会自行判断外部读数的独立性。
