# 接手时如何复查一次设计变化

在仓库根运行。第二条命令复查本次 PX 的设计选择，第三条复查一个尚未实现的提议。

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

前者保住 High。后者仍把 Count 判为新增可用。这个反例是提议的依据，尚未修好。试验文字即使改成胡话也能过类型检查。PX 不读取 source 指向的材料，也无法识别有人在运行前改写了基线。复核时另从 Git 取回原件。两段历史是本轮回写，原始 C5 材料保留在 45a96f3。
