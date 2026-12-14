# 什么样的未知值得改变工作？

这轮接手者需要判断笔数、最高价、成交金额。先固定可见的两页及独立总量，再请提出异议的人交出具体候选。反例只改变被击中的结论。提出一个新猜想可以开始实验，单凭猜想不能宣布旧推导错误。对本来就缺少依据的工作，也不能把无人反驳当成验收通过。

## 手算一遍

沿用[原题的两页](experiments/use-02/raw/C5/in)。原题排除了其他差错，且显示的 10 手来自一种假设。本轮另设独立核实的 14 手，和冲突实验中只保留 14 手的情况一致。

| 候选 | 总量 | 笔数 | 最高价 | 金额 |
|---|---:|---:|---:|---:|
| G，六条都真实 | 14 | 6 | 12 | 150 |
| R，交界重发两条 | 10 | 4 | 12 | 103 |
| R 再漏记一笔 9 元、4 手 | 14 | 5 | 12 | 139 |
| R 再漏记一笔 13 元、4 手 | 14 | 5 | 13 | 155 |

后两行属扩大后的假设范围。它们不能推翻原题的带条件判断。若要把原来的判断搬到新环境，就需重新核实完整性。这里只用合成数据，数量乘价格直接记作金额。

## 从仓库根执行

```sh
cargo build --offline
cargo test --offline --test challenge
cd examples/challenge
../../target/debug/praxis challenge schema.px query.px baseline.px
../../target/debug/praxis challenge schema.px query.px baseline.px bounded.px
../../target/debug/praxis challenge schema.px query.px baseline.px bounded.px wider.px
```

1. 原来的两种候选里只有 G 符合 14 手。PX 主动试着单独撤去每项已知条件。撤去总量后，R 和 G 的笔数不同。这条提示不改变原判。
2. 允许漏记一笔 4 手，价格在 9、10、11、12 中选择。最高价一致，笔数和金额有分歧。若能核实分页回执，便可区分 5 笔和 6 笔。它仍不能区分不同漏单价格。把 query.px 副本的 receipt 从 probe 移到 given，模拟已取得 G 对应的回执，检查范围如何收窄。
3. 再加入 13 元的候选。之前保住的最高价也出现了分歧。返回第一条命令，原范围的结果不变。

## 检查边界

[查询](../examples/challenge/query.px)和[候选](../examples/challenge/baseline.px)分离。anchor 指定参照及类型，given 固定参照记录中的观测，ask 逐字段检查，probe 枚举待取得的观测（允许空行写成单独的 probe）。只接受不重复的 Text 字段，按字面比较，先自行统一单位、精度与口径。probe 需要区分全部答案不同的匹配记录对。它可能仅是答案的别名，PX 不能证明观测独立或可获得。

命令只读。退出码 0 表示未找到同条件反例，包括仅有参照的情况；2 表示至少一项有反例，请按行查看；1 表示输入错误。一次只检查给定的有限记录、单个前提撤回和单项观测，不递归寻找更多疑问，不修改 intervene 的判定。此处没有把现实所有未知都列出来，也没有给可疑记录自动否决权。

[独立算术测试](../tests/challenge.rs)用两页原始数值重建全部候选，检查样例有没有编错。换一个领域需另行提供生成或核对候选的办法。结果已追加至[设计记录](../examples/evolution/next.px)的 challengeResult。
