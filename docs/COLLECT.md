# 让过去的试验替下一次采集做设计

之前 challenge 能检查某一个字段能否区分不同答案。现在 collect 把能改变答案的每对历史交给已有的 PX 求解器，生成一张交接表。拿着表和 PX 程序，lookup 就能回答范围内的问题，无需原来的规格、候选文件或对话。

## 第一个用途，决定需要采什么

在离线试验台第 04 页，把金额留在 150。先选原有六种历史，再加入单价 11.75 的漏单。最后改成只研究最高价。可以导出页面实际计算的表。

[原题](CHALLENGE.md)的扩展模型假设总量 14 手独立准确。真实六笔的金额是 150，交界重发后四笔金额是 103。漏记一笔 4 手，单价只取整数 9 至 13 时，金额不同足以辨认历史。若价格允许 11.75，103 + 4 × 11.75 也等于 150。此时最高价仍是 12，笔数却可能是 5 或 6。要同时回答两个问题，采集器可以先取金额，仅当金额仍不能区分时再追问分页回执。

在仓库根运行以下命令。导出文件使用 UTF-8，Windows 旧版 PowerShell 可直接使用仓库附带的 research.table.px。

```sh
cargo build --offline
cd examples/collect
../../target/debug/praxis collect ../challenge/schema.px research.px ../challenge/baseline.px ../challenge/bounded.px ../challenge/wider.px fraction.px > local.table.px
../../target/debug/praxis lookup local.table.px pages=P volume=14 amount=150
../../target/debug/praxis lookup local.table.px pages=P volume=14 amount=150 receipt=resend
```

只问最高价时，将 research.px 改为 high.px。删除最后一个输入 fraction.px 可以重建旧范围。旧表遇到 150 仍会给出 6 笔。表不会自行知道新的历史已经出现，扩大范围后要重新生成。金额与回执均为模拟的独立来源，不能用从待判断的两页推算出的值代替。

## 第二个用途，决定需要问什么

仍在 examples/collect 下。这里用仓库四条计时规则生成的[候选回答](../examples/collect/policies.px)。三道备选情境分别是 shortRise（22.567 秒变 23 秒）、longRise（59 秒变 61 秒）和 beyond（22.567 秒变 25 秒）。

```sh
../../target/debug/praxis collect options.px identify.px policies.px
../../target/debug/praxis collect options.px interview.px policies.px
../../target/debug/praxis lookup interview.table.px context=timing shortRise=yes longRise=no
../../target/debug/praxis lookup interview.table.px context=timing shortRise=no
```

辨认规则名称，需要三道固定问题。若只预测使用者能否接受 61 秒保持 61 秒，两道固定问题就够。第三条命令仍剩 Both 和 Minute，两者对目标都回答 no。第四条命令只剩 Strict，一题就可停。固定问题集与按答案动态选择的最短问题树是两种算法。此处模拟回答，没有取得真人的决定。

## 限制

- 只比较符合 anchor 的 given 字段的记录。每对 ask 值不同的记录，至少要选一个能区分它们的 probe。方案按集合包含关系取极小，未优化成本。若全部目标无法同时解决，仍允许导出表并查询部分答案。
- lookup 要求显式给出范围条件。多个匹配时保留一致的字段。没有匹配不猜测。退出码 0 表示表内目标均已确定，2 表示存在未知或无匹配，1 表示输入错误。collect 成功生成表时返回 0，包括只能回答部分问题的表。
- 逐字比较 Text。输入和表均须可信，引用来源及采集可行性需另行核实。超过十万对或求解超预算会提示缩小范围。没有真实交易数据、自动采集或自动识别新历史的能力。
