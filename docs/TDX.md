# 同一份分笔，能用来做什么？

假设你要沿用一批历史分笔。有人质疑交界的 8 条记录可能是重发。你要判断哪些工作可以继续，哪些结论需要另找依据。先预测，后运行。网页试验台的第三页使用同一份 [TDX 规格](../examples/tdx.px)。

## 证据与假设分开

[TDXCLI-rs 的分页实现](https://github.com/2233admin/TDXCLI-rs/blob/d9fa745872e7d32ad0c1ed1e2dc550605b55cae6/crates/tdx-app/src/usecases/trade.rs#L89-L177) 按相邻页的尾首连续重叠处理，单条相同则保留并告警。[回归测试注释](https://github.com/2233admin/TDXCLI-rs/blob/d9fa745872e7d32ad0c1ed1e2dc550605b55cae6/crates/tdx-app/src/usecases/trade.rs#L447-L451) 记载 920396 在 2026-12-08 09:53 出现 8 行、794 手的重复。这里沿用问题形状，没有取得当天原始成交。对照运行提取的 page_boundary_overlap 函数时，用价格、数量二元组代替 TradeRecord，得到 8。未运行完整 TDX 客户端。

[数值对照](../tests/intervene.rs) 使用合成数据，单位为手。第一段首笔 100 手，中间 8 笔分别为 100、90、110、95、105、92、98、104 手，第二段末笔 200 手。两段有相同的中间序列。价格用 1000 至 1009 分表示。假设方向全为买入，且分笔价格可信、没有漏页、只考虑这段重叠。

| 能生成同样两页的解释 | 最高价 | 笔数 | 总量 | 买入量 |
| --- | ---: | ---: | ---: | ---: |
| 同一序列重发 | 10.09 | 10 | 1094 | 1094 |
| 两次真实成交序列 | 10.09 | 18 | 1888 | 1888 |

第二种解释是人为构造的反例。仅看字段相同无法推出真实成交身份相同。两个解释中有变化的统计量不具备唯一答案。最高价对重复不敏感，因为集合的最大值不随同一元素出现次数改变。漏页则破坏这个保证。

## 复验

```sh
cargo run --offline --quiet -- intervene examples/tdx.px
cargo run --offline --quiet -- intervene examples/tdx.px -Seam
cargo run --offline --quiet -- intervene examples/tdx.px -Seam +MinuteScope
cargo run --offline --quiet -- intervene examples/tdx.px -Direction
cargo run --offline --quiet -- intervene examples/tdx.px -Coverage
cargo test --offline --test intervene
```

| 干预 | 仍可继续 | 待复核 |
| --- | --- | --- |
| 无 | 全部 | 无 |
| 暂撤分页可靠性 | 最高价 | 笔数、总量、分方向统计 |
| 保持撤回，另给独立且同口径的分钟总量 | 最高价、总量 | 笔数、分方向统计 |
| 只撤方向 | 最高价、笔数、总量 | 分方向统计 |
| 只撤无漏页依据 | 无 | 全部 |

替代试验单独假定分钟量覆盖完整、独立取得、时段与统计口径一致，且只提供总量。没有假定同一天行情软件里显示的日 K 或分钟线天然满足这些要求。全买入仅用于构造上一张表的数值反例，不是一般用途的已知条件。

## 语言的边界

`use Volume via Ticks Coverage Seam` 给用途 Volume 声明一条可行路径。同一用途可以有多条路径，前提之间取且，路径之间取或。用途可作为另一用途的前提。要求 declare，防止拼错名字变成新条件。禁止直接 have、offer 或以普通规则定义同名用途。每个用途复用已有 PX 最小集合求解器。

减号撤销一个已有前提，将其保留为可能补回的条件，并不宣告它为假。加号只把声明过的候选暂时当作已具备。每次从原始规格重算。拒绝同次先撤后补同一条件。返回码 0 表示成功算出比较，其中可能有待复核项。

PX 不会自动推断领域规律。这里的 use 由实验者提出，数值对照可用来质疑它。例如给 High 也加上 Seam，重跑测试，PX 的推断会偏离数值对照。数值测试只检查合成情形，不能据此认证真实数据或证明研究结论有效。
