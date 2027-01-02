# Praxis（`PX 0.5`）TCB 与工具链静态递归审计台账（Recursion Audit）

> 对标 AnTT `recursion-audit`（静态调用图与栈深度上限门禁）：由 `./devloop.sh` Gate 5 强制核对 `crates/praxis-kernel/src/`、`crates/praxis-core/src/` 与 `crates/praxis-tools/src/` 中的每一处直接自递归调用。**严禁在主核验链、图遍历、解析器、突变引擎或参考复核器中引入无界递归**（新增任何未登记递归直接阻断 CI）。

---

## 1. 零递归核心模块清单（100% 迭代实现，O(1) 调用栈深度）

以下 TCB 与纯分析工具模块经静态扫描确认**不存在任何直接或间接递归**，可安全处理 2,000+ 节点深链/深环与畸形模糊输入：

- `crates/praxis-kernel/src/gate.rs`（`depends` 环路检测采用显式堆栈迭代 3 色 DFS + BFS 污点隔离）
- `crates/praxis-kernel/src/praxis.rs`（P1–P6 / I1–I22 主验证引擎）
- `crates/praxis-kernel/src/history.rs`（事件时间线与撤回解析）
- `crates/praxis-kernel/src/obs.rs`（`.obs.jsonl` 哈希链编解码与验证）
- `crates/praxis-kernel/src/parser.rs`（`.px` 词法与语句解析）
- `crates/praxis-kernel/src/pin.rs`（规格锁与 Git 信任锚摘要计算）
- `crates/praxis-kernel/src/module.rs`（多文件 `.praxis/` 模块 `import` 迭代 3 色 DFS 链接与合并）
- `crates/praxis-kernel/src/trust.rs`（单点 `TrustedAdmission` 与 `EvidenceCalibration` 账本）
- `crates/praxis-kernel/src/guards.rs`（Unicode 欺骗/空转命令/路径规则匹配零递归防线）
- `crates/praxis-kernel/src/anchor_core.rs`（细粒度代码锚点与范围哈希计算核心）
- `crates/praxis-core/src/ref_oracle.rs`（独立净室参考复核器：Kahn 拓扑剥离 + 不动点污点闭包）
- `crates/praxis-core/src/main.rs`（极小独立复核器 CLI）
- `crates/praxis-tools/src/mutate.rs`（5 算子词法屏蔽与荒芜节点过滤）
- `crates/praxis-tools/src/render.rs`（面向人交还文本渲染与 `The Net` 往返解析）
- `crates/praxis-tools/src/diff.rs`（语义精化演进比对）
- `crates/praxis-tools/src/vet.rs`（源码边界、导入图 BFS 闭包与 `forbids` 静态审查）
- `crates/praxis-tools/src/sarif.rs`（SARIF 2.1.0 零依赖序列化）
- `crates/praxis-tools/src/anchor.rs`（锚点签名兼容分级与候选符号扫描）
- `crates/praxis-tools/src/explain.rs`（离线因果 HTML 解释报告生成）
- `crates/praxis-tools/src/review.rs`（面向人决策审查清单与合并）
- `crates/praxis-tools/src/onboard.rs`（自动代码仓探测与脚手架生成）
- `crates/praxis-tools/src/sync.rs`（规格锁守卫下声明同步）

---

## 2. 已登记的严格有界组合搜索递归清单（共 5 处）

| 位置与函数名 | 递归调用行 | 严格深度上界证明 | 越界保护机制 |
|---|---|---|---|
| `crates/praxis-kernel/src/eval.rs:531` (`search_muses_of_size`) | `568` | 深度 `<= target_size <= |active_events|`，单调递增 `start_idx` | 迭代加深 + `MAX_MUS_COUNT` 截断上限 |
| `crates/praxis-kernel/src/eval.rs:624` (`hs_dfs`) | `663` | 深度 `<= |muses| <= MAX_MUS_COUNT`（每次覆盖下一未命中 MUS） | `max_sets` 与 `truncated` 显式封顶 |
| `crates/praxis-kernel/src/inquire.rs:333` (`solve_exact`) | `364` | 严格限制于位掩码精确求解分支，深度 `<= |worlds| <= 14` | 超过 14 世界自动切换 `solve_ec2` |
| `crates/praxis-kernel/src/inquire.rs:408` (`solve_ec2`) | `457` | 每步仅向严格真子集 `sub.len() < worlds.len()` 递归 | 无区分探针时立即终止返回不可区分叶节点 |
| `crates/praxis-kernel/src/inquire.rs:675` (`batch_bnb`) | `724`, `740` | 深度 `<= |probes|`（每个探针二元分支选/不选） | 下界剪枝 + 预算上限 |

---

## 3. 审计规则

1. `./devloop.sh` Gate 5 扫描 `crates/praxis-kernel/src/**/*.rs`、`crates/praxis-core/src/**/*.rs` 与 `crates/praxis-tools/src/**/*.rs` 的所有直接自递归函数，并与本文件第 2 节登记表做集合精确匹配（未登记项或陈旧行号均直接失败）。
2. 如因业务重构修改了上述 5 个函数的定义行号，须同步核验深度上界并更新本台账。
