# 仅调试态检查登记表（`DEBUG_ONLY_CHECKS.md`）

> 对标 AnTT `devloop.sh` 的 `debug-only-places` 纪律：任何安全、健全性或防篡改检查都**严禁**写进 `debug_assert!` 或 `#[cfg(debug_assertions)]`（否则在 `--release` 编译下会被静默剥离）。  
> `./devloop.sh` 门禁 3 会静态扫描全仓 `crates/` 与 `src/` 中的每一处 `debug_assert*` 与 `cfg(debug_assertions)`，**凡未在此表精确登记的条目一律直接构建失败**。

## 当前已登记条目（共 1 处）

| 路径与行号 | 宏 / 属性 | 作用说明 | 为何不是安全/健全性门禁 |
|---|---|---|---|
| `crates/praxis-kernel/src/eval.rs:49` | `debug_assert_eq!(self.len, other.len);` | `BitSet::intersect` 内部断言两个同源世界位图长度相等 | 仅检验内部构造不变量；所有 `BitSet` 均由同一个 `Program.worlds.len()` 分配，且紧随其后的 `.zip()` 在 release 下亦不会越界或静默误判 |

## 变更规则

1. **禁止新增**任何与以下逻辑相关的 `debug_assert*` 或 `cfg(debug_assertions)`：哈希链校验、pin 比对、模态格、`seen_green`、Lean `sorry` 扫描、BFS 污点隔离、`vague` 阻断、`The Net` 回读或 `TrustedAdmission` 记账——这些必须使用无条件运行时逻辑并保持 `[profile.release] overflow-checks = true`。
2. 如确需为纯内部数据结构不变量新增 `debug_assert!`，必须同步更新本表并经 `./devloop.sh` 门禁 3 通过。
