# #6 独立验收

当审核者始终握有独立凭证 D，另一条路径出现 A/B 冲突，能否继续 G？挑战在于备用路径有十个可分别替代的前提。以下为本构造触发问题的最小规模，9 组通过。

```bash
{
  printf '%s\n' 'declare A B D G' 'have A' 'have D' 'offer B' 'forbid A B' 'use G via D'
  for i in {1..10}; do
    printf '%s\n' "declare X$i Y$i Z$i" "offer Y$i" "offer Z$i" "X$i <- A" "X$i <- Y$i" "X$i <- Z$i"
  done
  echo "use G via $(printf 'X%s ' {1..10})"
} > challenge.px
target/debug/praxis intervene challenge.px -D then +D then +B
```

预期三轮均为「可继续」。前两轮 A 支持全部 Xi，末轮 A 与 B 暂搁，D 已恢复。实际退出 1，标准输出为空，错误「最小集合搜索超出预算，请用 check 核对指定推导」。仅运行前两轮成功。直接 +B then -B 也失败。建议的 check 不能读取该规格，执行 target/debug/praxis check challenge.px /dev/null 报第 5 行无法解析。

src/usage.rs 的 evaluate 先调用 alternatives 全量枚举，src/labels.rs 仍对已有独立支持的目标展开 2^10 种补充组合。后轮报错使先前结果一起丢失。建议先做无补充可达性检查，已可用的用途跳过枚举。

不阻止合并。触发的是原有预算保护，未错误放行冲突路径。影响有多组可替代输入的规格，建议作为可靠性问题跟进。仅本地 CLI 实测，未检查网页。
