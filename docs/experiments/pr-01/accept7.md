# #7 独立验收 · 非阻塞

反例证人的名字也可能是 Text 的一部分。以下两组均合法，第一组只有 A、B，第二组只有 A、C。若能从报告认出真实反例，输出应能区分 B 与 C。

```bash
for row in '1 B 2，C=3' '1，B=2 C 3'; do
  set -- $row
  target/debug/praxis challenge <(echo 'type T g:Text y:Text') \
    <(printf 'anchor A:T\ngiven g\nask y\nprobe\n') \
    <(printf 'let A = T g=x y=%s\nlet %s = T g=x y=%s\n' "$1" "$2" "$3")
  echo $?
done
```

实测两轮输出及退出码完全相同。

```
固定 g=x，匹配 2 项（含参照 A）。只检查给定记录。
y	反例	A=1，B=2，C=3
  所列单项观测均不足
2
```

src/challenge.rs 直接拼接值和中文逗号。影响含分隔符的反例和撤回报告的可读性，建议给 Text 加引号并转义。判断与退出码正确，无须阻止合并。

另测两前提、两答案、两个探针和子类型，三条匹配记录中只有两条非参照记录的 p 相同而答案不同，成功排除 p、仅推荐 q。第四条记录只差一个前提，正确触发另一答案的撤回提示，未干扰 q。将 q 移入 given 后仅剩参照，退出 0，撤回提示保留。未验证现实观测的独立性或大规模性能。
