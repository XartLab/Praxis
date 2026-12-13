# PX 和 AEL 分别检查什么

你接手一份交接推导，想知道它缺什么条件。直接用 PX。你准备修改检查器，想知道哪些边界和测试受影响。可以用 AEL。

## 先试 PX

在仓库根目录运行，普通 Windows 终端也可以用这条 Cargo 命令。

```sh
cargo run --offline --quiet -- check examples/handoff.px examples/rebuild.proof.px
```

交接者假定能补齐 Timing 和 Generator，接手者已有 Ask。把推导另存一份，删掉首行再检查，PX 会指出缺少 Timing。AEL 没有解释这份推导的规则。

## 再试 AEL

可选。接入使用 Linux x64 和 AEL 0.2.0 验证。Windows 用户可以在 WSL 的 Linux 环境试验，日常用 PX 和离线网页都不需要 WSL、AEL 或 npm。以下命令适用于有 npm 的 Linux 环境，首次取包需要联网。

```sh
npm exec --yes --package=@0xff-ai/ael@0.2.0 -- ael map
npm exec --yes --package=@0xff-ai/ael@0.2.0 -- ael contract src/proof.rs
npm exec --yes --package=@0xff-ai/ael@0.2.0 -- ael check --strict --depth
```

这里的 --yes 只用于 npm 下载工具。项目没有安装 Git 钩子或修改 Cargo 构建。已安装对应版本时直接使用 ael 命令。首次检查会生成本地忽略的 .ael/.gen/。

[原生 PX 规格](../project.px) 生成[可选投影](../.ael/system.k)，涵盖规格与候选搜索、推导检查、计时实验、离线试验台和工程规格。锁定八个操作的签名和十一个验证位置。AEL 检查绑定是否还在、签名或测试有没有变化，执行测试仍由 Cargo 和 Node 负责。

实际修改 src/proof.rs 时，先看 contract 报出的禁止依赖和测试。静态检查可以从 main.rs 引入 Case 和 Set，不能直接引入计时实验。main.rs 也负责 CLI 分派，所以这条直接依赖限制不能证明所有间接调用都安全。修改函数体但不改变签名或依赖也可能通过检查。若有意改变承诺，先审查设计和测试，再单独审查 ael lock 的差异。

## 用四个反例核查分工

在根目录运行，需 Git、Rust、Cargo 和 POSIX shell。脚本导出当前暂存树到临时目录，实验结束后删除副本，不修改真实源码。若入口更名，需同时审查脚本中的改动位置。

```sh
npm exec --yes --package=@0xff-ai/ael@0.2.0 -- sh verify-ael.sh
```

| 在副本里改什么 | 预期观察 |
| --- | --- |
| 推导删掉 assume Timing | AEL 通过，PX check 报缺少 Timing |
| 改变 proof::check 可见性 | AEL 报 drift/signature-changed |
| 从推导检查器调用计时投票，丢弃结果 | 当前 Rust 测试仍通过，AEL 报 arch/forbidden-dep |
| 改动已绑定测试的函数体 | AEL 报 drift/verifier-modified |

这四个反例只验证检查边界。它们没有证明人的验收已经发生，也没有修复计时实验中改前读数达到 54546 毫秒时无法完全区分候选的问题。若去掉 .ael/，PX 的语义和已有实验不变，PX 仍能报告登记文件的变化，失去的是 AEL 的 AST 和验证位置等细粒度诊断。
