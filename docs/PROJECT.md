# 用 PX 接手 Praxis 的工程实现

假设你要改推导检查器，想知道它能否直接调用计时程序。先在仓库根目录运行下面的命令。只需要 Rust 和 Cargo。

```sh
cargo run --quiet --offline -- project contract src/proof.rs
```

返回的文件归属是 proof，允许依赖 language，禁止直接依赖 timing。原因见 proof_before_execution，工具本次运行成功无法补齐推导缺失的前提。查 tests/grasp.rs 也能反向找到这份契约。输出按所属组件展开，包含该组件其他操作和验证位置。

## 一份规格，多个入口

以下命令都接在 `cargo run --quiet --offline --` 后。工程命令只在原生 CLI 提供，网页仍用于原来的推导与计时实验。

| 命令 | 看什么 |
| --- | --- |
| project map | 从组件看允许依赖 |
| project graph | 导出 Mermaid 图，虚线标禁止依赖 |
| project contract src/proof.rs | 从实现或验证文件看职责、决策和关联操作 |
| project inspect proof.check | 从操作查声明的调用方、要求和验证位置 |
| project inspect proof_before_execution | 查设计选择、理由与对应需求 |
| project audit | 比较已有文件基线，标出待复核文件和直接关联操作 |
| project snapshot | 仅向标准输出写当前指纹，不自动接受改动 |
| project export-ael | 生成可选的 AEL 投影，查看 [AEL 对照实验](AEL.md) |

## 改一处，观察什么会失效

在副本里给 src/proof.rs 增加一行注释，再运行 project audit。退出码 2，输出应包含 src/proof.rs 和 proof.check。撤销该注释后退出码回到 0。删除实现文件或破坏声明时退出码为 1。用 git diff 查看真实差异。是否接受新基线要结合改动和实际测试判断。

再试一遍，在 [project.px](../project.px) 末尾写入 `calls proof.check timing.ask`。即使函数都存在，这条跨组件调用也没有获得允许。查询阶段就会拒绝。这个实验检查声明之间的冲突。若只改 Rust，PX 报文件变化，AEL 能进一步识别受支持的导入与签名变化。

## 声明格式

每行一个声明，井号开头为整行注释。竖线分隔标题、说明及理由。先声明主体再为它加关系。名称用英文字母起始，可带数字和下划线。路径相对当前项目根，使用正斜杠和精确文件名，不支持通配符。验证位置可写成 文件#符号。

```text
component engine | 推导引擎 | 核对提交的证明
owns engine src/lib.rs
requirement trace | 可追溯 | 给出使用的假设
decision explicit trace engine | 保留条件 | 列出假设 | 供接手者重新核查
operation engine.check src/lib.rs check | 核对 | 展开依赖
satisfies engine.check trace
post engine.check | 只报告声明内的结论
verify engine.check tests/check.rs
```

多组件使用 uses、forbid 和 calls，见项目本身。PX 会拒绝重复归属、悬空引用、冲突依赖以及缺验证位置的操作。声明没有授予任何运行权限，verify 不执行外部命令，登记操作也不会给推导增加 have 条件。

## 基线与边界

- project.lock 覆盖 project.px、owns 的文件和 verify 的文件，按完整字节计算 FNV-1a 64 位指纹。仅用于提示变化，没有防篡改或签名能力。未登记的新文件不会自动发现。PX 不解析 Rust AST，不检查符号是否真实存在，不断言测试通过。
- 只有审阅变动并运行相关测试后才更新基线。将 project snapshot 的输出先写入临时文件，确认成功后再替换 project.lock，检查 Git 差异。Windows PowerShell 旧版重定向可能改变编码，文件需 UTF-8 无 BOM 和 LF。
- 工程关系只手写在 project.px。若变更关系，还要重新生成 .ael/system.k 并审阅，AEL 0.2 不索引 HTML，导出时仅省去 HTML 文件归属。AEL 的锁由 AEL 独立生成。未安装 AEL 仍可执行 PX。verify.sh 核对已存在的投影，verify-ael.sh 在独立副本额外运行 AEL。
