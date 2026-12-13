# 接手 Praxis

目标是让同一个人花同样的精力，完成更大规模的创造。当前只检验一件事，原作者离开后，别人能否拿已有成果继续工作。

讨论把握、交还、工作台或 Agent 接手前，先读[那次重复走过的弯路](docs/GRASP.md)。先说出人在什么处境下要继续哪项活动，以及什么观察会推翻你的建议。不要把阅读量、复述能力或界面完整度当成人已把握的证据。若处境变了，明确指出变化，允许重试旧方案。

1. 先读 [首页](README.md)，自己预测删除 `have Ask` 的结果。方向和判断边界见 [设计思想](docs/WHY.md)。
2. 打开 [交接样例](examples/handoff.px) 和 [Rust 实现](src/main.rs)。运行 `cargo test --offline` 和 `cargo run --offline --quiet -- examples/handoff.px`。若结果和首页不同，先记录差异。
3. 新实现用 Rust。实践关系写在 .px 里。不要用 Python 实现新功能。0.2 的 by 语法、脚本和旧样本仅供追溯，0.3 的静态检查器拒绝 by，不运行任意命令。
4. [第二条路径的实测与局限](docs/HANDOFF.md) 已记录。运行 `cargo test --offline --test handoff` 检查干净目录复建及反例。不要把对照文件作为生成输入。
5. 提交新方案时，把推导写到单独的 .proof.px，使用 `cargo run --offline -- check examples/handoff.px examples/rebuild.proof.px` 的形式对照原规格核验。若原规格确实有误，单独说明修改理由。核验通过不表示实际工具已运行。

## 下一次可独立验证的工作

换工具的第一轮实验已完成，见[第一课](docs/LESSON-01.md)。目前 run 使用内置工具，rebuild 保留用于对照。下一轮考察数据来源及单位能否独立核对，先构造声明一致但来源误标的反例。真实输入单位未知时应保留未知。不要把样例专用逻辑写进可达性算法。

接手测试应换一个此前没有参与的人或 Agent，另给一组计时，记录准备、补充解释和返工时间。新结果必须单独保存，保留原始对照。若用户指定了别的目标，以最新目标为准。

## 交还给人时

用一个人可以手算的例子说明新获得的能力。说清删掉哪个输入会失去什么、实际跑了什么、什么仍未验证。能力变化时同步更新首页的现状，设计取舍变化时再改 WHY。若只改了语法而没有扩大能力，照实说明。

提交前运行 `sh verify.sh`，从 Git 暂存树导出干净目录验收。确认输出树哈希与提交树一致。用 `cargo run --offline -- judge examples/judge.px` 分开核查换读数和换判据。

## 工程检查

优先运行 `cargo run --offline --quiet -- project contract <文件>`。工程关系以 project.px 为准，不要手工维护第二份 .ael/system.k。基线和投影更新见 [工程说明](docs/PROJECT.md)，先检查差异再接受。

### 可选的 AEL 对照

修改 PX 实现时，若本机有 AEL 0.2.0，先用 `ael contract <文件>` 查看直接依赖限制和验证位置，改后用 `ael check --strict --depth`。没有 AEL 时可直接阅读 .ael/system.k 并继续 PX 工作。保持 PX 运行路径独立。不要为消除诊断而自动刷新锁文件。可用 `sh verify-ael.sh` 在临时副本中重跑[四个反例](docs/AEL.md)。
