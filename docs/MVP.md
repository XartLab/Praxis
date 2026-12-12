# PX 本地试验台 · 0.3 预览

双击 Praxis.html，用 Edge 或 Chrome 在本地打开。不会上传内容，无需运行命令行。关闭或刷新页面前导出要保留的草稿。运行器只接入内置的计时示例。

## 两分钟体验

1. 点第二条路径。没有现成的预测表，可以拿计时数据和生成工具现场重建。点“删掉首行”，再点“检查推导”。此时缺的是生成工具。再选这条路径可以恢复推导。
2. 点“拿走 Ask”。没有生成问题的工具，两种交接方法都失效。点“还原示例”恢复。可自行改写左侧规则，点击“查找方案”，页面会为每组条件生成一份可检查的推导。重算或切换路径会替换右侧草稿。
3. 进入“运行与对照”，点“改后调到 25 秒”。保持 25 秒，把当前判据切到最多 60 秒。观察 B 与 C 的判定和复用条件。切换到秒工具会重置为同一组基准输入。两个故障选项分别展示单位冲突和换算错误。

第一页面向自定义规格，第二页使用固定的交接案例。第一页面板限制输入长度和搜索量，最多展示 24 条路径，保留推导检查功能。相同条件有多条证明时仅生成一份。只检查明示的规则。不能据此证明现实中真的取得了这些条件。

## Windows x64 命令行

发行包中的 cli 目录包含可选的未签名 Windows x64 命令行程序。在该目录打开 PowerShell。不要双击命令行程序，双击启动请用上层的网页。

    .\praxis.exe examples/handoff.px
    .\praxis.exe check examples/handoff.px examples/rebuild.proof.px
    .\praxis.exe run examples/handoff.px examples/rebuild.proof.px examples/units/s.px examples/units/timing.s --against proof/rust.jsonl

## 从源码生成离线页

在仓库根目录使用当前稳定版 Rust、rustup 和 Node 24。Node 只用于打包和测试，浏览器运行时不需要安装。

    rustup target add wasm32-unknown-unknown
    node web/build.mjs
    node web/test.mjs
    cargo test --offline

生成文件位于 target/Praxis.html。页面内嵌 Rust 生成的 WebAssembly，调用现有的解析、最小集合搜索、推导检查和运行函数。没有动态执行用户脚本的接口。生成器与检查器共享规格解析，程序没有形式化证明自身无误。
