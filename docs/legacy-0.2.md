# Praxis 0.2
在仓库根目录执行 python demo.py（Python 3.10+、Node 24，无需安装包）。单独运行下游只需 Python。

    python kernel.py out --use consume --take proof/Predictions.v1.json --require Questions.v1
    python -m unittest -v

demo.py 在新目录复建，结果写入 proof/report.json。store 按内容摘要存储，proof 是可重新生成的导出目录。该演示没有访问网络的需要。PATH 清空仅模拟工具缺席，不是进程安全隔离。只加载可信脚本。

增加一个工具只需在新目录写 tools.px 和相应的脚本。例如

    MyOutput.v1 <- Predictions.v1 by my_tool.py

脚本从标准输入读以输入类型为键的 JSON 对象，向标准输出写一个非空 JSON 对象。命令追加 --use 新目录，解释器运行所有可达工具。--require 只检查结果是否存在。每个作用域每种类型只有一个生产者，类型名只用于匹配，具体语义需工具校验。现有样本的题目数小，枚举算法不适合大量假设。

inputs/replay.json 为 Grasp #323 的离线回放，含模拟反例。timing.py 只读取唯一的历史记录。若在可信 Grasp 版本 27199c1bfedc47e4d38d4adae1f2046dc6b8a89c 根目录运行 node /path/to/Praxis/produce/replay.mjs 可重建该输入。历史记录来自已有日志，未重新运行原门禁。
inspect 读取本次导出的已声明依赖，计算撤掉指定工具后的交接边界。只考虑现有生产者和完整对象，不优化字节数。摘要检查内部一致性，不认证来源，也不证明运行时没有未声明依赖。
