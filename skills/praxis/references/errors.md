# Praxis（PX 0.5）错误码与退出码精确排查表

本表覆盖 `crates/praxis-kernel`、`crates/praxis-core` 与 `praxis` CLI 全部确定性错误码，与源码逐项对应。

## 退出码契约

| 退出码 | 触发场景 | 处理原则 |
|---|---|---|
| `0` | 解析与所有内核硬约束通过（注意：`clean=false` 时仍存在 `TrustedAdmission`） | 核对 `.verdict.axioms` 中的 `clean`、`git_base_status` 与 `†` 条目后再交付 |
| `1` | 解析错误、内核硬违规（下列 `E_*`）、`--strict-jargon` 泄漏、`The Net` 失配、`diff --fail-on` 触发、I/O 错误 | 按下表逐项修复真实问题；禁止放宽要求掩盖 |
| `3` | **篡改拦截**：`.pins` 漂移、`--git-base <rev>` 只读 Git 基线规格漂移（即使删 `.pins` 重 pin 仍拦截）、或 `.obs.jsonl` SHA-256 哈希链/序列号损坏 | **必须停手上报委托人**；禁止私自 `--allow-spec-edit` 或覆盖 `.pins` |

## 全量 `E_*` 内核硬违规与校验码

| 错误码 | 来源模块 | 精确根因 | 正确修复方式 |
|---|---|---|---|
| `E_NO_RELATION` | `praxis` | 存在 `subject` 或 `claim` 但文件中未声明任何 `relation`（违背 P1 先立命题后绑工具） | 先声明 `tobe` 与 `relation`（带 `cancel`）再绑定 `subject` |
| `E_UNKNOWN_TOBE` | `praxis` | `relation` / `ask` / `tobe changed` 引用了未声明的 `tobe` ID | 补齐 `tobe` 声明或修正 ID 拼写 |
| `E_UNKNOWN_RELATION` | `praxis` | `claim` / `broke` / `ask` 引用了未声明的 `relation` ID | 补齐 `relation` 或修正引用 ID |
| `E_UNKNOWN_SITUATION` | `praxis` | `claim` 的 `situation=` 引用了未声明的 `situation` ID | 先声明对应 `situation` 或修正 ID |
| `E_UNKNOWN_SUBJECT` | `praxis` | `claim` 的 `subject=` 引用了未声明的 `subject` ID | 先声明对应 `subject` 或修正 ID |
| `E_UNKNOWN_USE` | `praxis` | `claim` 或 `relation` 的 `use=` 引用了未声明的有限世界 `use` | 先声明对应 `world` 与 `use` 或修正名称 |
| `E_UNKNOWN_ASK` | `praxis` | `decide` 引用了未声明的 `ask` ID | 确认 `ask` ID 一致 |
| `E_UNKNOWN_DEPENDENCY` | `gate` | `relation.depends=[...]` 引用了不存在的上游关系 ID | 改为已声明的上游 `relation` ID |
| `E_DEPENDENCY_CYCLE` | `gate` | `relation.depends` 出现自环或闭环（`A -> B -> A`；迭代堆栈 DFS 检出，深层图无栈溢出） | 拆解循环依赖为无环 DAG |
| `E_SORRY_VERDICT_MISMATCH` | `praxis` | `modality=sorry` 却未搭配 `verdict=sorry`（或相反） | 诚实留白统一写成 `modality=sorry, verdict=sorry` |
| `E_SORRY_MODALITY_MISMATCH` | `praxis` | `verdict=sorry` 却声明了非 `sorry` 模态（如 `cases`/`general`） | 改用 `modality=sorry` 或补齐真实证据后去掉 `verdict=sorry` |
| `E_UNREADABLE_AS_HOLD` | `praxis` | 把 `outcome=unreadable`（如命令 127/坏环境）冒充为 `verdict=hold` | 修复执行环境重测，不可将不可读结果算作保住 |
| `E_UNBOUND_CLAIM` | `praxis` | 非 `sorry` 的 `claim` 既未绑定 `subject` 也未绑定 `use` | 绑定真实 `subject` 或有限世界 `use`，或改标 `modality=sorry` |
| `E_EMPTY_FAMILY` | `praxis` | 绑定的 `situation` 情形族 `family` 计数为 0（空情形族真空为真） | 补齐非空测试情形族，或降为具体 `cases` |
| `E_MISSING_OUTCOME` | `praxis` | 绑定了 `subject` 的 `claim` 缺少 `outcome=green\|red\|unreadable` | 补齐真实观测结果 `outcome` |
| `E_EMPTY_CHECK` | `praxis` | `subject.run` 为空或为无意义空命令（`true`、`:`、`exit 0`、`echo ok` 等） | 替换为真正能区分好坏的实质校验命令 |
| `E_EMPTY_ARTIFACT` | `praxis` | `subject.artifact` 指向的文件不存在或为空文件 | 提供真实的非空产物路径（如 `.lean` 证明文件或脚本） |
| `E_INVALID_SCOPE` | `praxis` | `subject.scope=[...]` 含空串、绝对路径、越界 `..`、目录遍历错误、或匹配 0 个真实文件 | 改为仓内相对路径或受限 glob（`*`/`**`/`?`），确保匹配 ≥1 个真实文件 |
| `E_LEAN_SORRY` | `praxis` | `kind=proof` 绑定的 `.lean` 产物源码中含未注释的 `sorry` | 补完形式证明消除 `sorry`，或将该声明诚实标为 `modality=sorry` |
| `E_MODALITY_OVERCLAIM` | `praxis` | `claim.modality` 超出对应 `subject.kind` 或 `use` 允许的合法上限 | 按模态格下调 `modality`（`cases->cases`、`property/static/replay->general`、`proof->necessary`、`use->model`） |
| `E_UNVERIFIED_CLAIM_LOG` | `praxis` | `--require-obs-log` 下支持性 `claim` 缺少匹配的 `.obs.jsonl` 记录，或 `obs_hash` 前缀少于 8 位/查无此条/主体或结果不符 | 运行 `praxis observe` 产生真实日志记录并绑定其 12 位 `record_hash` |
| `E_STALE_OBSERVATION` | `praxis` | 日志记录中的 `command_sha256`、`artifact_sha256` 或 `scope_sha256` 与当前命令、产物或 `scope` 源码集合不一致（并触发下游 BFS 隔离） | 对改动后的命令/产物/源码集合重新运行 `praxis observe` 并更新 `obs_hash` |
| `E_NO_SEEN_RED` | `praxis` | `--require-seen-red` 下可执行绿灯声明缺少 `seen_red`，或 `seen_red` 格式无效/查无此条/指向非 `red` 记录/与当前 `scope` 或 `probe_fail` 脱节 | 声明 `probe_fail`（或传 `--fail-cmd`）运行 `praxis observe --witness-fail` 产出真实 `red` 记录并绑定其 12 位哈希 |
| `E_NO_SEEN_GREEN` | `praxis` | 用 `outcome=red` 宣称拦截生效，却缺乏同一 `rev` 下正常基线的 `green` 记录（防坏环境假红） | 在同一 `rev` 下先跑正常基线记录 `green`，再跑故障/拦截情形 |
| `E_CIRCULAR_ONLY` | `praxis` | `use` 仅靠循环派生（假设某候选世界算出的证据）收敛，独立证据不足 | 补充独立观测 `observe`（非 `derived_from` 自身假定） |
| `E_USE_NOT_READY` | `praxis` | `claim` 依赖 `use` 宣称保住，但该 `use` 仍处于 `Breakdown` 分叉或 `Conflict` 冲突 | 用 `praxis inquire` 补做区分观测或由人裁决冲突 |
| `E_USE_UNSUPPORTED` | `praxis` | `use` 缺少必需前置条件（`Unsupported`） | 补齐缺失的前置观测或条件 |
| `E_HANDBACK_NET_MISMATCH` | `render` | `The Net` 结构级回读发现：开头 `M/N` 汇总数与内核不符、分区条数或归属错位（非 `Held` 混入已保住区）、漏列未保住关系或未决 `ask`、出现越权完成短语、或泄漏中/英黑话及 5 类形态代码标识（`--flag`、`E_*`、`::`/源码路径、`snake_case`、`camelCase`/`PascalCase`） | 修正渲染漏项、删去越权措辞、将工程黑话与代码标识符改写为活动语言（或在确属业务词汇时显式 `allow`） |
