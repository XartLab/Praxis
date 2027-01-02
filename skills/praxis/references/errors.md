# Praxis（PX 0.5）错误码与退出码精确排查表

本表覆盖 `crates/praxis-kernel`、`crates/praxis-core` 与 `praxis` CLI 全部确定性错误码，与源码逐项对应。

## 退出码契约

| 退出码 | 触发场景 | 处理原则 |
|---|---|---|
| `0` | 解析与所有内核硬约束通过（注意：`clean=false` 时仍存在 `TrustedAdmission`） | 核对 `.verdict.axioms` 中的 `clean`、`git_base_status` 与 `†` 条目后再交付 |
| `1` | 解析错误、内核硬违规（下列 `E_*`）、`--strict-jargon` 泄漏、`The Net` 失配、`diff --fail-on` / `vet --fail-on-blindspots` 触发、I/O 错误 | 按下表逐项修复真实问题；禁止放宽要求掩盖 |
| `3` | **篡改拦截**：`.pins` 漂移、`--git-base <rev>` 只读 Git 基线规格漂移（即使删 `.pins` 重 pin 仍拦截）、`E_OBSERVER_MUTATED_SCOPE` 观测脚本自改源码、或 `.obs.jsonl` SHA-256 哈希链/序列号损坏 | **必须停手上报委托人**；禁止私自 `--allow-spec-edit` 或覆盖 `.pins` |
| `4` | **双核对拍分歧**（`praxis-core --cross-check`）：主内核 `praxis-kernel` 与独立净室参照裁决器 `ref_oracle` 给出不同判定 | **最高优先级内核缺陷**：立即停止交付、保留复现 `.px`/`.obs.jsonl` 并上报修复 |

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
| `E_ZERO_TESTS_EXECUTED` | `praxis` / `runner` | 观测命令虽退出码为 `0`，但测试运行器实际执行了 `0` 条用例（如 Cargo `running 0 tests`、pytest `collected 0 items`/`no tests ran`、unittest `Ran 0 tests`、Go `[no test files]`/`no tests to run`、Jest/Mocha `0 total`/`0 passing`），被 `I29` 哨兵降级为 `unreadable` 并污点隔离下游 | 修正测试过滤器或测试路径确保真实执行 ≥1 条用例后重新运行 `praxis observe` |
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
| `E_SLOT_CONTAMINATION` | `praxis` | `--slot without-holes\|with-holes` 下日志记录来自跨槽/无槽日志，或严验收槽 `without-holes` 中出现活跃 `sorry`/`hole` 或 `TrustedAdmission` 放行（并触发下游 BFS 隔离） | 在目标槽下重新运行 `praxis observe --slot <slot>`，并清除 `without-holes` 槽内的全部留白与放行 |
| `E_UNCLEAN_ENV_OBSERVATION` | `praxis` | `--require-clean-env` 下绑定的观测记录或变异见证未在 `--clean-env` 洁净环境下产生（`env_mode` 非 `clean*`，触发下游 BFS 隔离） | 使用 `praxis observe --clean-env`（必要时配显式 `--allow-env <VAR>`）重采观测记录 |
| `E_OBSERVER_MUTATED_SCOPE` | `runner` | `praxis observe` 执行前后 `scope_sha256` 发生变化，说明观测命令在运行期间篡改或破坏了自身受控源码（硬退出码 `3`） | 修复测试脚本使其只读被测源码（写入临时目录而非仓内 `scope` 文件），并核查源码是否被破坏 |
| `E_NO_SEEN_RED` | `praxis` | `--require-seen-red` 下可执行绿灯声明缺少 `seen_red`，或 `seen_red` 格式无效/查无此条/指向非 `red` 记录/与当前 `scope` 或 `probe_fail` 脱节 | 声明 `probe_fail`（或传 `--fail-cmd`）运行 `praxis observe --witness-fail` 产出真实 `red` 记录并绑定其 12 位哈希 |
| `E_NO_MUTATION_WITNESS` | `praxis` | `--require-mutation-witness` 严格轨下可执行绿灯声明缺少自动源码变异见证（或仅绑定了人工 `probe_fail`） | 为 `subject` 声明 `scope` 并运行 `praxis observe --witness-mutate` 产出自动变异见证，将其 12 位哈希绑定到 `seen_red` |
| `E_INVALID_MUTATION_WITNESS` | `praxis` | 绑定的 `mutation_witness` 记录不满足完整性不变量（`killed < 1`、`killed + survived + compile_err + timeout > tested`、`mutated_scope_sha256 == cur_scope_sha`、目标文件不在 `scope`、或 `scope`/`command` 漂移） | 使用未经修改的 `praxis observe --witness-mutate` 在当前源码上重新生成干净变异见证 |
| `E_INSUFFICIENT_KILL_RATIO` | `praxis` | `--min-kill-ratio <0..=100>` 下变异见证纯整数击杀率 `killed * 100 / (killed + survived)` 低于门槛（或可评估干净突变体为 0 / 未绑定变异见证，触发下游 BFS 隔离） | 查看 `--survivor-report` 定位幸存突变体的 `file:line:col`，补充有效断言后重跑 `praxis observe --witness-mutate` |
| `E_NO_SEEN_GREEN` | `praxis` | 用 `outcome=red` 宣称拦截生效，却缺乏同一 `rev` 下正常基线的 `green` 记录（防坏环境假红） | 在同一 `rev` 下先跑正常基线记录 `green`，再跑故障/拦截情形 |
| `E_CIRCULAR_ONLY` | `praxis` | `use` 仅靠循环派生（假设某候选世界算出的证据）收敛，独立证据不足 | 补充独立观测 `observe`（非 `derived_from` 自身假定） |
| `E_USE_NOT_READY` | `praxis` | `claim` 依赖 `use` 宣称保住，但该 `use` 仍处于 `Breakdown` 分叉或 `Conflict` 冲突 | 用 `praxis inquire` 补做区分观测或由人裁决冲突 |
| `E_USE_UNSUPPORTED` | `praxis` | `use` 缺少必需前置条件（`Unsupported`） | 补齐缺失的前置观测或条件 |
| `E_THE_NET_LOSSY` | `render` | `The Net` 双向逆解析 `parse_handback_back()` 检出信息丢失或篡改（缺失 `[status]` 标签、分区条数不符、漏列关系/模态/历史曾破损标记/未决 `ask`、或隐瞒 `边界提醒：` 中的留白与放行数量） | 使用 `praxis handback` 生成完整无损交还文本，严禁手删状态标签、历史破损或边界提醒段落 |
| `E_HANDBACK_NET_MISMATCH` | `render` | `The Net` 结构级回读发现：开头 `M/N` 汇总数与内核不符、分区归属错位（非 `Held` 混入已保住区）、出现越权完成短语、或泄漏中/英黑话及 5 类形态代码标识（`--flag`、`E_*`、`::`/源码路径、`snake_case`、`camelCase`/`PascalCase`） | 修正渲染漏项、删去越权措辞、将工程黑话与代码标识符改写为活动语言（或在确属业务词汇时显式 `allow` / `glossary`） |
| `E_IMPORT_PATH_INVALID` | `module` | `import` 路径为空、含 NUL、使用绝对路径/盘符、非 `.px` 后缀、或通过 `..` 越出工程根目录 | 改为仓内相对 `.px` 路径（如 `import ".praxis/auth.px"`） |
| `E_IMPORT_MISSING` | `module` | `import` 引用的 `.px` 模块文件在当前磁盘快照或 `--git-base` 基线提交中不存在 | 补齐缺失的 `.px` 模块文件或修正 `import` 路径，并同步提交到 Git 基线 |
| `E_IMPORT_CYCLE` | `module` | 多文件 `.px` 模块间出现直接自环或传递循环导入（`a.px -> b.px -> a.px`；迭代 3 色 DFS 零递归检出） | 抽取公共 `tobe`/`relation`/`glossary` 到无环基础模块，拆断循环导入 |
| `E_IMPORT_DUPLICATE_ID` | `module` | 不同导入模块声明了重名实体 ID（`tobe`/`relation`/`subject`/`situation`/`claim`/`forbids`/`glossary` 等） | 为各领域模块使用模块前缀命名实体 ID，确保跨模块全局唯一 |
| `E_CONTRACT_DECEPTION_UNICODE` | `vet` / `praxis` | 契约 `.px` 源码包含隐藏 Unicode 双向控制符（BiDi Trojan Source）、零宽字符或跨脚本同形异义伪装字符 | 删除不可见控制符与伪装同形字符，使用纯可读明文契约后重新检查 |
| `E_CONTRACT_VACUOUS_RUN` | `vet` / `praxis` | `subject.run` 使用 `\|\| true`、`; true`、`&& true` 或重定向吞错等构造强制返回 0，规避失败拦截 | 移除吞错后缀，使真实失败时命令按原样返回非零退出码 |
| `E_CONTRACT_MODALITY_OVERCLAIM_TEXT` | `vet` | 关系正文或详情中出现“100% 保证/完全证明/永不失败”等绝对化措辞，但所绑定声明仅为样例或抽样模态（非 `necessary`） | 按真实证据上限改写为边界语言，或补齐形式证明提升模态 |
| `E_DEVICE_MISMATCH` | `praxis` / `ref_oracle` | `subject` 声明了目标执行设备（如 `device="cuda"`/`"gpu"`/`"rocm"`/`"mps"`），但观测日志实际执行设备不匹配或被降级为 `cpu` | 在满足要求的真实目标硬件节点运行 `praxis observe --device <target>`，严禁在无显卡主机伪造通过 |
| `E_NUMERICAL_NAN_INF` | `praxis` / `ref_oracle` | `subject` 开启 `forbid_nan=true`，但观测记录的数值指标中出现非零 `nan_count` 或 `inf_count` | 修复算子数值稳定性（如改用在线稳态 Softmax 或缩放保护），清零 NaN/Inf 后重测 |
| `E_NUMERICAL_TOLERANCE_EXCEEDED` | `praxis` / `ref_oracle` | 观测记录的 `max_abs_err` 或 `max_rel_err` 超过契约声明的有理数容差上限（或指标缺失/无法解析） | 修复数值精度退化或由委托人审慎修订容差契约后重测 |
| `E_RESOURCE_OOM_ABORT` | `praxis` / `ref_oracle` | `subject` 开启 `forbid_oom=true`，但观测执行发生显存/内存溢出（OOM）或栈溢出异常中止 | 优化批大小/分块策略或排查内存泄漏后重新运行观测 |
| `E_NONDETERMINISTIC_RUN` | `praxis` / `ref_oracle` | `subject` 声明 `deterministic_runs >= 2`，但重复执行次数不足或多次执行的输出摘要/误差不一致 | 固定随机种子并消除非确定性归约顺序，使用 `praxis observe --repeat <N>` 复测通过 |
| `E_ACCEL_VERIFY_MISMATCH` | `accel` | 外部或并行加速引擎提交的候选提案经 `praxis-kernel` 回验后与内核权威判定不一致（`advice/` 不可信提案被拒） | 排查或弃用该加速插件，以 `praxis-kernel` 权威判定为准并保留复现日志 |
| `E_STEP_LIMIT_EXCEEDED` | `eval` / `inquire` / `vet` / `praxis` / `ref_oracle` | 确定性步数预算（`--step-limit`）耗尽，防止组合爆炸或恶意深层图导致校验挂起 | 拆分过大有限世界或依赖图，或在核查规模合理后提高 `--step-limit` 上限 |
| `E_ANCHOR_MALFORMED` | `anchor` / `praxis` / `ref_oracle` | `subject.anchors` 锚点格式不合法（缺少 `<rel_path>::<selector>`、含路径越界 `..`、空标签名或不支持的符号类型） | 改为合法锚点语法，如 `src/lib.rs::@px-label:core` 或 `src/lib.rs::fn compute` |
| `E_ANCHOR_NOT_FOUND` | `anchor` / `praxis` / `ref_oracle` | `subject.anchors` 指向的源码文件缺失，或在目标文件中未找到对应的 `@px-label` 区间或符号定义 | 检查文件相对路径、标签名或函数/类型名称是否已重命名或删除，并同步更新契约 |
| `E_ANCHOR_UNCLOSED` | `anchor` / `praxis` / `ref_oracle` | 源码中出现未闭合或重复配对的 `@px-label:start <name>` / `@px-label:end <name>` 标记 | 补齐成对闭合的 `@px-label:start` 与 `@px-label:end` 注释标记并移除重复标签 |
| `E_SYNC_CLAIMS_PIN_DRIFT` | `sync` / `runner` | `praxis observe --sync-claims` 写回声明哈希后的只读重解析检测到任意 1 比特锁定规格（`.pins`）漂移，事务已自动中止 | 检查 `.px` 声明语法格式是否异常；严禁通过 `--sync-claims` 修改受锁定规格体 |
| `E_RETIRE_CORE_FORBIDDEN` | `praxis` / `ref_oracle` | 试图将 `tier=core`（领域模型核心不变量）标记为 `status=retired` 跳过校验；仅阶段性 `tier=task` 契约允许归档退役 | 保持核心不变量为 `status=active`，或由委托人评审是否确属可退役的阶段性 `tier=task` 契约 |
| `E_SCALE_TAMPER` | `scale` | 可能性天平（`PX 0.6`）已锁定的左盘参考姿态或探针规格在缺乏人类 `Retract + HumanSignoff` 签收的情况下被篡改或删除（硬退出码 `3`） | 立即停手上报委托人；如需变更参考姿态，须由人类显式签收撤回（`prior_retracted=true` 且 `origin=HumanTobe`）后重新锁定 |
| `E_UNCALIBRATED_CLOSED` | `scale` | 可能性天平探针在缺乏已校准区分基线（`calibrated=true`，见证过 `Open`/`Closed` 区分能力）的情况下断言 `Closed`（防止坏环境/崩命令伪装为不可达） | 为探针补齐正反对照校准基线使 `calibrated=true`，或诚实标记为 `observed=Unprobed`（`DarkHorizon(Sorry)`） |
| `E_SCALE_CIRCULAR_EVIDENCE` | `scale` | 可能性天平观测结果标记为 `circular=true`（仅由自身假设循环派生，缺乏独立实践见证） | 补充独立于假设之外的实测探针见证，清除循环派生依赖 |


