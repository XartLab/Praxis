# PX 0.6 工程能力升级方案

## 1. 建设目标

将 `Praxis`（`PX`）从单文件核验原型（`PX 0.5`，单 crate 共 7,138 行）升级为**仓库原生、可独立复核、防投机闭环、低摩擦接入**的工程级工具链：

* 吸收 **Anthropic Rattle / AnTT**（`anthropics/rattle`）的可信基隔离、独立最小复核器、零宽容构建门禁与诚实威胁模型纪律；

* 吸收 **AEL**（`0xff-ai/ael`）的仓库级多文件布局、多语言代码/符号/导入边界绑定、Git 原生只读防篡改、以及日常 Agent 工作流与钩子体系；

* 仅提取 **SSoT**（`mouriya-s-lab/SSoT`）的 3 条干净原则（默认零术语、四态诚实徽章、语义变更分类），**明确拒绝**其多编译器串烧、重型前端构建、外部平台 iframe 耦合与易漂移的手写 `explain/` 旁白层。

核心工程约定（如在确认前希望调整，可直接提出）：

* **纯 Rust 零外部依赖单一工作区**：全工作区 `#![forbid(unsafe_code)]`、`[profile.release]` 强制开启 `overflow-checks = true`、`RUSTFLAGS="-D warnings"`、100% 离线 `cargo test --offline` 可复现。

* **中文优先交付**：规划、威胁模型、核心规格、交互式人类工作台默认界面均以中文为主（保留精确代码/命令标识符及英文切换支持）。

* **四阶段全栈推进**：逐阶段通过自动化对抗验证，最终用真实的 `.praxis/` 工程目录接管 `Praxis` 仓库自身（包括静态锁死 `praxis-kernel` 不得反向依赖外围 crate）。

---

## 2. 三套参考体系的实证取舍（学什么、扔什么）

| 参考项目 | 吸收的硬核工程能力 | 明确拒绝的复杂度/糟粕 |
| --- | --- | --- |
| **Rattle / AnTT**（`anthropics/rattle`） | 1. **可信基严格隔离**：多 crate Rust 工作区，把最小纯净内核（`kernels/*`）与 CLI/仓储/工具层彻底切开。\ 2. **独立最小复核器**（`antt-core --show`）：不读项目配置、不信缓存，独立重验所有声明与证据，强制显式产出 `verdict.axioms` 可信账本。\ 3. **强约束构建门禁**：`overflow-checks = true`、`unsafe_code = "deny"`、`./devloop.sh` 依赖白名单守卫、白纸黑字的 `THREAT_MODEL.md`。\ 4. **防投机 Agent 技能规范**（`AGENTS.md` + `skills/`）：明令禁止通过弱化契约、加 `unproved` 或偷加公理换取绿灯。 | 重型 Bazel + 4–6 小时自举编译，以及日常工程评审中要求人类读懂依赖类型论证明语法（Rattle 自身也把“非形式化读者的契约可读性”和“渐进式接入”列为未解开放问题）。 |
| **AEL**（`0xff-ai/ael`） | 1. **仓库原生 `.praxis/` 多文件布局**（`praxis.toml`、分模块 `*.px`、`praxis.pins`、`obs.jsonl`）。\ 2. **零 LLM 真实代码绑定**：文件 glob 归属、多语言公开符号与签名哈希、`@px-label` 源码区块锚定、静态 `import`/`use` 越界检查（`forbids`）。\ 3. **Git 原生只读信任模型**：相对 Git `HEAD` 拦截未经批准的 `.praxis/` 规范与 pins 修改（退出码 `3`），CI 对 merge-base 执行 `--strict`。\ 4. **完整日常工程闭环**：`setup`、`contract <file>`、`vet`、`diff`、`history`、`hook install`、`skill install`、`doctor`。 | 引入外部 KCL 运行时依赖与重型前端构建链（`bun` / JS 打包体系）。 |
| **SSoT**（`mouriya-s-lab/SSoT`） | 1. **严格内外术语边界**：默认人类视图零形式化/内部工具黑话，形式源码、哈希链与公理清单统一折进底部抽屉。\ 2. **四级诚实状态徽章**：绿（仅限真实实证通过）、琥珀（过期/需重读/待核验）、红（已确认断裂/越界违规）、灰（`sorry`/未绑定——绝不涂绿）。\ 3. **基于 Git 基准的语义变更分类**（`--base <rev>`）与清晰的修改前/后对比视图。 | LikeC4 + VDM-SL + Quint 多套重型编译器串烧、Node/TS 渲染栈、Artideck iframe 寄生兼容层、11 套僵化页面模板，以及容易与验证事实脱节的手写 `explain/**` 旁白文件。 |

---

## 3. 目标架构（4-Crate 纯 Rust 工作区）

彻底拆解当前单体 `src/`（其中 `src/praxis.rs` 1,144 行、`src/main.rs` 1,187 行），重构为职责分明、单向依赖的 4-Crate 工作区（零外部第三方依赖）：

```text
praxis/
├── Cargo.toml                  # 工作区根配置：[workspace.lints]、[profile.release] overflow-checks = true
├── devloop.sh                  # 单命令自守门禁（零外部依赖检查、禁止 unsafe、-D warnings、全量测试、praxis-core 独立复核、自测）
├── docs/
│   ├── THEORY.md               # 哲学与理论总纲（保持稳定，P1-P6）
│   ├── KERNEL_SPEC.md          # 更新至 PX 0.6 规格（bind、obs_hash、.praxis/ 工作区）
│   └── THREAT_MODEL.md         # 对标 Rattle 的诚实威胁模型（可信基清单、世界边界假设、已知漏洞与限制）
├── crates/
│   ├── praxis-kernel/          # 【可信内核】零文件/进程/Git/网络 I/O：纯 IR、解析器、历史与 SHA-256、MUS/MCS、模态/声明核验、中英双语术语防火墙、pin 摘要计算
│   ├── praxis-audit/           # 【独立最小复核器 `praxis-core`】不信任 praxis.toml/钩子/缓存，直接重验 .px + .obs.jsonl 哈希链 + pins，输出 verdict.axioms
│   ├── praxis-repo/            # 【仓库工程层】.praxis/ 多文件加载、多语言代码索引器（Rust/TS/JS/Python/Go/C）、@px-label 解析、静态导入 forbids 检查、Git HEAD 防篡改、语义 diff/history、observe --all 实证执行
│   └── praxis-cli/             # 【工作流与交互层 `praxis`】CLI 分发、setup、contract <file>、vet、hook install、skill、doctor、终端 handback、零构建自包含 HTML+SVG 工作台（report/serve）
├── .praxis/                    # Praxis 用自身约束自身（取代单文件 praxis.px）
│   ├── praxis.toml
│   ├── system.px               # 核心 tobe 与 crate 依赖红线（forbids 锁死 praxis-kernel 不得反向导入 praxis-repo/praxis-cli）
│   ├── verification.px         # 可靠性、防投机与证据强绑定关系及实证 subject
│   ├── praxis.pins
│   └── obs.jsonl
└── tests/                      # 100% 向后兼容 kernel_v04 + kernel_v05 + 新增 PX 0.6 工程集成与对抗测试套件
```

---

## 4. 最小化语言与核验扩展（100% 向后兼容 PX 0.4 / 0.5）

保留现有全部 PX 0.4 与 PX 0.5 语法（既有 23 个核心测试零修改全通过），只新增 3 个高杠杆工程原语：

1. **真实代码库绑定（`bind`）**：

   ```px
   bind kernel_core {
     to = r_anti_false_green
     code = ["crates/praxis-kernel/src/*.rs"]
     symbols = ["evaluate_praxis", "compute_pins"]
     labels = ["seen-green-gate"]
     forbids = [repo_layer, cli_layer]
   }
   ```

   * `code`：仓库相对路径与 glob 通配（`*`、`**`、`?`），界定组件归属的源码文件。

   * `symbols`：与多语言索引器提取的公开符号及规范化签名哈希比对（Rust、TypeScript/JS、Python、Go、C）；符号消失或签名漂移即报错/触发 pin 漂移（退出码 `3`）。

   * `labels`：锚定源码中的 `@px-label <name>` ... `@px-end` 关键代码区块，对其内容做 SHA-256 钉选。

   * `forbids`：基于静态提取的导入边（`use`、`mod`、`import`、`require`、`from ... import`、`#include`）检测跨边界非法依赖，报错时连带输出背后的 `tobe` 与 `relation` 理由。

2. **声明 ↔ 实证日志加密强绑定（`obs_hash`）**：

   * 彻底堵死此前 `praxis.px` 自测暴露的硬伤（允许手工写死 `claim ... outcome=green` 而不必真的运行 `praxis observe`）。

   * `claim` 支持 `obs_hash = "<sha256前缀>"`，且 `.praxis/praxis.toml` 可开启工作区强门禁 `require_obs_log = true`。

   * `praxis-kernel` 与独立复核器 `praxis-core` 共同核验：

     1. 整条 `.obs.jsonl` 的 `prev_hash → record_hash` 哈希链完整未被篡改；

     2. 存在与 `(subject, situation, outcome)` 完全匹配的实证记录；

     3. 日志记录中的 `command_hash` 与 `artifact_hash` 与当前 `subject` 命令及磁盘产物字节一致（自动拦截“产物已改动但沿用旧绿灯”的过期证据）。

   * 严格/工作区模式下，无有效实证日志支撑的纸面绿灯直接硬拦截（`E_UNVERIFIED_CLAIM_LOG`）。

3. **中英双语工程术语防火墙**：

   * 补全 `r_cn_jargon_guard`：在既有 25 个英文黑话词表基础上，纳入中文内部工程/形式化黑话检测（如 `覆盖率`、`单测`、`重构`、`返回码`、`退出码`、`断言`、`类型检查`、`哈希链`、`公理`、`不可满足子集`、`最小冲突核` 等），守住默认人类回手界面的活动语言纯度。

---

## 5. 分阶段施工路线与验收门禁

### 阶段一：4-Crate 工作区拆分、可信基隔离、加密证据闭环与 `devloop.sh`

* 将现有 `src/` 拆分为 `crates/praxis-kernel`、`crates/praxis-audit`（`praxis-core`）、`crates/praxis-repo`、`crates/praxis-cli`。

* 在根 `Cargo.toml` 强制开启 `[profile.release] overflow-checks = true` 与全工作区零 `unsafe`、零外部依赖。

* 实现 `claim ↔ .obs.jsonl` 加密强绑定与新鲜度校验；补齐中英双语术语防火墙。

* 实现独立最小复核器 `praxis-core`（产出 `verdict.axioms`）。

* 编写中文版 `docs/THREAT_MODEL.md` 与 `./devloop.sh`。

* **验收门禁**：`./devloop.sh` 通过；原有 23 个测试全绿；新增对抗测试覆盖“无日志纸面造绿被拦截”“改源码后旧日志失效”“中文黑话泄漏被拦截”“`praxis-core` 独立检出篡改”。

### 阶段二：`.praxis/` 多文件工程、多语言代码索引器、`contract <file>` 与 `vet`

* 实现 `.praxis/praxis.toml` 与确定性多文件 `*.px` 合并加载（带精确文件名与行号溯源）。

* 实现纯 Rust 零依赖多语言索引器（Rust / TypeScript / JavaScript / Python / Go / C）：glob 文件匹配、公开符号与签名归一化提取、`@px-label` 区块提取与哈希、静态导入提取与 `forbids` 越界检测。

* 扩展 `praxis pin` 覆盖绑定符号签名与 `@px-label` 区块摘要。

* 实现 `praxis contract <file>`（编辑任何源码文件前，输出该文件受哪些 `tobe`/`relation`、禁止导入边界、历史决策/断裂和必跑 `subject` 管辖）与 `praxis vet`（对照实时代码库对账）。

* **验收门禁**：跨语言集成测试覆盖 5 种语言的符号解析、签名漂移退出码 `3`、`@px-label` 篡改退出码 `3`、禁止导入越界拦截与 `contract <file>` 精确输出。

### 阶段三：Git 原生防篡改、语义 `diff`/`history`、`setup`/`skill`/`hook`/`doctor`

* 实现 Git 原生只读守卫（在 Git 仓库中默认 `--base HEAD`）：直接从 `git show <base>:<path>` 读取已提交的 `.praxis/` 与当前工作区比对，未经 `--allow-spec-edit` 放行即退出码 `3`——彻底封堵“Agent 同时改 `.px` 和重跑 `praxis pin`”的绕过路径。

* 实现 `praxis diff --base <rev>` 语义变更分类器（`tobe_changed`、`relation_weakened`、`relation_strengthened`、`cancel_modified`、`evidence_invalidated`、`binding_changed`、`broke_added`、`ask_added`、`added`、`removed`）及受影响源码清单。

* 实现 `praxis history <id>`（合并 PX 时间线事件与 Git 提交记录）。

* 实现 `praxis setup`（扫描仓库语言与测试入口、初始化 `.praxis/`、安装内置 Agent 技能到 `.agents/skills/` 与 `.claude/skills/` 并输出即贴即用的引导提示词）、`praxis skill list|show|install`（`understand`/`init`/`edit`/`code`，内置防投机红线）、`praxis hook install git-pre-commit|claude-code|all` 与 `praxis doctor`。

* **验收门禁**：临时 Git 仓库对抗测试验证“同时改 `.px` 与 `.pins` 依然相对 `HEAD` 退出码 `3`”、`diff --base HEAD` 准确区分弱化与细化、`setup` + `hook install` + `doctor` 在空白仓库一键跑通。

### 阶段四：零冗余交互式人类工作台（`report` / `serve`）与 `Praxis` 自身全闭环实战

* 实现 `praxis report <out.html>`（单文件自包含 HTML 产物，零外链、零前端构建）与 `praxis serve [--port 7878]`（纯 Rust `std::net::TcpListener`，请求时实时重算）：

  * 四级诚实状态徽章（绿：已实证且新鲜；琥珀：过期/需重读/代拟待确认；红：已断裂/硬违规/非法依赖；灰：`sorry`/未绑定）；

  * 可点击下钻的交互式 SVG 拓扑图（`tobe` → `relation` → 绑定代码模块与 `subject` → 断裂/待拍板 `ask`）；

  * 修改前/修改后语义对比视图（接入 `--base <rev>`）；

  * 默认界面零形式化黑话 + 底部单个折叠抽屉（“查看形式源码、实证哈希链与可信边界”）。

* 用真实的 `.praxis/` 工程目录替代根目录单文件 `praxis.px`，覆盖全部 4 个 crate（含 `forbids` 静态锁死 `praxis-kernel` 纯净性，并实跑 `praxis observe --all`）。

* 更新 `docs/KERNEL_SPEC.md`、`README.md`，刷新 `praxis.bundle`，跑通完整 `./devloop.sh` 并推送至 `XartLab/Praxis`。

---

## 6. 验证标准与对抗控制项

1. **零回归基线**：原有 23 项测试（`tests/kernel_v04.rs`、`tests/kernel_v05.rs`）原样通过。

2. **五大防投机对抗测试**：

   * Agent 修改 `.px` 后同时本地重跑 `praxis pin` → 被 Git `HEAD` 只读守卫以退出码 `3` 拦截；

   * Agent 未运行 `praxis observe` 而在 `.px` 手写 `outcome=green` → 被 `praxis` 与独立 `praxis-core` 同时以 `E_UNVERIFIED_CLAIM_LOG` 拦截；

   * Agent 跑绿之后篡改绑定源码产物或 `@px-label` 区块 → 触发过期实证告警 + pin 漂移（退出码 `3`）；

   * Agent 在 `praxis-kernel` 中引入对 `praxis-repo` 或 `praxis-cli` 的依赖 → 被 `forbids` 静态导入检查拦截；

   * 人类回手文本混入中/英文内部黑话 → 被 `--strict-jargon` 拦截。

3. **可信基守卫**：`./devloop.sh` 自动核查零第三方依赖、零 `unsafe`、`RUSTFLAGS="-D warnings"`、全量离线测试以及 `praxis-core` 独立复核全绿。

4. **最终交付物**：

   * 4-Crate 纯 Rust 工作区（产出 `praxis` 与 `praxis-core` 两个二进制）

   * `./devloop.sh`、`docs/THREAT_MODEL.md`、更新后的 `docs/KERNEL_SPEC.md` 与 `README.md`

   * `Praxis` 自身的 `.praxis/` 工程规范目录 + 导出的单文件自包含 HTML 人类工作台

   * 同步更新的 `praxis.bundle` 及已推送至 `XartLab/Praxis` `main` 分支的完整提交