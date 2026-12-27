# PX 0.5 Minimal Kernel Specification（原位加固版）

> 理论根基见 [`docs/THEORY.md`](THEORY.md)，威胁模型与健全性实测见 [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) 与 [`docs/SOUNDNESS_RECORD.md`](SOUNDNESS_RECORD.md)。  
> 技术底线：**纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`、`[profile.release] overflow-checks = true`、100% 离线复现、`RUSTFLAGS="-D warnings"`**。

---

## 1. 三 Crate 物理隔离架构（Zero-I/O TCB + 独立复核器）

PX 0.5 严格向后兼容全部 PX 0.4 文档（`world`/`use`/`observe`/`derive`/`retract`/`commit`）与既有 29 项测试，并通过 Cargo Workspace 将可信内核与 I/O 外壳在编译期物理隔离：

| Crate | 路径 | 职责与编译期边界 |
|---|---|---|
| **`praxis-kernel`**（零 I/O 纯净 TCB） | `crates/praxis-kernel/src/` | `#![forbid(unsafe_code)]`，**零 `std::fs` / `std::process` / `std::net`**。包含 `ir`、`parser`、`history`、`eval`、`inquire`、`obs`（SHA-256 哈希链 + `compute_scope_sha256`）、`trust`（`TrustedAdmission` 单点令牌 + 编号假设 `A/M/H/T` + `†`）、`gate`（名义门禁 `AdmittedProgram` + 迭代堆栈 DFS 环检测 + BFS 污点隔离）、`pin`（纯内存规格/产物摘要与 `compute_spec_pins_pure`）、`praxis`（核心校验 + 四态诚实分层 + `scope_sha256` / `seen_red` 双见证 + 5 类形态级代码泄漏防火墙 + `contract_for_file`）、`diff`（10 类双向语义精化）、`render`（出站交还 + 结构级 `The Net` 双向回读校验器） |
| **`praxis-core`**（独立最小复核器） | `crates/praxis-core/src/main.rs` | `#![forbid(unsafe_code)]`，**仅依赖 `praxis-kernel`**（编译期禁止依赖 `runner`/`render`/主 CLI）。独立展开 `scope` 快照、核验 `.pins` 与只读 `--git-base <rev>` 信任锚、复验 `.obs.jsonl` 哈希链与 `seen_red` 双见证、原子写回 `.verdict.axioms`，返回严格退出码 `0`/`1`/`3` |
| **`praxis`**（根库 + CLI 宿主） | `src/{lib,pin,praxis,runner,main}.rs` | 重导出 `praxis_kernel` 全部模块（保既有 API 零破坏），提供安全迭代式 `expand_scope_files`、`write_temp -> read_back -> atomic rename` 落盘、正向与 `--witness-fail` 薄观测执行桥接、只读 `git show` 锚点校验，以及 `check`/`handback`/`axioms`/`contract`/`diff`/`pin`/`observe`/`replay`/`eval`/`inquire`/`sensitivity`/`trace` 全量 CLI |

---

## 2. 语法扩展与核心硬规则（`P1`–`P6` + M1–M6 + Phase 2）

### 2.1 `P1` & `P3` & `M5/M6` 实践关系、依赖图与四态确定度
```px
tobe <id> "<ongoing human goal>" [by=<actor>]
tobe <id> changed "<new goal>" because "<human verbatim reason>" [by=<actor>]

relation <id> "<plain activity statement>" {
    under=<tobe_id>,
    cancel="<what breaks in the activity if this relation is cancelled>",
    [depends=[<upstream_rel_1>, <upstream_rel_2>]],
    [determinacy=<determined|impl_defined|nondeterministic|vague>],
    [source="<human origin or verbatim>"],
    [author=<actor>],
    [use=<px04_use_name>]
}

broke <id> on <relation_id> "<when/how it broke in real use>" [by=<actor>] [at="<date/rev>"]
allow "<term>" because "<why this term belongs to the human's own activity>"
```
- **禁止 `tobe done`**：`tobe g done ...` 或 `done=...` 直接解析报错（保住了 ≠ 成了）。
- **命题先于工具**：无 `relation` 而声明 `subject`/`claim` 触发 `E_NO_RELATION`。
- **名义门禁（`AdmittedProgram`）与迭代堆栈 DFS / BFS 污点隔离**：
  - `depends=[...]` 经 `gate::admit_program` 使用显式堆栈迭代 DFS 检查存在性与无环性（`E_UNKNOWN_DEPENDENCY` / `E_DEPENDENCY_CYCLE`，2,000+ 节点无栈溢出）；
  - 上游若失效（`Broken`/`Violated`/`Conflict`/过期或环路），BFS 仅隔离受波及的传递下游并标记 `RelationStatus::Blocked { root_cause_chain }`，独立分支照常独立核验。
- **四态确定度（`Determinacy`）**：默认 `determined`；若为 `vague` 且未获得人类 `decide`，关系恒处于 `RelationStatus::VagueUndecided`，并在绑定 `use` 时自动调用 `inquire` 生成最小区分场景交人拍板。

### 2.2 `P2` & `M2` & `P2-1/P2-3` 多文件源码范围绑定、对称双见证与四态诚实分层
```px
subject <id> {
    kind=<proof|model|property|static|cases|measured|replay>,
    [run="<shell command>"],
    [probe_fail="<fault-injection or negative witness command>"],
    [scope=["src/**/*.rs", "Cargo.toml"]],
    [instrument="<lean|ssot|ael|shell|manual>"],
    [artifact="<relative file path>"],
    [green="<meaning>"], [red="<meaning>"], [unreadable="<meaning>"], [note="<desc>"]
}

claim <id> for <relation_id> {
    modality=<necessary|model|general|cases|measured|unchanged|sorry>,
    [verdict=<holds|flips|noeffect|violated|sorry|hole>],
    [subject=<subject_id>],
    [situation=<situation_id>],
    [family=<family_name>],
    [outcome=<green|red|unreadable>],
    [obs_hash="<>=8 hex prefix of .obs.jsonl record_hash>"],
    [seen_red="<>=8 hex prefix of .obs.jsonl red witness record_hash>"],
    [rev="<version>"],
    [seen_green=<baseline_claim_id>],
    [detail="<human detail>"],
    [use=<px04_use_name>]
}
```
- **多文件源码集合绑定（`scope` + `scope_sha256`）**：
  - 宿主安全展开 `scope` 中的仓内相对路径/受限 glob（禁止 `..`/绝对路径/空串，匹配 0 文件触发 `E_INVALID_SCOPE`），将原始文件字节通过 `VerifyOptions.scope_snapshots` 交给纯内核 `compute_scope_sha256` 计算确定性哈希；
  - `scope` 为空时 `.obs.jsonl` 哈希公式与 JSON 格式保持 100% 向后兼容；非空时记录 `scope_sha256` 并纳入链式哈希；改动/新增/删除受管文件立即触发 `E_STALE_OBSERVATION` 并 BFS 隔离下游；
  - `praxis contract <file.px> --file <rel_path> [--json]` 支持动手改代码前反查受控 `subject`/`relation`/`cancel` 与下游受波及链。
- **对称反空壳双见证（`probe_fail` + `seen_red`）**：
  - `praxis observe <file.px> --subject <id> --witness-fail [--fail-cmd "..."]` 强制拒收 `exit 0` 与 `126/127 Unreadable`，仅在真实捕获 `Outcome::Red` 时写入 `.obs.jsonl`；
  - `claim.seen_red` 绑定真实 `Outcome::Red` 记录；绑定 `probe_fail` 或 `--witness-fail` 时要求 `scope_sha256` 与 `artifact_sha256` 与当前源码一致（TDD 同命令先红后绿允许历史不同 `scope_sha256`）；`--require-seen-red` 下缺失或无效硬拒 `E_NO_SEEN_RED`，默认模式登记 `NO_SEEN_RED_WITNESS†`。
- **只读 Git 基线信任锚（`--git-base <rev>`）**：
  - `praxis check`/`handback`/`axioms` 与 `praxis-core` 均支持 `--git-base <rev>`，只读执行 `git show <rev>:<rel_path>` 并用 `compute_spec_pins_pure` 比对；删 `.pins` 重 pin 仍以退出码 `3` 拒收；配合 `.github/workflows/praxis-core.yml` 在 PR/push 上独立运行。
- **四态诚实分层（`HonestTier`）**：`VerifiedHeld` / `BoundedOrAttention` / `ConfirmedViolation` / `UnverifiedOrBlocked`。

### 2.3 `P6` & `M3` & `P2-4` 结构级 `The Net` 与 5 类形态级代码泄漏防火墙
- 面向人文本（`tobe`/`relation`/`ask`）同时受 **25 英文 + 23 中文黑话词表** 与 **5 类 ASD-STE100 风格形态级代码泄漏检测器**（`--cli-flag`、`E_*`、`::`/源码路径与常见后缀、`snake_case`、`camelCase`/`PascalCase`）约束，支持 `allow "<term>" because "..."` 显式豁免，并对自然中英文（如 `Praxis`、`Rust`、`10/11`、`200ms`、`HTTP`）保持零误报。
- `verify_handback_net` 对默认交还正文执行结构级回读：核对开头 `M/N` 或全保住计数、核对“尚未保住”与“已保住”分区条数及归属（禁止非 `Held` 混入已保住区）、核对未决 `ask`、拦截越权完成短语，并扫描渲染正文是否引入未豁免黑话或代码标识符。

### 2.4 `M6` 双向语义精化变更分类器（`praxis diff`）
- `praxis diff <old.px> <new.px>` 或 `praxis diff --base <git-rev> <file.px>` 输出 10 类语义分类（严格区分 `Equivalent` 与 `SampledEquivalent`），沿 `depends` 追算 `affected_downstream`，支持 `--fail-on breaking|weakening`。

---

## 3. CLI 命令与退出码速查

```bash
# 改代码前反查受控契约与影响链
praxis contract <file.px> --file <rel_path> [--json]

# 核心核验与独立复核（推荐 CI 启用 --git-base + --require-obs-log + --require-seen-red）
praxis check <file.px> [--pins <file.pins>] [--git-base <rev>] [--log <file.obs.jsonl>] [--require-obs-log] [--require-seen-red] [--allow-spec-edit] [--strict-jargon] [--verdict-axioms <file>] [--json]
praxis-core <file.px> [--pins <file.pins>] [--git-base <rev>] [--log <file.obs.jsonl>] [--require-obs-log] [--require-seen-red] [--allow-spec-edit] [--out-axioms <file>] [--json]

# 交还、信任账本与语义演进比对
praxis handback <file.px> [--full] [--pins <file.pins>] [--git-base <rev>] [--log <file.obs.jsonl>] [--require-obs-log] [--require-seen-red] [--allow-spec-edit] [--strict-jargon] [--verdict-axioms <file>] [--json]
praxis axioms <file.px> [--git-base <rev>] [--log <file.obs.jsonl>] [--require-obs-log] [--require-seen-red] [--allow-spec-edit] [--verdict-axioms <file>] [--json]
praxis diff <old.px> <new.px> [--old-log <file>] [--new-log <file>] [--fail-on breaking|weakening] [--json]
praxis diff --base <git-rev> <file.px> [--new-log <file>] [--fail-on breaking|weakening] [--json]

# 防篡改锁定、正向观测、反空壳故障见证与回放（全部原子写后回读）
praxis pin <file.px> [--pins <file.pins>]
praxis observe <file.px> --subject <id> [--situation <id>] [--rev <rev>] [--cwd <dir>] [--log <file.jsonl>] [--pins <file.pins>] [--allow-spec-edit] [--json]
praxis observe <file.px> --subject <id> --witness-fail [--fail-cmd "<cmd>"] [--rev <rev>] [--cwd <dir>] [--log <file.jsonl>] [--pins <file.pins>] [--allow-spec-edit] [--json]
praxis replay <file.px> --log <file.jsonl> [--cwd <dir>] [--exec] [--allow-spec-edit] [--json]

# PX 0.4 有限世界评估、最小区分探针与溯源
praxis eval <file.px> [--use <name>] [--json]
praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--json]
praxis sensitivity <file.px> [--use <name>] [--json]
praxis trace <file.px> [--json]
```

| 退出码 | 含义 |
|---|---|
| `0` | 核验/复核/观测/回放通过（仍需核对 `.verdict.axioms` 中的 `clean`、`git_base_status` 与 `†` 项） |
| `1` | 解析错误、内核硬违背（`E_*`）、`--strict-jargon` 泄漏、`The Net` 失配、`diff --fail-on` 触发或运行错误 |
| `3` | **未授权篡改**：`.pins` 漂移、`--git-base` 只读基线规格漂移、或 `.obs.jsonl` SHA-256 哈希链损坏 |
