# PX 0.5 Minimal Kernel Specification（原位加固版）

> 理论根基见 [`docs/THEORY.md`](THEORY.md)，威胁模型与健全性实测见 [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) 与 [`docs/SOUNDNESS_RECORD.md`](SOUNDNESS_RECORD.md)。  
> 技术底线：**纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`、`[profile.release] overflow-checks = true`、100% 离线复现、`RUSTFLAGS="-D warnings"`**。

---

## 1. 三 Crate 物理隔离架构（Zero-I/O TCB + 独立复核器）

PX 0.5 严格向后兼容全部 PX 0.4 文档（`world`/`use`/`observe`/`derive`/`retract`/`commit`）与既有 23 项测试，并通过 Cargo Workspace 将可信内核与 I/O 外壳在编译期物理隔离：

| Crate | 路径 | 职责与编译期边界 |
|---|---|---|
| **`praxis-kernel`**（零 I/O 纯净 TCB） | `crates/praxis-kernel/src/` | `#![forbid(unsafe_code)]`，**零 `std::fs` / `std::process` / `std::net`**。包含 `ir`、`parser`、`history`、`eval`、`inquire`、`obs`（SHA-256 哈希链编解码）、`trust`（`TrustedAdmission` 单点令牌 + 编号假设 `A/M/H/T` + `†`）、`gate`（名义门禁 `AdmittedProgram` + BFS 污点隔离）、`pin`（纯内存摘要）、`praxis`（核心校验 + 四态诚实分层 + 加密新鲜度 + 中英双语黑话防火墙）、`diff`（10 类双向语义精化）、`render`（出站交还 + `The Net` 双向回读校验器） |
| **`praxis-core`**（独立最小复核器） | `crates/praxis-core/src/main.rs` | `#![forbid(unsafe_code)]`，**仅依赖 `praxis-kernel`**（编译期禁止依赖 `runner`/`render`/主 CLI）。独立读取 `.px`/`.pins`/`.obs.jsonl`/磁盘产物，复验哈希链与新鲜度，原子写回 `.verdict.axioms`，返回严格退出码 `0`/`1`/`3` |
| **`praxis`**（根库 + CLI 宿主） | `src/{lib,pin,praxis,runner,main}.rs` | 重导出 `praxis_kernel` 全部模块（保既有 API 零破坏），提供带 `write_temp -> read_back -> atomic rename` 的落盘与薄 `observe`/`replay` 命令执行桥接，以及 `check`/`handback`/`axioms`/`diff`/`pin`/`observe`/`replay`/`eval`/`inquire`/`sensitivity`/`trace` 全量 CLI |

---

## 2. 语法扩展与核心硬规则（`P1`–`P6` + M1–M6）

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
- **名义门禁（`AdmittedProgram`）与 BFS 污点隔离**：
  - `depends=[...]` 经 `gate::admit_program` 检查存在性与无环性（`E_UNKNOWN_DEPENDENCY` / `E_DEPENDENCY_CYCLE`）；
  - 上游若失效（`Broken`/`Violated`/`Conflict`/过期或环路），BFS 仅隔离受波及的传递下游并标记 `RelationStatus::Blocked { root_cause_chain }`，独立分支照常独立核验。
- **四态确定度（`Determinacy`）**：默认 `determined`；若为 `vague` 且未获得人类 `decide`，关系恒处于 `RelationStatus::VagueUndecided`（不可进入 `Held`/`VerifiedHeld`），并在绑定 `use` 时自动调用 `inquire` 生成最小区分场景交人拍板。

### 2.2 `P2` & `M2` 模态格、加密 `obs_hash` 新鲜度与四态诚实分层
```px
subject <id> {
    kind=<proof|model|property|static|cases|measured|replay>,
    [run="<shell command>"],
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
    [rev="<version>"],
    [seen_green=<baseline_claim_id>],
    [detail="<human detail>"],
    [use=<px04_use_name>]
}
```
- **加密日志强绑定**：
  - `.obs.jsonl` 由 `praxis-kernel::obs` 统一校验 SHA-256 链（篡改即退出码 `3`）；
  - 每条带 `obs_hash`（或 `--require-obs-log` 下所有支持性 `claim`）核对 `(subject, situation, outcome)`、`record_hash` 前缀及实时 `command_sha256` / `artifact_sha256`；源码或命令改动后仍沿用旧绿灯必报 `E_STALE_OBSERVATION`；
  - 无日志支撑的纸面绿灯在 `--require-obs-log` 下硬拒（`E_UNVERIFIED_CLAIM_LOG`），否则必须走 `TrustedAdmission::granted_by_user(UnloggedPaperGreen)`，强制 `clean = false` 且 `HonestTier` 封顶于 `BoundedOrAttention`。
- **四态诚实分层（`HonestTier`）**：
  - `VerifiedHeld`：仅限形式 `necessary` 证明，或由新鲜加密 `.obs.jsonl` 支撑且非 `ever_broke`、非代拟、非 `unchanged`/`model` 独占的保住；
  - `BoundedOrAttention`：有限模型/纸面绿灯/代拟/曾破损/`NeedsReread`；
  - `ConfirmedViolation`：`Broken`/`Violated`/`Conflict`；
  - `UnverifiedOrBlocked`：`sorry`/`hole`/未保住/`VagueUndecided`/上游 `Blocked`。

### 2.3 `P6` & `M3` `The Net` 双向回读网与双语黑话防火墙
- 面向人文本（`tobe`/`relation`/`ask`）同时受 **25 个英文 + 23 个中文工程/形式化黑话词表** 约束（支持 `allow "<term>" because "..."` 显式豁免）。
- `render_handback_verified` 在渲染默认交还正文后强制运行 `verify_handback_net`：核对所有非 `Held` 关系陈述与未决 `ask` 问题均未被吞掉、禁止出现“任务已完成/完全证明/100%通过/all done”等越权词、禁止渲染器引入未豁免双语黑话；任一失配立即置 `incomplete = true` 并以 `E_HANDBACK_NET_MISMATCH` 失败。

### 2.4 `M6` 双向语义精化变更分类器（`praxis diff`）
- `praxis diff <old.px> <new.px>` 或 `praxis diff --base <git-rev> <file.px>` 逐实体输出 10 类精确语义分类：
  `Equivalent`（仅限形式必然证明未变）、`SampledEquivalent`（有限实证未变，诚实区分于全量等价）、`Refinement`、`Weakening`、`Breaking`、`Incomparable`、`VagueResolved`、`VagueAdded`、`Added`、`Removed`。
- 仅对 `Weakening` / `Breaking` / `Incomparable` / `Removed` / `VagueAdded` 沿 `depends` 依赖图追算受影响下游列表 `affected_downstream`，并支持 `--fail-on breaking|weakening` CI 门禁。

---

## 3. CLI 命令与退出码速查

```bash
# 核心核验与独立复核
praxis check <file.px> [--pins <file.pins>] [--log <file.obs.jsonl>] [--require-obs-log] [--allow-spec-edit] [--strict-jargon] [--verdict-axioms <file>] [--json]
praxis-core <file.px> [--pins <file.pins>] [--log <file.obs.jsonl>] [--require-obs-log] [--allow-spec-edit] [--out-axioms <file>] [--json]

# 交还、信任账本与语义演进比对
praxis handback <file.px> [--full] [--pins <file.pins>] [--log <file.obs.jsonl>] [--require-obs-log] [--allow-spec-edit] [--strict-jargon] [--verdict-axioms <file>] [--json]
praxis axioms <file.px> [--log <file.obs.jsonl>] [--require-obs-log] [--allow-spec-edit] [--verdict-axioms <file>] [--json]
praxis diff <old.px> <new.px> [--old-log <file>] [--new-log <file>] [--fail-on breaking|weakening] [--json]
praxis diff --base <git-rev> <file.px> [--new-log <file>] [--fail-on breaking|weakening] [--json]

# 防篡改锁定、实机观测与回放（全部原子写后回读）
praxis pin <file.px> [--pins <file.pins>]
praxis observe <file.px> --subject <id> [--situation <id>] [--rev <rev>] [--cwd <dir>] [--log <file.jsonl>] [--pins <file.pins>] [--allow-spec-edit] [--json]
praxis replay <file.px> --log <file.jsonl> [--cwd <dir>] [--exec] [--allow-spec-edit] [--json]

# PX 0.4 有限世界评估、最小区分探针与溯源
praxis eval <file.px> [--use <name>] [--json]
praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--json]
praxis sensitivity <file.px> [--use <name>] [--json]
praxis trace <file.px> [--json]
```

| 退出码 | 含义 |
|---|---|
| `0` | 核验/复核/观测/回放通过（仍需核对 `.verdict.axioms` 中的 `clean` 与 `†` 项） |
| `1` | 解析错误、内核硬违背（`E_*`）、`--strict-jargon` 泄漏、`The Net` 失配、`diff --fail-on` 触发或运行错误 |
| `3` | **未授权篡改**：`.pins` 漂移或 `.obs.jsonl` SHA-256 哈希链损坏 |
