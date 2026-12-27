# Praxis Agent 入口路由

按当前任务只读对应入口，不要盲目全仓扫描：

| 你要做什么 | 先读哪里 | 必跑门禁 |
|---|---|---|
| 编写、修改或核验 `.px` 规范与交还文本 | `skills/praxis/SKILL.md` | `praxis check --strict-jargon --require-obs-log` + `praxis-core` |
| 排查 `E_*` 报错或退出码 `3` 篡改拦截 | `skills/praxis/references/errors.md` | 修复后复跑 `praxis-core` |
| 理解可信边界、假设编号（`A/M/H/T` / `†`）或威胁面 | `docs/THREAT_MODEL.md`、`docs/SOUNDNESS_RECORD.md` | 检查 `.verdict.axioms` 中 `clean` 与 `†` 项 |
| 修改 `crates/praxis-kernel`、`crates/praxis-core` 或 `src/` | `docs/KERNEL_SPEC.md`、`docs/DEBUG_ONLY_CHECKS.md` | `./devloop.sh`（发布前禁止 `--quick`） |
| 了解设计哲学与四项可证伪门槛 | `docs/THEORY.md`（用 `rg -n '^#'` 按节定位） | — |

铁律：纯 Rust、零外部第三方 crate、`#![forbid(unsafe_code)]`、`crates/praxis-kernel` 零 I/O。绝不为求绿灯弱化 `relation`/`cancel`、手写伪绿或滥用 `--allow-spec-edit`。
