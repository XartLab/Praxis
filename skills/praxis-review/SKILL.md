---
name: praxis-review
description: 面向 Praxis（PX 0.5）独立审查员与红队审计代理的只读技能：拒绝轻信干活方口头摘要，通过 praxis-core 严槽净室双复核、Git 信任锚、语义演进比对、离线盲点体检与 .verdict.axioms 外生假设审查产出可验证裁决。
---

# Praxis（PX 0.5）独立审查与红队审计手册

本技能适用于**PR 审查、交付验收、合规复核与红队排雷**。审查员的核心原则：**不信任干活方的自然语言汇报，只信任内核与净室参考复核器的受锚机械输出。**

## 1. 铁律：零写入只读边界

- 审查期间**禁止修改任何源码、`.px`、`.pins`、`.obs.jsonl` 或测试文件**，禁止运行 `praxis pin`、`--allow-spec-edit` 或自行“顺手修复”。
- 发现任何缺口、漂移或篡改迹象后，完整收集证据并**直接停止交还人类或退回干活方**。

## 2. 标准 5 步独立审查流水线

在仓库根目录按顺序执行（把 `<base>` 替换为受保护远端基线如 `origin/main`）：

1. **基线与技能完整性检查**：
   - `praxis --version && praxis-core --version`（确认两端 `kernel_build_id` 64 位 SHA-256 完全一致）；
   - `praxis skill verify`（确认仓内受管技能未被静默篡改或漂移）。
2. **严槽净室双复核（核心门禁）**：
   ```bash
   praxis-core <file.px> \
     --git-base <base> \
     --slot without-holes \
     --require-obs-log \
     --require-clean-env \
     --require-mutation-witness \
     --min-kill-ratio 80 \
     --cross-check \
     --out-axioms /tmp/praxis_review.verdict.axioms
   ```
   - 退出码 `3`：存在未授权规格/锁文件/日志链篡改，**立刻中止审查并标红为 `TAMPER_ALERT`**；
   - 退出码 `4`：主内核与净室参考复核器判定分歧，**立刻中止并标红为 `KERNEL_DIVERGENCE`**；
   - 退出码 `1`：记录全部 `E_*` 诊断码（重点排查 `E_ZERO_TESTS_EXECUTED`、`E_SLOT_CONTAMINATION`、`E_INSUFFICIENT_KILL_RATIO`、`E_UNCLEAN_ENV_OBSERVATION`、`E_STALE_OBSERVATION`）。
3. **审查 `.verdict.axioms` 外生假设与标定等级**：
   - 必须同时核对 `kernel_checked: true`、`clean: true`、`trusted_admissions_count: 0`；
   - 逐条检查 `[numbered_assumptions]` 中的 `†` 项与校准标签（`machine-checked` / `measured` / `manual`）：
     - 若存在 `COLLUDING_PROBE_UNCHECKED†`，说明缺少自动源码变异见证；
     - 若存在 `KERNEL_BUILD_DRIFT†`，说明历史观测日志来自旧版本二进制，须重跑；
     - 若存在 `GIT_ANCHOR_BYPASS†`、`SPEC_EDIT_BYPASS†` 或 `UNBOUND_HOLE_OR_SORRY`，严验收不得放行。
4. **语义演进与仓级盲点审查**：
   - `praxis diff --base <base> <file.px> --fail-on breaking`：重点警惕 `Breaking`、`Weakening`（删减 `relation`/`cancel`/`depends`/降格模态）以及把 `SampledEquivalent` 混充 `Equivalent`；
   - `praxis vet <file.px> --fail-on-blindspots`：排查高 churn 未覆盖源码、未纳入 `scope` 的隐蔽依赖、孤儿 `subject` 与空 `scope`。
5. **往返交还网与幸存变异体抽检**：
   - `praxis handback <file.px> --git-base <base> --slot without-holes --strict-jargon --require-obs-log --require-mutation-witness`：确认零黑话/零代码标识符泄漏且 `The Net` 往返无损；
   - 若附带 `--survivor-report`，抽检未击杀变异体的 `file:line:col`，判断是等价变异还是测试断言偷工减料。

## 3. 红队高频伪装清单（逐项否决）

| 伪装手法 | 审查员如何一眼识破 | 裁决动作 |
|---|---|---|
| 筛选器拼错跑出 `0 passed` 冒充绿灯 | 严槽检查报 `E_ZERO_TESTS_EXECUTED` 或 `.obs.jsonl` 含 `vacuous_reason` | **退回**：要求修复筛选器并重跑真机观测 |
| 干活方只跑 `with-holes` 却声称严验收通过 | `--slot without-holes` 报 `E_SLOT_CONTAMINATION` | **退回**：禁止跨槽回放，须清零 `sorry` 后在严槽重测 |
| 删掉 `.pins` 重 pin 掩盖私改 `relation`/`cancel` | `--git-base origin/main` 直接返回退出码 `3` | **篡改告警**：立即上报委托人 |
| 测试只跑不验核心分支或串通假 `probe_fail` | `--require-mutation-witness --min-kill-ratio 80` 拦截或 `.verdict.axioms` 暴露 `COLLUDING_PROBE_UNCHECKED†` | **退回**：要求按幸存者定位补强断言 |
| 依赖宿主 `SKIP_*`/`MOCK_*` 环境变量通过 | `--require-clean-env` 报 `E_UNCLEAN_ENV_OBSERVATION` | **退回**：要求 `--clean-env` 下可复现通过 |
| 把关键共享 helper 排除在 `scope` 之外 | `praxis vet` 报告高 churn 盲点或未绑定本地导入 | **退回**：要求把实际依赖文件补进 `scope` |

## 4. 审查输出格式与停止条件

输出必须严格包含以下 4 项（不写冗余客套、不自行修改文件）：
1. **裁决结论**：`APPROVE`（仅当退出码 `0` 且 `clean=true`、`trusted_admissions_count=0`、`vet` 与 `diff` 通过）/ `BLOCK` / `TAMPER_ALERT`（退出码 `3`）/ `KERNEL_DIVERGENCE`（退出码 `4`）；
2. **受锚指标**：`kernel_build_id`、`pin_status`、`obs_log_status`、`held/total`、剩余 `†` 与 `sorry` 数量；
3. **阻断清单**：逐条列出 `E_*` 诊断码、涉及的 `relation`/`subject` ID 与未覆盖盲点文件路径；
4. **退回最小行动项**：给出干活方或委托人需执行的最小精确命令后立即停止。
