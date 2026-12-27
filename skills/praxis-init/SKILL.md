---
name: praxis-init
description: 面向外部仓库首次接入 Praxis（PX 0.5）的初始化技能：用最小只读脚手架建立业务契约、配置受保护远端 CI 与 CODEOWNERS 边界、体检盲点，并严格把 pin 锁定权与未决边界交还人类委托人。
---

# Praxis（PX 0.5）外部仓库接入手册

本技能适用于首次将 Praxis 接入尚未配置 `.px` 契约的外部代码库。目标是用最小成本建立**真正不可绕过的受保护只读 CI + `CODEOWNERS` 防线**，绝不造假绿灯。

## 1. 接入前红线

- 仅当委托人明确授权初始化时才写入 `praxis.px` 与 CI 模板；纯咨询或审查请求保持零写入。
- **绝不**在未跑实机测试前写 `outcome=green`；尚未验证的关系一律诚实标 `modality=sorry, verdict=sorry`。
- **绝不**私自向受保护主分支提交 `.pins` 覆盖人类审查；初始化生成的 `praxis.px` 必须经委托人确认业务语言后再由人类 `praxis pin` 并合入受保护分支。

## 2. 标准 5 步接入流程

1. **扫描仓库与语言探测**：确认构建与测试命令（Rust `cargo test`、Python `pytest`/`unittest`、Go `go test` 等）以及核心高风险源码路径。
2. **生成最小只读脚手架**：
   ```bash
   praxis init --lang <rust|python|generic>
   ```
   核对生成的三项基础件：
   - `praxis.px`：最小业务目标 `tobe`、核心 `relation`（含 `cancel`）与待填 `subject`；
   - `.github/workflows/praxis-core.yml`：只读远端 CI，在 PR 上运行 `praxis-core --git-base origin/main --slot without-holes --require-obs-log --require-clean-env --require-mutation-witness --cross-check` 并输出 SARIF 2.1.0；
   - `.github/CODEOWNERS` 片段：锁定 `*.px`、`*.pins`、`.praxis/` 仅允许人工代码所有者审批修改。
3. **用业务语言填充核心关系与源码 `scope`**：
   - `tobe`、`relation`、`cancel`、`ask` 严禁出现代码标识符或工程黑话（参考 `skills/praxis/references/recipes.md`）；
   - 为每个 `subject` 显式列出实际被测源码 `scope=[...]`（包含共享 helper 模块）；
   - 任何业务口径未定之处标记 `determinacy=vague` 并配 `ask`，不替人猜答案。
4. **本地体检与健康诊断**：
   ```bash
   praxis check praxis.px --strict-jargon
   praxis handback praxis.px --strict-jargon
   praxis vet praxis.px
   praxis doctor praxis.px
   ```
   修复所有黑话泄漏、空 `scope` 或无效路径；若存在暂未覆盖的源码盲点，如实汇报给委托人决定优先级。
5. **交还人类锁定基线**：
   - 将 `praxis.px` 的 `handback` 摘要、`praxis vet` 覆盖率以及建议开启的受保护分支规则交还委托人；
   - 待委托人认可后，由人类（或经明确授权）执行 `praxis pin praxis.px` 并合入受保护基线分支，随后转入 `praxis skill show praxis` 日常开发闭环。
