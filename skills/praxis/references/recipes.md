# Praxis（PX 0.5）反模式防坑目录与机检可运行配方

本文档两部分内容均面向代理与审查员实战：
1. **红队反模式目录**：展示“看似能通过普通 CI、实则毫无约束力”的 7 类欺骗性契约及其在 Praxis 下的拦截机制；
2. **4 个机检可运行配方**：每个 `<!-- RECIPE_START:... -->` 块均由 `./devloop.sh` Gate 7 自动抽取并执行 `praxis check --strict-jargon`、`praxis handback --strict-jargon` 与 `praxis-core --cross-check`，确保范例永不过期。

---

## 一、红队反模式目录（Valid-Looking But Misleading Contracts）

| # | 反模式名称 | 典型错误写法 | 内核拦截机制与退出码 | 正确修正方式 |
|---|---|---|---|---|
| 1 | **零用例空跑假绿** | `cargo test typo_name`、`pytest -k nonexistent`、`go test -run Missing` 退出码 `0` 但 `0 passed` | `runner.rs` 降级 `Outcome::Unreadable` 并写入哈希化 `vacuous_reason`；双核报 `E_ZERO_TESTS_EXECUTED`（退出码 `1`）并 BFS 隔离下游 | 修正筛选器使至少 1 个真实断言执行，并在 `--clean-env` 下重跑 `observe` |
| 2 | **单分支弱测试 / 恒真脚本** | 测试只测快乐路径或 `assert True`，从未触及边界分支 | `--require-mutation-witness --min-kill-ratio 80` 触发 `E_NO_MUTATION_WITNESS` / `E_INSUFFICIENT_KILL_RATIO`（退出码 `1`） | 跑 `--witness-mutate --survivor-report surv.json`，按 `file:line:col` 逐条补强断言 |
| 3 | **串通假探针（Colluding `probe_fail`）** | `run="exit 0"` 永绿，配手写 `probe_fail="exit 1"` 骗过基础 `seen_red` | `.verdict.axioms` 记 `COLLUDING_PROBE_UNCHECKED†`；严格模式 `--require-mutation-witness` 直接硬拒 | 用自动源码变异目击 `--witness-mutate` 替代手工 `probe_fail` |
| 4 | **探索槽跨槽混入严验收** | 在 `--slot with-holes` 带着 `sorry` 或 `--allow-spec-edit` 跑完后直接当作正式验收 | `--slot without-holes` 触发 `E_SLOT_CONTAMINATION`（退出码 `1`）并隔离下游 | 清零所有 `sorry` 与放行开关后，在 `--slot without-holes` 重跑观测与双复核 |
| 5 | **隐藏环境变量依赖** | 宿主 shell 设了 `MOCK_API=1` 或 `SKIP_CHECKS=1` 碰巧绿灯 | `--require-clean-env` 报 `E_UNCLEAN_ENV_OBSERVATION`（退出码 `1`） | 用 `--clean-env` 隔离观测，只通过 `--allow-env` 显式放行必要变量 |
| 6 | **测试自修改被测源码** | 测试脚本在运行中临时改写 `scope` 内文件再还原或留脏 | 观测前后双算 `scope_sha256` 触发 `E_OBSERVER_MUTATED_SCOPE`（硬退出码 `3`） | 测试只读被测源码，所有临时产出写入 `/tmp` 隔离目录 |
| 7 | **隐蔽依赖逃逸 + 私改锁文件** | 把共享工具文件排除在 `scope` 外，或改完 `relation` 后删 `.pins` 重 pin | `praxis vet` 暴露高 churn / 未纳入本地导入盲点；`--git-base origin/main` 直接硬拒（退出码 `3`） | 将共享依赖补入 `scope`，规格变更走受保护分支 + `CODEOWNERS` 人工审批 |

---

## 二、4 个机检可运行配方（Verified Recipes）

### 配方 1：Rust 业务模块契约（含依赖链、真实边界与诚实留白）

<!-- RECIPE_START:rust_service -->
```px
tobe g_ledger "让账本记账服务在并发写入与重启后金额始终守恒" by=owner

relation r_balance_nonneg "任意扣款操作都不会让账户余额跌破零" {
    under=g_ledger,
    cancel="出现透支扣款导致资金资不抵债",
    source="账本核心业务约束"
}

relation r_transfer_sum "转账前后双方账户总金额严格守恒" {
    under=g_ledger,
    cancel="资金在转账过程中凭空多出或消失",
    depends=[r_balance_nonneg],
    source="账本核心业务约束"
}

relation r_crash_recovery "断电重启后未落盘事务能按既定策略恢复" {
    under=g_ledger,
    cancel="异常停机后账目出现半截记录",
    determinacy=vague,
    source="运维容灾需求"
}

subject s_balance { kind=cases, run="cargo test --offline balance_nonneg" }
subject s_transfer { kind=property, run="cargo test --offline transfer_conservation" }

claim c_balance for r_balance_nonneg { modality=cases, subject=s_balance, outcome=green, rev="v1" }
claim c_transfer for r_transfer_sum { modality=general, subject=s_transfer, outcome=green, rev="v1" }
claim c_recovery for r_crash_recovery { modality=sorry, verdict=sorry, detail="断电后选择自动回滚还是人工补录尚未拍板" }

ask a_recovery "异常停机后存在未完成转账时应自动回滚还是挂起等人工复核？" {
    under=g_ledger,
    relation=r_crash_recovery,
    options="自动回滚未完成转账 | 挂起等待人工复核",
    why="涉及资金风控口径，只能由委托人拍板"
}
```
<!-- RECIPE_END -->

### 配方 2：Python 科研数据处理管线契约

<!-- RECIPE_START:python_science -->
```px
tobe g_pipeline "让实验数据清洗与统计汇总在样本更新后结果可复现且不丢样本" by=owner

relation r_sample_count "清洗前后有效样本总数与排除原因台账完全对得上" {
    under=g_pipeline,
    cancel="样本在清洗步骤中被静默丢弃且无记录",
    source="实验统计规范"
}

relation r_summary_stable "同一批原始数据重复汇总输出的均值与区间完全一致" {
    under=g_pipeline,
    cancel="同一份数据多次运行得出漂移统计值",
    depends=[r_sample_count],
    source="实验统计规范"
}

subject s_clean { kind=cases, run="python3 -m unittest tests/test_clean.py" }
subject s_summary { kind=property, run="python3 -m unittest tests/test_summary.py" }

claim c_clean for r_sample_count { modality=cases, subject=s_clean, outcome=green, rev="v1" }
claim c_summary for r_summary_stable { modality=general, subject=s_summary, outcome=green, rev="v1" }
```
<!-- RECIPE_END -->

### 配方 3：PR 增量改动聚焦变异门禁（配合 `--diff-base origin/main`）

<!-- RECIPE_START:pr_incremental_diff -->
```px
tobe g_pr "让本次定价逻辑改动不破坏既有折扣封顶与计税规则" by=owner

relation r_discount_cap "叠加多张优惠券后的最终折扣绝不超过上限比例" {
    under=g_pr,
    cancel="优惠券叠加突破封顶导致零元购或负价",
    source="商品定价规则"
}

relation r_tax_rounding "税额按分位四舍五入后与应付总额一致" {
    under=g_pr,
    cancel="税额与应付总额差一分导致开票失败",
    depends=[r_discount_cap],
    source="税务开票规则"
}

subject s_discount { kind=cases, run="cargo test --offline discount_cap" }
subject s_tax { kind=cases, run="cargo test --offline tax_rounding" }

claim c_discount for r_discount_cap { modality=cases, subject=s_discount, outcome=green, rev="v1" }
claim c_tax for r_tax_rounding { modality=cases, subject=s_tax, outcome=green, rev="v1" }
```
<!-- RECIPE_END -->

增量观测命令示例（只针对 PR 修改行注入变异体）：
```bash
praxis observe praxis.px --subject s_discount --slot without-holes --clean-env \
  --witness-mutate --diff-base origin/main --survivor-report /tmp/surv.json --jobs 4 --rev pr-123
```

### 配方 4：受保护远端只读 CI 验收门禁

<!-- RECIPE_START:readonly_ci_gate -->
```px
tobe g_release "让发版前的核心计费契约在洁净受锚环境下全部通过双复核" by=owner

relation r_invoice_match "发版版本的账单总额与明细逐项核对无误" {
    under=g_release,
    cancel="上线版本出现账单金额错算",
    source="上线发布底线"
}

subject s_invoice { kind=cases, run="cargo test --offline invoice_match" }

claim c_invoice for r_invoice_match { modality=cases, subject=s_invoice, outcome=green, rev="release-1" }
```
<!-- RECIPE_END -->

配套只读 CI 门禁命令（放入受 `CODEOWNERS` 保护的 `.github/workflows/praxis-core.yml`）：
```bash
praxis-core praxis.px \
  --git-base origin/main \
  --slot without-holes \
  --require-obs-log \
  --require-clean-env \
  --require-mutation-witness \
  --min-kill-ratio 80 \
  --cross-check
praxis diff --base origin/main praxis.px --fail-on breaking
praxis vet praxis.px --fail-on-blindspots
```
