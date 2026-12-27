#![forbid(unsafe_code)]
//! Comprehensive verification & anti-gaming mutation test suite for PX 0.5.
//!
//! Directly tests every surgical gap and all 6 falsifiable mutation classes from
//! `docs/THEORY.md` Sections 4.3 and 5.2:
//!   (i)   Empty-check / vacuous-family / Lean-sorry false green
//!   (ii)  Broken-environment false red (`seen-green` gate)
//!   (iii) Modality overclaim (weak instrument claiming strong modality)
//!   (iv)  Circular derivation feeding a relation's bound `use`
//!   (v)   Silent spec, artifact, or observation-log tampering (exit code 3)
//!   (vi)  Unbound prose / `hole` / `sorry` & `axioms` trust transparency
//! Plus P1/P3 historicity (`tobe` no-`done`, selective `NeedsReread`, `broke` priority),
//! P6 deformalized `handback` (zero internal jargon), and Gap 5 live `observe` / `replay`.

use praxis::ir::Modality;
use praxis::pin::{compute_pins, verify_pins, PinDrift, EXIT_SPEC_TAMPER};
use praxis::praxis::{lean_source_contains_sorry, RelationStatus};
use praxis::render::render_handback;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn temp_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "praxis_v05_test_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn praxis_bin() -> &'static str {
    env!("CARGO_BIN_EXE_praxis")
}

// ============================================================================
// 1. P1 Syntactic & Ontological Guardrails (`tobe` no `done`, `cancel`, prop-first)
// ============================================================================

#[test]
fn p1_tobe_forbids_done_and_requires_cancel_and_proposition_before_tool() {
    // `tobe ... done` is a hard parse error.
    let err1 = praxis::load(r#"tobe g1 done "发版上线""#).unwrap_err();
    assert!(
        err1.contains("cannot have a 'done' state"),
        "expected no-done error, got: {err1}"
    );

    let err2 = praxis::load(r#"tobe g1 "发版上线" done=true"#).unwrap_err();
    assert!(err2.contains("done"), "expected no-done attr error, got: {err2}");

    // `relation` without `cancel` is a hard parse error.
    let err3 = praxis::load(
        r#"
        tobe g1 "让客户放心按单结算"
        relation r1 "重复扣款不会发生" { under=g1 }
        "#,
    )
    .unwrap_err();
    assert!(err3.contains("cancel"), "expected missing cancel error, got: {err3}");

    // `relation` with blank `cancel=""` is rejected.
    let err4 = praxis::load(
        r#"
        tobe g1 "让客户放心按单结算"
        relation r1 "重复扣款不会发生" { under=g1, cancel="   " }
        "#,
    )
    .unwrap_err();
    assert!(err4.contains("empty 'cancel'"), "got: {err4}");

    // Proposition before tool: subject without relation -> E_NO_RELATION.
    let (_, _, report) = praxis::load_and_verify(
        r#"
        subject s1 { kind=cases, run="cargo test" }
        "#,
        None,
    )
    .unwrap();
    assert!(!report.is_valid());
    assert!(report.hard_violations.iter().any(|v| v.code == "E_NO_RELATION"));
}

// ============================================================================
// 2. Mutation Class (i): Empty-Check / Vacuous-Family / Lean-Sorry False Green
// ============================================================================

#[test]
fn mutation_i_blocks_empty_check_vacuous_family_unreadable_and_lean_sorry() {
    let dir = temp_test_dir("mut_i");
    fs::write(
        dir.join("BadProof.lean"),
        "-- comment sorry is fine\n/- block sorry is fine -/\ntheorem t : True := by\n  sorry\n",
    )
    .unwrap();
    fs::write(
        dir.join("GoodProof.lean"),
        "-- sorry in comment only\n/- nested /- sorry -/ -/\ntheorem t : True := by\n  trivial\n",
    )
    .unwrap();
    fs::write(dir.join("Empty.lean"), "   \n").unwrap();

    assert!(lean_source_contains_sorry(&fs::read_to_string(dir.join("BadProof.lean")).unwrap()));
    assert!(!lean_source_contains_sorry(&fs::read_to_string(dir.join("GoodProof.lean")).unwrap()));

    let doc = r#"
        tobe g1 "账目结算不重不漏"
        relation r_noop "重放请求不会重复入账" { under=g1, cancel="同一笔单会收两次钱", source="客户要求" }
        relation r_fam "所有异常订单都会被拦住" { under=g1, cancel="坏订单混入日结", source="客户要求" }
        relation r_unread "外接对账服务超时时不乱入账" { under=g1, cancel="错把超时当成功", source="客户要求" }
        relation r_lean "余额守恒在规则下必然成立" { under=g1, cancel="账目会凭空多钱少钱", source="财务规范" }
        relation r_empty_art "模型结构完整" { under=g1, cancel="结构缺口无法被发现", source="架构约定" }

        subject s_noop { kind=cases, run="true" }
        subject s_cases { kind=cases, run="check_orders --all" }
        subject s_lean_bad { kind=proof, instrument="lean", artifact="BadProof.lean", run="lake build" }
        subject s_empty_art { kind=model, instrument="ssot", artifact="Empty.lean" }

        claim c_noop for r_noop { modality=cases, subject=s_noop, outcome=green, rev="v1" }
        claim c_vacuous for r_fam { modality=general, subject=s_cases, family=ghost_family, outcome=green, rev="v1" }
        claim c_unread for r_unread { modality=cases, subject=s_cases, outcome=unreadable, verdict=holds, rev="v1" }
        claim c_lean_bad for r_lean { modality=necessary, subject=s_lean_bad, outcome=green, rev="v1" }
        claim c_empty_art for r_empty_art { modality=model, subject=s_empty_art, outcome=green, rev="v1" }
    "#;

    let (_, _, report) = praxis::load_and_verify(doc, Some(&dir)).unwrap();
    assert!(!report.is_valid());
    let codes: Vec<&str> = report.hard_violations.iter().map(|v| v.code).collect();
    assert!(codes.contains(&"E_EMPTY_CHECK"), "codes={codes:?}");
    assert!(codes.contains(&"E_EMPTY_FAMILY"), "codes={codes:?}");
    assert!(codes.contains(&"E_UNREADABLE_AS_HOLD"), "codes={codes:?}");
    assert!(codes.contains(&"E_LEAN_SORRY"), "codes={codes:?}");
    assert!(codes.contains(&"E_EMPTY_ARTIFACT"), "codes={codes:?}");

    // Good Lean proof without sorry passes cleanly.
    let good_doc = r#"
        tobe g1 "账目结算不重不漏"
        relation r_lean "余额守恒在规则下必然成立" { under=g1, cancel="账目会凭空多钱少钱", source="财务规范" }
        subject s_lean_good { kind=proof, instrument="lean", artifact="GoodProof.lean", run="lake build" }
        claim c_lean_good for r_lean { modality=necessary, subject=s_lean_good, outcome=green, rev="v1" }
    "#;
    let (_, _, ok_rep) = praxis::load_and_verify(good_doc, Some(&dir)).unwrap();
    assert!(ok_rep.is_valid(), "violations={:?}", ok_rep.hard_violations);
    assert!(matches!(
        ok_rep.relations[0].status,
        RelationStatus::Held {
            strongest_modality: Modality::Necessary,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 3. Mutation Class (ii): Broken-Environment False Red (`seen-green` Gate)
// ============================================================================

#[test]
fn mutation_ii_blocks_broken_env_false_red_without_same_version_seen_green() {
    // Red-as-evidence with NO green baseline -> blocked.
    let no_baseline = r#"
        tobe g1 "越权导出必须被拦下"
        relation r1 "未授权访客尝试导出时会遭到拒绝" { under=g1, cancel="客户资料会外泄", source="安全要求" }
        subject s_guard { kind=cases, run="./check_export_guard.sh" }
        claim c_red for r1 { modality=cases, subject=s_guard, outcome=red, verdict=flips, rev="rev42" }
    "#;
    let (_, _, rep1) = praxis::load_and_verify(no_baseline, None).unwrap();
    assert!(!rep1.is_valid());
    assert!(rep1.hard_violations.iter().any(|v| v.code == "E_NO_SEEN_GREEN"));

    // Green baseline on a DIFFERENT revision (`rev41` vs `rev42`) -> still blocked!
    let stale_rev = r#"
        tobe g1 "越权导出必须被拦下"
        relation r1 "未授权访客尝试导出时会遭到拒绝" { under=g1, cancel="客户资料会外泄", source="安全要求" }
        subject s_guard { kind=cases, run="./check_export_guard.sh" }
        claim c_green_old for r1 { modality=cases, subject=s_guard, outcome=green, rev="rev41" }
        claim c_red for r1 { modality=cases, subject=s_guard, outcome=red, verdict=flips, rev="rev42", seen_green=c_green_old }
    "#;
    let (_, _, rep2) = praxis::load_and_verify(stale_rev, None).unwrap();
    assert!(!rep2.is_valid());
    assert!(rep2.hard_violations.iter().any(|v| v.code == "E_NO_SEEN_GREEN"));

    // Green baseline on SAME subject and SAME rev, later retracted -> blocked!
    let retracted_green = r#"
        tobe g1 "越权导出必须被拦下"
        relation r1 "未授权访客尝试导出时会遭到拒绝" { under=g1, cancel="客户资料会外泄", source="安全要求" }
        subject s_guard { kind=cases, run="./check_export_guard.sh" }
        claim c_green for r1 { modality=cases, subject=s_guard, outcome=green, rev="rev42" }
        retract c_green reason="发现基线夹具坏了"
        claim c_red for r1 { modality=cases, subject=s_guard, outcome=red, verdict=flips, rev="rev42", seen_green=c_green }
    "#;
    let (_, _, rep3) = praxis::load_and_verify(retracted_green, None).unwrap();
    assert!(!rep3.is_valid());
    assert!(rep3.hard_violations.iter().any(|v| v.code == "E_NO_SEEN_GREEN"));

    // Same-version active green baseline on the same subject -> PASSES!
    let valid_pair = r#"
        tobe g1 "越权导出必须被拦下"
        relation r1 "未授权访客尝试导出时会遭到拒绝" { under=g1, cancel="客户资料会外泄", source="安全要求" }
        subject s_guard { kind=cases, run="./check_export_guard.sh" }
        claim c_green for r1 { modality=cases, subject=s_guard, outcome=green, rev="rev42" }
        claim c_red for r1 { modality=cases, subject=s_guard, outcome=red, verdict=flips, rev="rev42", seen_green=c_green }
    "#;
    let (_, _, rep4) = praxis::load_and_verify(valid_pair, None).unwrap();
    assert!(rep4.is_valid(), "violations={:?}", rep4.hard_violations);
    assert!(rep4.relations[0].status.is_held());
}

// ============================================================================
// 4. Mutation Class (iii): Modality Overclaim Blocker
// ============================================================================

#[test]
fn mutation_iii_blocks_modality_overclaim_and_allows_valid_family_general() {
    let overclaim = r#"
        tobe g1 "批量导入不丢失任何记录"
        relation r1 "任意合法表格导入后行数一致" { under=g1, cancel="导入悄悄漏行", source="运营" }
        relation r2 "系统结构无孤立依赖" { under=g1, cancel="模块断开", source="架构" }
        subject s_case { kind=cases, run="./run_sample_import.sh" }
        subject s_model { kind=model, instrument="ssot", run="ssot verify" }

        claim c1 for r1 { modality=general, subject=s_case, outcome=green, rev="v1" }
        claim c2 for r1 { modality=necessary, subject=s_case, outcome=green, rev="v1" }
        claim c3 for r2 { modality=necessary, subject=s_model, outcome=green, rev="v1" }
    "#;
    let (_, _, rep) = praxis::load_and_verify(overclaim, None).unwrap();
    assert!(!rep.is_valid());
    assert_eq!(
        rep.hard_violations
            .iter()
            .filter(|v| v.code == "E_MODALITY_OVERCLAIM")
            .count(),
        3
    );

    // Same `kind=cases` backed by a non-empty `family` can legally claim `general` on that family;
    // `kind=model` can legally claim `model`.
    let legal = r#"
        tobe g1 "批量导入不丢失任何记录"
        relation r1 "常见表格类型导入后行数一致" { under=g1, cancel="导入悄悄漏行", source="运营" }
        relation r2 "系统结构无孤立依赖" { under=g1, cancel="模块断开", source="架构" }
        subject s_case { kind=cases, run="./run_family_imports.sh" }
        subject s_model { kind=model, instrument="ssot", run="ssot verify" }
        situation sit_utf8 "标准编码大表" { family=table_formats, rev="v1" }
        situation sit_bom "带头部标记的表格" { family=table_formats, rev="v1" }

        claim c1 for r1 { modality=general, subject=s_case, family=table_formats, outcome=green, rev="v1" }
        claim c2 for r2 { modality=model, subject=s_model, outcome=green, rev="v1" }
    "#;
    let (_, _, rep_ok) = praxis::load_and_verify(legal, None).unwrap();
    assert!(rep_ok.is_valid(), "violations={:?}", rep_ok.hard_violations);
    assert!(matches!(
        rep_ok.relations[0].status,
        RelationStatus::Held {
            strongest_modality: Modality::General,
            ..
        }
    ));
    assert!(matches!(
        rep_ok.relations[1].status,
        RelationStatus::Held {
            strongest_modality: Modality::Model,
            ..
        }
    ));
}

// ============================================================================
// 5. Mutation Class (iv): Circular Derivation Blocked Across PX 0.4 + PX 0.5
// ============================================================================

#[test]
fn mutation_iv_blocks_circular_derivation_supporting_relation() {
    let circular = r#"
        world w_safe { leak=false, raw_peak=high }
        world w_leak { leak=true, raw_peak=high }
        use safety_decision ask leak

        observe o1 raw_peak=high source="sensor"
        derive d_circ from o1 assuming w_safe -> leak=false note="calibrated assuming w_safe"

        tobe g1 "确认运行环境没有泄露风险"
        relation r_safe "当前运行环境属于安全态" { under=g1, cancel="可能把风险环境误放行", source="安全团队", use=safety_decision }
        claim c_fake for r_safe { modality=model, use=safety_decision }
    "#;
    let (_, hist, rep) = praxis::load_and_verify(circular, None).unwrap();
    assert_eq!(hist.blocked_circular.len(), 1);
    assert!(!rep.is_valid());
    assert!(
        rep.hard_violations.iter().any(|v| v.code == "E_USE_NOT_READY"),
        "expected E_USE_NOT_READY when circular derivation leaves use in BREAKDOWN, got {:?}",
        rep.hard_violations
    );
}

// ============================================================================
// 6. Historicity Fidelity (Section 5.2 #4): Selective `tobe changed` + `broke`
// ============================================================================

#[test]
fn historicity_selective_tobe_change_reread_and_broke_feedback() {
    let doc = r#"
        tobe g_pay "支持个人卡单笔即时退款" by=alice
        tobe g_audit "每笔资金变动留存不可篡改凭证" by=alice

        relation r_pay "个人卡退款三秒内到账" { under=g_pay, cancel="用户退不了款", source="alice 原话" }
        relation r_audit "每笔退款生成独立凭证编号" { under=g_audit, cancel="财务无法对账", source="财务规范" }
        relation r_notify "退款后客户收到短信通知" { under=g_audit, cancel="客户不知道已退款", source="客服" }

        subject s_pay { kind=cases, run="./test_refund.sh" }
        subject s_audit { kind=property, run="./prop_audit.sh" }
        subject s_sms { kind=cases, run="./test_sms.sh" }

        claim c1 for r_pay { modality=cases, subject=s_pay, outcome=green, rev="v1" }
        claim c2 for r_audit { modality=general, subject=s_audit, outcome=green, rev="v1" }
        claim c3 for r_notify { modality=cases, subject=s_sms, outcome=green, rev="v1" }

        # Only g_pay changes — r_pay must become NeedsReread, while r_audit under g_audit stays Held!
        tobe g_pay changed "同时支持企业对公账户与个人卡退款" because "大客户今天起要求走对公退款" by=alice

        # r_notify breaks in real usage — must override earlier c3 and surface FIRST in handback!
        broke b1 on r_notify "凌晨批量退款时短信通道限流导致漏发" by=ops at="2026-12-27"
    "#;

    let (prog, hist, rep) = praxis::load_and_verify(doc, None).unwrap();
    assert!(rep.is_valid(), "violations={:?}", rep.hard_violations);

    let r_pay = rep.relations.iter().find(|r| r.relation.id == "r_pay").unwrap();
    let r_audit = rep.relations.iter().find(|r| r.relation.id == "r_audit").unwrap();
    let r_notify = rep.relations.iter().find(|r| r.relation.id == "r_notify").unwrap();

    assert!(
        matches!(r_pay.status, RelationStatus::NeedsReread { .. }),
        "r_pay should be NeedsReread, got {:?}",
        r_pay.status
    );
    assert!(
        matches!(r_audit.status, RelationStatus::Held { ever_broke: false, .. }),
        "independent r_audit must remain Held without collateral invalidation, got {:?}",
        r_audit.status
    );
    assert!(
        matches!(r_notify.status, RelationStatus::Broken { .. }),
        "r_notify should be Broken, got {:?}",
        r_notify.status
    );

    // Handback must surface the broken relation FIRST in its opening verdict and body.
    let hb = render_handback(&prog, &hist, &rep, false);
    assert!(hb.lines().next().unwrap().contains("真实使用中破损"));
    let pos_broken = hb.find("[实践已破损]").unwrap();
    let pos_reread = hb.find("[目标已变，待重读]").unwrap();
    let pos_held = hb.find("[已保住]").unwrap();
    assert!(pos_broken < pos_reread && pos_reread < pos_held);

    // Now append a post-break claim on r_notify: status becomes Held with ever_broke=true!
    let doc_recovered = format!(
        "{doc}\nclaim c4 for r_notify {{ modality=cases, subject=s_sms, outcome=green, rev=\"v2\" }}\n"
    );
    let (prog2, hist2, rep2) = praxis::load_and_verify(&doc_recovered, None).unwrap();
    let r_notify2 = rep2
        .relations
        .iter()
        .find(|r| r.relation.id == "r_notify")
        .unwrap();
    assert!(matches!(
        r_notify2.status,
        RelationStatus::Held { ever_broke: true, .. }
    ));
    let hb2 = render_handback(&prog2, &hist2, &rep2, false);
    assert!(hb2.contains("历史曾破损"));
}

// ============================================================================
// 7. Mutation Class (vi) + P6 Zero-Jargon Handback + `ask` + `axioms`
// ============================================================================

#[test]
fn mutation_vi_unbound_prose_hole_jargon_firewall_and_clean_handback() {
    // Unbound supporting claim -> hard rejected.
    let unbound = r#"
        tobe g1 "保持客户档案完整"
        relation r1 "旧档案迁移后字段不缺失" { under=g1, cancel="历史数据丢失", source="业务方" }
        claim c_prose for r1 { modality=cases, verdict=holds, detail="我肉眼看了觉得没问题" }
    "#;
    let (_, _, rep_bad) = praxis::load_and_verify(unbound, None).unwrap();
    assert!(!rep_bad.is_valid());
    assert!(rep_bad.hard_violations.iter().any(|v| v.code == "E_UNBOUND_CLAIM"));

    // Legal hole + verifier-proposed relation + ask + jargon firewall check.
    let doc = r#"
        tobe g1 "让非技术同事一眼看懂交付边界" by=boss
        relation r_held "修改标题后原有排版不乱" { under=g1, cancel="导出文档错位", source="boss 原话" }
        relation r_hole "超长表格跨页时表头自动重复" { under=g1, cancel="打印后看不清列含义" }
        subject s_layout { kind=cases, run="./check_layout.sh" }
        claim c1 for r_held { modality=cases, subject=s_layout, outcome=green, rev="v1" }
        claim c2 for r_hole { modality=sorry, verdict=sorry, detail="尚未搭好跨页样本" }
        ask a1 "遇到超宽图片时，是自动缩小适配页宽，还是横排单独成页？" {
            under=g1,
            relation=r_held,
            options="自动缩放 | 横排成页",
            why="涉及成稿阅读取舍，核验方不能替你拍板"
        }
    "#;
    let (prog, hist, rep) = praxis::load_and_verify(doc, None).unwrap();
    assert!(rep.is_valid(), "violations={:?}", rep.hard_violations);
    assert_eq!(rep.jargon_leaks.len(), 0);

    // Axioms ledger explicitly lists: verifier-proposed source, shell correspondence,
    // sorry/hole gap, and uncommitted tobe!
    let ax_cats: Vec<&str> = rep.axioms.iter().map(|a| a.category).collect();
    assert!(ax_cats.contains(&"UNVERIFIED_SOURCE"));
    assert!(ax_cats.contains(&"SHELL_CORRESPONDENCE"));
    assert!(ax_cats.contains(&"UNBOUND_HOLE_OR_SORRY"));
    assert!(ax_cats.contains(&"UNCOMMITTED_TOBE"));

    // Default handback MUST contain zero internal jargon and MUST surface the open ask & unheld hole.
    let hb = render_handback(&prog, &hist, &rep, false);
    assert!(hb.contains("只保住了一部分"));
    assert!(hb.contains("待你拍板"));
    assert!(hb.contains("核验方代拟"));
    for banned in [
        "READY",
        "BREAKDOWN",
        "CONFLICT",
        "UNSUPPORTED",
        "INDISTINGUISHABLE",
        "MUS",
        "MCS",
        "DAG",
        "SHA-256",
        "exit code",
        "stdout",
        "stderr",
        "JSON",
    ] {
        assert!(
            !hb.contains(banned),
            "default human handback leaked internal jargon '{banned}':\n{hb}"
        );
    }

    // Jargon detection + `allow` exemption works deterministically.
    let leaky = r#"
        tobe g1 "整理数据导出"
        relation r1 "输出合法的 JSON 且不触发 panic" { under=g1, cancel="下游读取失败", source="开发" }
    "#;
    let (_, _, rep_leak) = praxis::load_and_verify(leaky, None).unwrap();
    assert_eq!(rep_leak.jargon_leaks.len(), 2);

    let exempted = format!(
        "allow \"JSON\" because \"业务接口文件格式就是 JSON\"\nallow \"panic\" because \"运维告警直接报该词\"\n{leaky}"
    );
    let (_, _, rep_ex) = praxis::load_and_verify(&exempted, None).unwrap();
    assert_eq!(rep_ex.jargon_leaks.len(), 0);
    assert_eq!(
        rep_ex
            .axioms
            .iter()
            .filter(|a| a.category == "ALLOWED_JARGON")
            .count(),
        2
    );
}

// ============================================================================
// 8. Mutation Class (v) + Gap 5 Live CLI: `pin`, Exit Code 3, `observe`, `replay`
// ============================================================================

#[test]
fn mutation_v_and_gap5_cli_pin_tamper_exit3_and_observe_replay() {
    let dir = temp_test_dir("cli_pin_obs");
    let px_path = dir.join("task.px");
    let art_path = dir.join("Spec.lean");
    let log_path = dir.join("runs.obs.jsonl");

    fs::write(&art_path, "theorem ok : True := by trivial\n").unwrap();

    let base_px = r#"
tobe g1 "保持价格计算与规格一致" by=owner
relation r1 "折扣不会把实付金额算成负数" { under=g1, cancel="出现倒贴订单", source="owner 原话" }
subject s_ok { kind=cases, run="echo ok_pass && exit 0" }
subject s_fail { kind=cases, run="echo fail_check && exit 1" }
subject s_missing { kind=cases, run="definitely_nonexistent_binary_px05_xyz" }
subject s_proof { kind=proof, instrument="lean", artifact="Spec.lean", run="echo proof_ok && exit 0" }
situation sit_normal "常规满减订单" { rev="rev1" }
claim c_ok for r1 { modality=cases, subject=s_ok, situation=sit_normal, outcome=green, rev="rev1" }
"#;
    fs::write(&px_path, base_px).unwrap();

    // 1. Create read-only pin lockfile.
    let out_pin = Command::new(praxis_bin())
        .args(["pin", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out_pin.status.success(), "pin failed: {}", String::from_utf8_lossy(&out_pin.stderr));

    // 2. Appending a new `ask` or `claim` must NOT violate existing pins (exit 0).
    let appended = format!(
        "{base_px}\nask a1 \"满减与会员券能否叠加？\" {{ under=g1, why=\"定价政策由老板决定\" }}\n"
    );
    fs::write(&px_path, &appended).unwrap();
    let out_check_ok = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out_check_ok.status.success(),
        "append should keep pins intact: {}",
        String::from_utf8_lossy(&out_check_ok.stderr)
    );

    // 3. Silently tampering with a pinned subject's `run` command MUST fail with Exit Code 3!
    let tampered_cmd = appended.replace("echo ok_pass && exit 0", "echo faked_pass && exit 0");
    fs::write(&px_path, &tampered_cmd).unwrap();
    let out_tamper1 = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out_tamper1.status.code(),
        Some(EXIT_SPEC_TAMPER as i32),
        "expected exit code 3 on silent command tamper, stderr={}",
        String::from_utf8_lossy(&out_tamper1.stderr)
    );

    // Explicit `--allow-spec-edit` overrides the readonly lock.
    let out_override = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--allow-spec-edit"])
        .output()
        .unwrap();
    assert!(out_override.status.success());

    // Restore clean file, then silently tamper with the bound on-disk `Spec.lean` artifact -> Exit Code 3!
    fs::write(&px_path, &appended).unwrap();
    fs::write(&art_path, "theorem ok : True := by sorry\n").unwrap();
    let out_tamper2 = Command::new(praxis_bin())
        .args(["handback", px_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        out_tamper2.status.code(),
        Some(EXIT_SPEC_TAMPER as i32),
        "expected exit code 3 on artifact tamper, stderr={}",
        String::from_utf8_lossy(&out_tamper2.stderr)
    );

    // Restore artifact and test live `observe` + `replay --exec`.
    fs::write(&art_path, "theorem ok : True := by trivial\n").unwrap();

    let obs_green = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_ok",
            "--situation",
            "sit_normal",
            "--log",
            log_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(obs_green.status.success());
    assert!(String::from_utf8_lossy(&obs_green.stdout).contains("outcome=green"));

    let obs_red = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_fail",
            "--rev",
            "rev1",
            "--log",
            log_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(obs_red.status.success());
    assert!(String::from_utf8_lossy(&obs_red.stdout).contains("outcome=red"));

    // Missing command (exit 127) MUST map to `outcome=unreadable`, never fake `red`!
    let obs_unreadable = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_missing",
            "--rev",
            "rev1",
            "--log",
            log_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(obs_unreadable.status.success());
    assert!(String::from_utf8_lossy(&obs_unreadable.stdout).contains("outcome=unreadable"));

    // Replay with `--exec` verifies both hash chain and live reproducibility!
    let replay_ok = Command::new(praxis_bin())
        .args([
            "replay",
            px_path.to_str().unwrap(),
            "--log",
            log_path.to_str().unwrap(),
            "--exec",
        ])
        .output()
        .unwrap();
    assert!(
        replay_ok.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_ok.stderr)
    );
    let rep_out = String::from_utf8_lossy(&replay_ok.stdout);
    assert!(rep_out.contains("REPLAY OK: 3 record(s), hash chain intact"));
    assert!(rep_out.contains("(MATCH)"));

    // Tamper with one outcome inside `.obs.jsonl` -> `replay` MUST exit with code 3!
    let raw_log = fs::read_to_string(&log_path).unwrap();
    let tampered_log = raw_log.replacen("\"outcome\":\"red\"", "\"outcome\":\"green\"", 1);
    fs::write(&log_path, tampered_log).unwrap();
    let replay_tamper = Command::new(praxis_bin())
        .args([
            "replay",
            px_path.to_str().unwrap(),
            "--log",
            log_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        replay_tamper.status.code(),
        Some(EXIT_SPEC_TAMPER as i32),
        "expected exit code 3 on tampered observation log, stderr={}",
        String::from_utf8_lossy(&replay_tamper.stderr)
    );

    // Direct library pin verification sanity check.
    let (p_orig, _) = praxis::load(base_px).unwrap();
    let pins_orig = compute_pins(&p_orig, Some(&dir));
    let (p_mod, _) = praxis::load(&tampered_cmd).unwrap();
    let pins_mod = compute_pins(&p_mod, Some(&dir));
    let drifts = verify_pins(&pins_orig, &pins_mod);
    assert!(drifts
        .iter()
        .any(|d| matches!(d, PinDrift::Modified { key, .. } if key == "subject:s_ok")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adversarial_missing_outcome_claim_retraction_decide_and_lean_sorry_observe() {
    // 1. Subject-bound claim omitting `outcome` must be rejected with E_MISSING_OUTCOME.
    let no_outcome = r#"
        tobe g1 "接口返回结构稳定"
        relation r1 "必填字段始终存在" { under=g1, cancel="客户端解析崩溃", source="前端" }
        subject s1 { kind=cases, run="./check_schema.sh" }
        claim c1 for r1 { modality=cases, subject=s1, verdict=holds, rev="v1" }
    "#;
    let (_, _, rep_miss) = praxis::load_and_verify(no_outcome, None).unwrap();
    assert!(!rep_miss.is_valid());
    assert!(rep_miss
        .hard_violations
        .iter()
        .any(|v| v.code == "E_MISSING_OUTCOME"));

    // 2. Retracting the sole supporting claim reverts relation to Unheld;
    //    human `decide` closes an open `ask`.
    let retract_and_decide = r#"
        tobe g1 "接口返回结构稳定"
        relation r1 "必填字段始终存在" { under=g1, cancel="客户端解析崩溃", source="前端" }
        subject s1 { kind=cases, run="./check_schema.sh" }
        claim c1 for r1 { modality=cases, subject=s1, outcome=green, rev="v1" }
        retract c1 reason="发现测试读取的是旧缓存"
        ask a1 "缺省字段应报错还是填默认值？" { under=g1, relation=r1, options="报错 | 默认值" }
        decide d1 on a1 by lead "严格报错，不默默填默认值"
    "#;
    let (prog, hist, rep) = praxis::load_and_verify(retract_and_decide, None).unwrap();
    assert!(rep.is_valid(), "violations={:?}", rep.hard_violations);
    assert!(matches!(rep.relations[0].status, RelationStatus::Unheld));
    assert_eq!(rep.open_asks().len(), 0);
    let hb = render_handback(&prog, &hist, &rep, false);
    assert!(hb.contains("尚无依据"));
    assert!(!hb.contains("待你拍板"));

    // 3. Live `praxis observe` on a Lean `kind=proof` artifact containing `sorry`
    //    must report `outcome=unreadable`, even if the shell command exits 0!
    let dir = temp_test_dir("lean_obs_sorry");
    fs::write(dir.join("Leaky.lean"), "theorem fake : False := by sorry\n").unwrap();
    let px = dir.join("lean.px");
    let log = dir.join("lean.obs.jsonl");
    fs::write(
        &px,
        r#"
tobe g1 "核心不变量经证明必然成立"
relation r1 "状态机永不进入非法态" { under=g1, cancel="资金状态错乱", source="规范" }
subject s_lean { kind=proof, instrument="lean", artifact="Leaky.lean", run="echo lean_ok && exit 0" }
"#,
    )
    .unwrap();
    let out = Command::new(praxis_bin())
        .args([
            "observe",
            px.to_str().unwrap(),
            "--subject",
            "s_lean",
            "--log",
            log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("outcome=unreadable"),
        "Lean sorry artifact must downgrade live observe to unreadable, got: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}
