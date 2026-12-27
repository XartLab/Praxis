#![forbid(unsafe_code)]
//! Comprehensive adversarial test suite for Praxis 0.5.0 Rattle/AnTT + SSoT hardening (M1-M7).

use praxis::diff::{diff_programs, SemanticChangeKind};
use praxis::gate::admit_program;
use praxis::ir::{Determinacy, Modality};
use praxis::pin::{compute_pins, read_pins_file, write_pins_file};
use praxis::praxis::{
    verify_praxis_pure, HonestTier, RelationStatus, VerifyOptions,
};
use praxis::render::{render_handback, render_handback_verified, verify_handback_net};
use praxis::runner::{observe_subject, read_and_verify_log};
use praxis::trust::AdmissionKind;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn praxis_bin() -> &'static str {
    env!("CARGO_BIN_EXE_praxis")
}

fn praxis_core_bin() -> PathBuf {
    let p = PathBuf::from(praxis_bin());
    let dir = p.parent().expect("target bin dir");
    let exe_name = if cfg!(windows) {
        "praxis-core.exe"
    } else {
        "praxis-core"
    };
    let core = dir.join(exe_name);
    assert!(
        core.exists(),
        "expected compiled praxis-core binary at {}",
        core.display()
    );
    core
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "praxis_hardening_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn has_leftover_tmp(dir: &Path) -> bool {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."))
}

// =========================================================================
// M1 + M2: Cryptographic obs_hash binding, freshness, read_back, praxis-core
// =========================================================================

#[test]
fn m1_m2_praxis_core_clean_obs_binding_tamper_and_stale_detection() {
    let dir = fresh_temp_dir("m1_m2");
    let artifact = dir.join("check_target.txt");
    fs::write(&artifact, "version=1\n").unwrap();

    let px_path = dir.join("spec.px");
    let log_path = dir.join("spec.px.obs.jsonl");
    let pins_path = dir.join("spec.px.pins");
    let axioms_path = dir.join("spec.verdict.axioms");

    // 1. Initial spec without obs_hash yet (observe first, then bind hash).
    let base_px = r#"
tobe g_main "确保发布产物在真机检验通过后才放行" by=owner
relation r_ok "真实命令在当前产物上稳定通过" {
    under=g_main,
    cancel="产物被改动或命令失败时仍显示已通过",
    source="owner-req"
}
subject s_ok {
    kind=cases,
    run="test -f check_target.txt",
    artifact="check_target.txt"
}
claim c_ok for r_ok {
    modality=cases,
    subject=s_ok,
    outcome=green,
    rev="v1"
}
"#;
    fs::write(&px_path, base_px).unwrap();

    // Paper-only claim MUST fail `--require-obs-log` on both `praxis` and `praxis-core`.
    let paper_check = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert_eq!(paper_check.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&paper_check.stderr).contains("E_UNVERIFIED_CLAIM_LOG"),
        "stderr={}",
        String::from_utf8_lossy(&paper_check.stderr)
    );

    // Without `--require-obs-log`, paper-only green is allowed ONLY via TrustedAdmission -> clean=false, tier=BoundedOrAttention.
    let (prog0, hist0) = praxis::load(base_px).unwrap();
    let mut opts0 = VerifyOptions::default();
    praxis::praxis::populate_artifacts_from_dir(&prog0, &dir, &mut opts0);
    let rep0 = verify_praxis_pure(&prog0, &hist0, &opts0);
    assert!(rep0.is_valid());
    assert!(!rep0.clean, "paper-only green must force clean=false");
    assert_eq!(rep0.trusted_admissions.len(), 1);
    assert_eq!(
        rep0.trusted_admissions[0].kind,
        AdmissionKind::UnloggedPaperGreen
    );
    assert_eq!(
        rep0.relations[0].honest_tier,
        HonestTier::BoundedOrAttention,
        "paper-only green must never reach VerifiedHeld"
    );

    // 2. Run real observation (`write_temp -> read_back -> atomic rename`).
    let rec = observe_subject(&prog0, "s_ok", None, Some("v1"), &dir, &dir, &log_path).unwrap();
    assert!(!has_leftover_tmp(&dir), "atomic write left .tmp file");
    let verified_log = read_and_verify_log(&log_path).unwrap();
    assert_eq!(verified_log.len(), 1);
    assert_eq!(verified_log[0].record_hash, rec.record_hash);

    // Bind `obs_hash` prefix into `.px`, then pin via atomic `write_pins_file`.
    let hash_prefix = &rec.record_hash[..12];
    let bound_px = format!(
        r#"
tobe g_main "确保发布产物在真机检验通过后才放行" by=owner
relation r_ok "真实命令在当前产物上稳定通过" {{
    under=g_main,
    cancel="产物被改动或命令失败时仍显示已通过",
    source="owner-req"
}}
subject s_ok {{
    kind=cases,
    run="test -f check_target.txt",
    artifact="check_target.txt"
}}
claim c_ok for r_ok {{
    modality=cases,
    subject=s_ok,
    outcome=green,
    obs_hash="{hash_prefix}",
    rev="v1"
}}
"#
    );
    fs::write(&px_path, &bound_px).unwrap();
    let (prog_bound, _) = praxis::load(&bound_px).unwrap();
    let pins = compute_pins(&prog_bound, Some(&dir));
    write_pins_file(&pins_path, &pins).unwrap();
    assert!(!has_leftover_tmp(&dir), "write_pins_file left .tmp file");
    let read_back_pins = read_pins_file(&pins_path).unwrap();
    assert_eq!(pins, read_back_pins);

    // 3. Independent re-checker `praxis-core` passes cleanly with `--require-obs-log` and emits `.verdict.axioms`.
    let core_ok = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--out-axioms",
            axioms_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        core_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&core_ok.stderr)
    );
    let va_disk = fs::read_to_string(&axioms_path).unwrap();
    assert!(va_disk.contains("kernel_checked: true"), "va={va_disk}");
    assert!(va_disk.contains("clean: true"), "va={va_disk}");
    assert!(va_disk.contains("trusted_admissions_count: 0"), "va={va_disk}");
    assert!(!has_leftover_tmp(&dir));

    // Also verify in-memory pure kernel reports `HonestTier::VerifiedHeld` and `log_verified = true`.
    let (prog1, hist1) = praxis::load(&bound_px).unwrap();
    let mut opts1 = VerifyOptions {
        obs_log: Some(verified_log),
        require_obs_log: true,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&prog1, &dir, &mut opts1);
    let rep1 = verify_praxis_pure(&prog1, &hist1, &opts1);
    assert!(rep1.is_valid());
    assert!(rep1.clean);
    assert!(rep1.relations[0].log_verified);
    assert_eq!(rep1.relations[0].honest_tier, HonestTier::VerifiedHeld);

    // 4. `--allow-spec-edit` records TrustedAdmission and forces `clean: false` in `praxis-core`.
    let core_bypass = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--allow-spec-edit",
        ])
        .output()
        .unwrap();
    assert_eq!(core_bypass.status.code(), Some(0));
    let bypass_out = String::from_utf8_lossy(&core_bypass.stdout);
    assert!(bypass_out.contains("clean: false"), "out={bypass_out}");
    assert!(bypass_out.contains("SPEC_EDIT_BYPASS"), "out={bypass_out}");
    assert!(bypass_out.contains("†"), "out={bypass_out}");

    // 5. Modify artifact on disk -> pin tamper (exit 3) AND even with `--allow-spec-edit`,
    // stale observation hash check MUST reject with `E_STALE_OBSERVATION` (exit 1)!
    fs::write(&artifact, "version=2-tampered\n").unwrap();
    let core_pin_tamper = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert_eq!(core_pin_tamper.status.code(), Some(3));

    let core_stale = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--allow-spec-edit",
        ])
        .output()
        .unwrap();
    assert_eq!(core_stale.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&core_stale.stderr).contains("E_STALE_OBSERVATION"),
        "stderr={}",
        String::from_utf8_lossy(&core_stale.stderr)
    );

    // 6. Restore artifact, then single-byte tamper `.obs.jsonl` -> `praxis-core` MUST exit 3!
    fs::write(&artifact, "version=1\n").unwrap();
    let orig_log = fs::read_to_string(&log_path).unwrap();
    let tampered_log = orig_log.replacen("\"exit_code\":0", "\"exit_code\":9", 1);
    fs::write(&log_path, tampered_log).unwrap();
    let core_log_tamper = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert_eq!(
        core_log_tamper.status.code(),
        Some(3),
        "stderr={}",
        String::from_utf8_lossy(&core_log_tamper.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// M3: `The Net` bidirectional handback verifier + EN/ZH jargon firewall
// =========================================================================

#[test]
fn m3_the_net_catches_omissions_overclaims_and_cn_jargon() {
    let src = r#"
tobe g_pay "确保用户发起退款后账目始终平账且不重复扣款" by=owner

relation r_ok "单笔退款后余额与流水严格一致" {
    under=g_pay,
    cancel="退款后出现账目对不上或重复扣款",
    source="owner-req"
}

relation r_gap "跨币种退款在汇率波动时仍可追溯对账" {
    under=g_pay,
    cancel="跨币种退款后账目差额找不到去向",
    source="owner-req"
}

subject s_pay { kind=cases, run="cargo test refund_ok" }
claim c_ok for r_ok { modality=cases, subject=s_pay, outcome=green, rev="r1" }
claim c_gap for r_gap { modality=sorry, verdict=sorry, detail="跨币种路径尚未核验" }

ask a_fx "跨币种退款汇率差额由平台承担还是按原币种原路退回？" {
    under=g_pay,
    relation=r_gap,
    options="平台兜底 | 原币种原路退回",
    why="涉及财务规则取舍，只能由委托人决定"
}
"#;
    let (prog, hist, report) = praxis::load_and_verify_pure(src, &VerifyOptions::default()).unwrap();
    assert!(report.is_valid());
    assert!(report.jargon_leaks.is_empty());

    // Normal rendered handback MUST pass The Net.
    let (rendered, net) = render_handback_verified(&prog, &hist, &report, false);
    assert!(net.ok && !net.incomplete, "mismatches={:?}", net.mismatches);

    // 1. Tamper rendered output by dropping the unheld relation statement -> Net MUST flag incomplete.
    let dropped_rel = rendered.replace("跨币种退款在汇率波动时仍可追溯对账", "（已省略）");
    let net_drop_rel = verify_handback_net(&prog, &report, &dropped_rel);
    assert!(net_drop_rel.incomplete);
    assert!(net_drop_rel
        .mismatches
        .iter()
        .any(|m| m.contains("E_HANDBACK_NET_MISMATCH") && m.contains("r_gap")));

    // 2. Tamper rendered output by dropping the open `ask` question -> Net MUST flag incomplete.
    let dropped_ask = rendered.replace(
        "跨币种退款汇率差额由平台承担还是按原币种原路退回？",
        "（无问题）",
    );
    let net_drop_ask = verify_handback_net(&prog, &report, &dropped_ask);
    assert!(net_drop_ask.incomplete);
    assert!(net_drop_ask
        .mismatches
        .iter()
        .any(|m| m.contains("E_HANDBACK_NET_MISMATCH") && m.contains("a_fx")));

    // 3. Inject forbidden completion overclaim phrase -> Net MUST flag incomplete.
    let overclaim = format!("{rendered}\n结论：本次任务已完成，100%通过。");
    let net_overclaim = verify_handback_net(&prog, &report, &overclaim);
    assert!(net_overclaim.incomplete);
    assert!(net_overclaim
        .mismatches
        .iter()
        .any(|m| m.contains("forbidden completion")));

    // 4. Inject unexempted Chinese internal jargon into rendered handback -> Net MUST flag incomplete.
    let cn_leak_rendered = format!("{rendered}\n备注：单测覆盖率与接口返回码正常。");
    let net_cn = verify_handback_net(&prog, &report, &cn_leak_rendered);
    assert!(net_cn.incomplete);
    assert!(net_cn
        .mismatches
        .iter()
        .any(|m| m.contains("覆盖率") || m.contains("单测") || m.contains("返回码")));

    // 5. Bilingual CN jargon firewall on author `.px` source + explicit `allow` exemption.
    let cn_jargon_src = r#"
tobe g_j "确保核心功能稳定" by=owner
relation r_j "把单测覆盖率和接口返回码全部跑通" {
    under=g_j,
    cancel="断言失败导致回归测试报错",
    source="owner-req"
}
claim c_j for r_j { modality=sorry, verdict=sorry }
"#;
    let (_, _, rep_j) = praxis::load_and_verify_pure(cn_jargon_src, &VerifyOptions::default()).unwrap();
    let leaked_terms: Vec<&str> = rep_j.jargon_leaks.iter().map(|j| j.term.as_str()).collect();
    assert!(leaked_terms.contains(&"单测"), "leaks={leaked_terms:?}");
    assert!(leaked_terms.contains(&"覆盖率"), "leaks={leaked_terms:?}");
    assert!(
        leaked_terms.contains(&"接口返回码") || leaked_terms.contains(&"返回码"),
        "leaks={leaked_terms:?}"
    );

    let exempted_src = r#"
allow "覆盖率" because "该任务本身是度量教学覆盖率"
tobe g_j "提升课程覆盖率" by=owner
relation r_j "核心课程覆盖率不下降" {
    under=g_j,
    cancel="课程覆盖率掉出目标线",
    source="owner-req"
}
claim c_j for r_j { modality=sorry, verdict=sorry }
"#;
    let (_, _, rep_ex) = praxis::load_and_verify_pure(exempted_src, &VerifyOptions::default()).unwrap();
    assert!(
        rep_ex.jargon_leaks.is_empty(),
        "explicitly allowed CN term must not leak: {:?}",
        rep_ex.jargon_leaks
    );
}

// =========================================================================
// M5: Nominal AdmittedProgram gate + BFS taint isolation + cycle rejection
// =========================================================================

#[test]
fn m5_admitted_program_bfs_taint_isolation_and_cycle_rejection() {
    // 1. Upstream A breaks -> B (depends [A]) -> C (depends [B]) are Blocked with full root_cause_chain,
    //    while unrelated branch D stays Held!
    let src = r#"
tobe g_sys "确保资金结算与通知两条链路互不静默污染" by=owner

relation r_a "上游账户余额读取不丢精度" {
    under=g_sys,
    cancel="余额读取精度丢失",
    source="owner-req"
}
relation r_b "中间结算扣款计算正确" {
    under=g_sys,
    cancel="扣款金额算错",
    depends=[r_a],
    source="owner-req"
}
relation r_c "最终对账单汇总平衡" {
    under=g_sys,
    cancel="对账单汇总不平",
    depends=[r_b],
    source="owner-req"
}
relation r_d "独立短信通知渠道稳定投递" {
    under=g_sys,
    cancel="通知渠道投递失败",
    source="owner-req"
}

subject s_a { kind=cases, run="cargo test a" }
subject s_b { kind=cases, run="cargo test b" }
subject s_c { kind=cases, run="cargo test c" }
subject s_d { kind=cases, run="cargo test d" }

claim c_a for r_a { modality=cases, subject=s_a, outcome=green, rev="r1" }
claim c_b for r_b { modality=cases, subject=s_b, outcome=green, rev="r1" }
claim c_c for r_c { modality=cases, subject=s_c, outcome=green, rev="r1" }
claim c_d for r_d { modality=cases, subject=s_d, outcome=green, rev="r1" }

broke b_a on r_a "实盘出现分位截断误差" by=ops at="2026-12-27"
"#;
    let (prog, hist, rep) = praxis::load_and_verify_pure(src, &VerifyOptions::default()).unwrap();
    assert!(rep.is_valid(), "violations={:?}", rep.hard_violations);

    let by_id: BTreeMap<&str, _> = rep
        .relations
        .iter()
        .map(|r| (r.relation.id.as_str(), r))
        .collect();

    assert!(matches!(by_id["r_a"].status, RelationStatus::Broken { .. }));
    assert_eq!(by_id["r_a"].honest_tier, HonestTier::ConfirmedViolation);

    match &by_id["r_b"].status {
        RelationStatus::Blocked { root_cause_chain } => {
            assert_eq!(root_cause_chain.len(), 2);
            assert!(root_cause_chain[0].starts_with("r_a"));
            assert_eq!(root_cause_chain[1], "r_b");
        }
        other => panic!("expected r_b Blocked, got {other:?}"),
    }
    assert_eq!(by_id["r_b"].honest_tier, HonestTier::UnverifiedOrBlocked);

    match &by_id["r_c"].status {
        RelationStatus::Blocked { root_cause_chain } => {
            assert_eq!(root_cause_chain.len(), 3);
            assert!(root_cause_chain[0].starts_with("r_a"));
            assert_eq!(root_cause_chain[1], "r_b");
            assert_eq!(root_cause_chain[2], "r_c");
        }
        other => panic!("expected r_c Blocked, got {other:?}"),
    }
    assert_eq!(by_id["r_c"].honest_tier, HonestTier::UnverifiedOrBlocked);

    // Independent branch D must stay Held (not poisoned by A).
    assert!(by_id["r_d"].status.is_held());
    assert!(rep.gate_report.admitted_relations.contains("r_d"));
    assert!(rep.gate_report.blocked_relations.contains_key("r_b"));
    assert!(rep.gate_report.blocked_relations.contains_key("r_c"));

    // Handback must visibly report blocked relations and pass The Net.
    let (hb, net) = render_handback_verified(&prog, &hist, &rep, false);
    assert!(net.ok && !net.incomplete, "net={net:?}");
    assert!(hb.contains("上游受阻，已隔离"), "hb={hb}");
    assert!(hb.contains("r_a"), "hb={hb}");

    // Direct nominal gate check: `admit_program` produces AdmittedProgram.
    let mut srcs = BTreeMap::new();
    srcs.insert("r_a".to_string(), "BROKEN".to_string());
    let admitted = admit_program(&prog, &srcs);
    assert_eq!(admitted.gate_report().blocked_relations.len(), 2);

    // 2. Dependency cycle and unknown dependency must produce hard violations.
    let bad_deps = r#"
tobe g_bad "测试依赖环拦截" by=owner
relation r_x "关系甲" { under=g_bad, cancel="甲破", depends=[r_y], source="owner" }
relation r_y "关系乙" { under=g_bad, cancel="乙破", depends=[r_x], source="owner" }
relation r_z "关系丙" { under=g_bad, cancel="丙破", depends=[r_missing], source="owner" }
"#;
    let (_, _, rep_bad) = praxis::load_and_verify_pure(bad_deps, &VerifyOptions::default()).unwrap();
    let codes: Vec<&str> = rep_bad.hard_violations.iter().map(|v| v.code).collect();
    assert!(codes.contains(&"E_DEPENDENCY_CYCLE"), "codes={codes:?}");
    assert!(codes.contains(&"E_UNKNOWN_DEPENDENCY"), "codes={codes:?}");
}

// =========================================================================
// M6: Determinacy::Vague + inquire minimal distinguishing scenario + decide
// =========================================================================

#[test]
fn m6_vague_relation_blocks_with_distinguishing_scenario_until_human_decide() {
    let base_world = r#"
world w_fast { latency=low, consistency=eventual, mode=fast_path }
world w_strict { latency=high, consistency=strong, mode=strict_path }
use u_mode ask mode probes latency consistency

tobe g_mode "确定数据同步在延迟与一致性之间的明确边界" by=owner

relation r_sync "同步策略在网络抖动时满足预期一致性边界" {
    under=g_mode,
    cancel="系统实际选择的一致性边界违背委托人预期",
    determinacy=vague,
    use=u_mode,
    source="owner-req"
}

subject s_sync { kind=cases, run="cargo test sync" }
claim c_sync for r_sync { modality=cases, subject=s_sync, outcome=green, rev="r1" }

ask a_sync "网络抖动时应优先保低延迟还是强一致？" {
    under=g_mode,
    relation=r_sync,
    options="低延迟最终一致 | 高延迟强一致",
    why="业务边界含糊，程序不能擅自替人定夺"
}
"#;
    let (prog, hist, rep) =
        praxis::load_and_verify_pure(base_world, &VerifyOptions::default()).unwrap();
    assert!(rep.is_valid(), "violations={:?}", rep.hard_violations);
    assert_eq!(rep.relations[0].relation.determinacy, Determinacy::Vague);
    assert_eq!(
        rep.relations[0].honest_tier,
        HonestTier::UnverifiedOrBlocked,
        "vague relation without human decide must never enter Held/VerifiedHeld"
    );
    match &rep.relations[0].status {
        RelationStatus::VagueUndecided {
            ask_id,
            distinguishing_scenario,
        } => {
            assert_eq!(ask_id.as_deref(), Some("a_sync"));
            let sc = distinguishing_scenario
                .as_deref()
                .expect("inquire must generate a minimal distinguishing scenario");
            assert!(
                sc.contains("latency") || sc.contains("consistency"),
                "unexpected distinguishing scenario: {sc}"
            );
        }
        other => panic!("expected VagueUndecided, got {other:?}"),
    }

    let hb = render_handback(&prog, &hist, &rep, false);
    assert!(hb.contains("边界模糊，待拍板"), "hb={hb}");
    assert!(hb.contains("最小区分场景"), "hb={hb}");

    // Once the human adds `decide`, the vague relation unlocks!
    let decided_src = format!(
        "{base_world}\ndecide d_sync on a_sync by owner \"高延迟强一致\"\n"
    );
    let (_, _, rep_dec) =
        praxis::load_and_verify_pure(&decided_src, &VerifyOptions::default()).unwrap();
    assert!(rep_dec.is_valid());
    assert!(
        rep_dec.relations[0].status.is_held(),
        "after human decide, relation should unlock to Held; got {:?}",
        rep_dec.relations[0].status
    );
}

// =========================================================================
// M6: Bidirectional semantic refinement `praxis diff` (10 categories + CLI)
// =========================================================================

#[test]
fn m6_semantic_diff_distinguishes_equivalent_sampled_refinement_weakening_breaking_and_affected() {
    let dir = fresh_temp_dir("m6_diff");
    let lean_file = dir.join("Proof.lean");
    fs::write(&lean_file, "theorem ok : 1 + 1 = 2 := rfl\n").unwrap();

    let old_src = r#"
tobe g_all "确保内核所有核心性质在演进中不退化" by=owner

relation r_formal "算术守恒具有形式证明" {
    under=g_all,
    cancel="算术守恒不成立",
    source="owner"
}
relation r_sampled "核心样例检查稳定通过" {
    under=g_all,
    cancel="核心样例失败",
    source="owner"
}
relation r_upgrade "边界保护从留白升级为已检验" {
    under=g_all,
    cancel="边界保护失效",
    source="owner"
}
relation r_weaken "高强度验证不可被悄悄降级" {
    under=g_all,
    cancel="验证范围退化为单点例子",
    source="owner"
}
relation r_downstream "依赖高强度验证的下游发布门禁" {
    under=g_all,
    cancel="上游退化时下游仍放行",
    depends=[r_weaken],
    source="owner"
}
relation r_vague_res "含糊边界经拍板后清晰" {
    under=g_all,
    cancel="边界继续含糊",
    determinacy=vague,
    source="owner"
}

subject s_lean { kind=proof, artifact="Proof.lean" }
subject s_cases { kind=cases, run="cargo test cases" }
subject s_prop { kind=property, run="cargo test prop" }

claim c_f for r_formal { modality=necessary, subject=s_lean, outcome=green, rev="v1" }
claim c_s for r_sampled { modality=cases, subject=s_cases, outcome=green, rev="v1" }
claim c_u for r_upgrade { modality=sorry, verdict=sorry }
claim c_w for r_weaken { modality=general, subject=s_prop, outcome=green, rev="v1" }
claim c_d for r_downstream { modality=cases, subject=s_cases, outcome=green, rev="v1" }
claim c_v for r_vague_res { modality=cases, subject=s_cases, outcome=green, rev="v1" }
ask a_v "边界如何定？" { under=g_all, relation=r_vague_res, options="甲 | 乙", why="需人定" }
"#;

    let new_src = r#"
tobe g_all "确保内核所有核心性质在演进中不退化" by=owner

relation r_formal "算术守恒具有形式证明" {
    under=g_all,
    cancel="算术守恒不成立",
    source="owner"
}
relation r_sampled "核心样例检查稳定通过" {
    under=g_all,
    cancel="核心样例失败",
    source="owner"
}
relation r_upgrade "边界保护从留白升级为已检验" {
    under=g_all,
    cancel="边界保护失效",
    source="owner"
}
relation r_weaken "高强度验证不可被悄悄降级" {
    under=g_all,
    cancel="验证范围退化为单点例子",
    source="owner"
}
relation r_downstream "依赖高强度验证的下游发布门禁" {
    under=g_all,
    cancel="上游退化时下游仍放行",
    depends=[r_weaken],
    source="owner"
}
relation r_vague_res "含糊边界经拍板后清晰" {
    under=g_all,
    cancel="边界继续含糊",
    determinacy=determined,
    source="owner"
}
relation r_new_vague "新增一个尚待拍板的含糊边界" {
    under=g_all,
    cancel="新边界含糊",
    determinacy=vague,
    source="owner"
}

subject s_lean { kind=proof, artifact="Proof.lean" }
subject s_cases { kind=cases, run="cargo test cases" }
subject s_prop { kind=property, run="cargo test prop" }

claim c_f for r_formal { modality=necessary, subject=s_lean, outcome=green, rev="v2" }
claim c_s for r_sampled { modality=cases, subject=s_cases, outcome=green, rev="v2" }
claim c_u for r_upgrade { modality=cases, subject=s_cases, outcome=green, rev="v2" }
claim c_w for r_weaken { modality=cases, subject=s_cases, outcome=green, rev="v2" }
claim c_d for r_downstream { modality=cases, subject=s_cases, outcome=green, rev="v2" }
claim c_v for r_vague_res { modality=cases, subject=s_cases, outcome=green, rev="v2" }
ask a_v "边界如何定？" { under=g_all, relation=r_vague_res, options="甲 | 乙", why="需人定" }
decide d_v on a_v by owner "甲"
"#;

    let (old_prog, _, old_rep) =
        praxis::load_and_verify_with_options(old_src, Some(&dir), VerifyOptions::default())
            .unwrap();
    let (new_prog, _, new_rep) =
        praxis::load_and_verify_with_options(new_src, Some(&dir), VerifyOptions::default())
            .unwrap();
    assert!(old_rep.is_valid(), "old={:?}", old_rep.hard_violations);
    assert!(new_rep.is_valid(), "new={:?}", new_rep.hard_violations);

    let d = diff_programs(&old_prog, &old_rep, &new_prog, &new_rep);
    let rel_diffs: BTreeMap<&str, _> = d
        .entries
        .iter()
        .filter(|e| e.entity_kind == "relation")
        .map(|e| (e.id.as_str(), e))
        .collect();

    assert_eq!(rel_diffs["r_formal"].kind, SemanticChangeKind::Equivalent);
    assert_eq!(
        rel_diffs["r_sampled"].kind,
        SemanticChangeKind::SampledEquivalent,
        "finite cases must be SampledEquivalent, NOT full Equivalent"
    );
    assert_eq!(rel_diffs["r_upgrade"].kind, SemanticChangeKind::Refinement);
    assert!(rel_diffs["r_upgrade"].affected_downstream.is_empty());

    assert_eq!(rel_diffs["r_weaken"].kind, SemanticChangeKind::Weakening);
    assert_eq!(
        rel_diffs["r_weaken"].affected_downstream,
        vec!["r_downstream".to_string()],
        "Weakening must propagate affected_downstream"
    );
    assert_eq!(
        rel_diffs["r_vague_res"].kind,
        SemanticChangeKind::VagueResolved
    );
    assert_eq!(rel_diffs["r_new_vague"].kind, SemanticChangeKind::Added);
    assert!(d.has_weakening);
    assert!(!d.has_breaking);

    // CLI `--fail-on weakening` exits 1, while `--fail-on breaking` exits 0.
    let old_file = dir.join("old.px");
    let new_file = dir.join("new.px");
    fs::write(&old_file, old_src).unwrap();
    fs::write(&new_file, new_src).unwrap();

    let fail_weak = Command::new(praxis_bin())
        .args([
            "diff",
            old_file.to_str().unwrap(),
            new_file.to_str().unwrap(),
            "--fail-on",
            "weakening",
        ])
        .output()
        .unwrap();
    assert_eq!(fail_weak.status.code(), Some(1));

    let ok_break = Command::new(praxis_bin())
        .args([
            "diff",
            old_file.to_str().unwrap(),
            new_file.to_str().unwrap(),
            "--fail-on",
            "breaking",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_break.status.code(), Some(0));
    let diff_json = String::from_utf8_lossy(&ok_break.stdout);
    assert!(diff_json.contains("\"SampledEquivalent\""), "json={diff_json}");
    assert!(diff_json.contains("\"r_downstream\""), "json={diff_json}");

    // Test Breaking change detection (held -> broken).
    let broken_src = format!(
        "{new_src}\nbroke b_s on r_sampled \"线上破损\" by=ops at=\"2026-12-27\"\n"
    );
    let broken_file = dir.join("broken.px");
    fs::write(&broken_file, &broken_src).unwrap();
    let fail_break = Command::new(praxis_bin())
        .args([
            "diff",
            new_file.to_str().unwrap(),
            broken_file.to_str().unwrap(),
            "--fail-on",
            "breaking",
        ])
        .output()
        .unwrap();
    assert_eq!(fail_break.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&fail_break.stderr).contains("Breaking"),
        "stderr={}",
        String::from_utf8_lossy(&fail_break.stderr)
    );

    // Confirm modality enum re-export works cleanly from root `praxis` crate.
    assert_eq!(Modality::Necessary.as_str(), "necessary");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m4_m6_cli_axioms_and_git_base_diff() {
    let dir = fresh_temp_dir("m4_m6_git");
    let px = dir.join("spec.px");
    let v1 = r#"
tobe g1 "保证关键步骤可复现" by=owner
relation r1 "步骤一稳定通过" { under=g1, cancel="步骤一失效", source="owner" }
subject s1 { kind=cases, run="cargo test step1" }
claim c1 for r1 { modality=cases, subject=s1, outcome=green, rev="v1" }
"#;
    fs::write(&px, v1).unwrap();

    // `praxis axioms --json` emits numbered assumptions and clean=false (unlogged paper claim).
    let ax_out = Command::new(praxis_bin())
        .args(["axioms", px.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(ax_out.status.code(), Some(0));
    let ax_json = String::from_utf8_lossy(&ax_out.stdout);
    assert!(ax_json.contains("\"kernel_checked\":true"), "ax={ax_json}");
    assert!(ax_json.contains("\"clean\":false"), "ax={ax_json}");
    assert!(ax_json.contains("UNLOGGED_PAPER_GREEN"), "ax={ax_json}");

    // Initialize temp git repo in /tmp and test `praxis diff --base HEAD spec.px`.
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@praxis.local"]);
    run_git(&["config", "user.name", "Praxis Test"]);
    run_git(&["add", "spec.px"]);
    run_git(&["commit", "-q", "-m", "v1"]);

    // Modify spec.px to add a new relation (purely additive, non-breaking).
    let v2 = format!(
        "{v1}\nrelation r2 \"步骤二新增保护\" {{ under=g1, cancel=\"步骤二失效\", source=\"owner\" }}\nclaim c2 for r2 {{ modality=sorry, verdict=sorry }}\n"
    );
    fs::write(&px, &v2).unwrap();

    let diff_out = Command::new(praxis_bin())
        .args(["diff", "--base", "HEAD", "spec.px", "--fail-on", "breaking"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(
        diff_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_txt.contains("SampledEquivalent"), "diff={diff_txt}");
    assert!(diff_txt.contains("Added"), "diff={diff_txt}");

    let _ = fs::remove_dir_all(&dir);
}
