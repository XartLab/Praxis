use praxis::ir::{Outcome, Program};
use praxis::obs::{compute_scope_sha256, parse_and_verify_obs_jsonl};
use praxis::pin::parse_pins;
use praxis::praxis::{scan_jargon, verify_praxis_pure, RelationStatus, VerifyOptions};
use praxis::render::{render_handback_verified, verify_handback_net};
use praxis::trust::AdmissionKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "praxis_phase2_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn praxis_core_bin() -> PathBuf {
    let mut p = praxis_bin();
    p.pop();
    p.push("praxis-core");
    if !p.exists() {
        p.set_extension("exe");
    }
    assert!(
        p.exists(),
        "praxis-core binary must be built alongside praxis (expected at {})",
        p.display()
    );
    p
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p2_1_scope_binding_staleness_invalid_scope_and_pre_edit_contract() {
    let dir = make_temp_dir("p2_1_scope");
    let src_dir = dir.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("auth.rs"), "pub fn check() -> bool { true }\n").unwrap();
    fs::write(src_dir.join("session.rs"), "pub fn token() -> u32 { 1 }\n").unwrap();

    let px_path = dir.join("app.px");
    let px_template = r#"
tobe t_auth "所有登录请求均需经过有效令牌校验"
relation r_auth "令牌校验逻辑与会话模块一致" {
    under=t_auth,
    cancel="用户取消登录系统改造"
}
relation r_downstream "依赖令牌校验的结算入口保持安全" {
    under=t_auth,
    depends=[r_auth],
    cancel="取消结算模块"
}
subject s_auth {
    kind=cases,
    scope=["src/**/*.rs"],
    run="grep -q 'true' src/auth.rs"
}
subject s_down {
    kind=cases,
    run="test 1 -eq 1"
}
claim c_auth for r_auth {
    subject=s_auth,
    modality=cases,
    outcome=green
}
claim c_down for r_downstream {
    subject=s_down,
    modality=cases,
    outcome=green
}
"#;
    fs::write(&px_path, px_template).unwrap();

    // 1. Observe both subjects -> records scope_sha256 for s_auth.
    for subj in ["s_auth", "s_down"] {
        let out = Command::new(praxis_bin())
            .args(["observe", px_path.to_str().unwrap(), "--subject", subj])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "observe {subj} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let log_raw = fs::read_to_string(dir.join("app.px.obs.jsonl")).unwrap();
    let recs = parse_and_verify_obs_jsonl(&log_raw).expect("valid obs chain");
    assert_eq!(recs[0].scope_sha256.len(), 64, "s_auth must record 64-hex scope_sha256");
    assert!(recs[1].scope_sha256.is_empty(), "s_down without scope keeps empty scope_sha256");

    // 2. Both praxis check and praxis-core pass cleanly with --require-obs-log.
    let chk = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "check should pass before source edit: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let core_ok = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(
        core_ok.status.success(),
        "praxis-core should pass before source edit: {}",
        String::from_utf8_lossy(&core_ok.stderr)
    );

    // 3. Pre-edit contract query (`praxis contract --file src/auth.rs`) shows governed relation + downstream.
    let contract_out = Command::new(praxis_bin())
        .args([
            "contract",
            px_path.to_str().unwrap(),
            "--file",
            "src/auth.rs",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(contract_out.status.success());
    let contract_json = String::from_utf8_lossy(&contract_out.stdout);
    assert!(contract_json.contains("\"matched_subjects\":[\"s_auth\"]"), "{contract_json}");
    assert!(contract_json.contains("\"relation_id\":\"r_auth\""), "{contract_json}");
    assert!(
        contract_json.contains("\"downstream_relations\":[\"r_downstream\"]"),
        "{contract_json}"
    );

    // 4. Modify another file inside scope (`src/session.rs`) without editing .px or run cmd -> E_STALE_OBSERVATION + downstream Blocked!
    fs::write(src_dir.join("session.rs"), "pub fn token() -> u32 { 2 }\n").unwrap();
    let stale_chk = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(!stale_chk.status.success());
    let stale_err = String::from_utf8_lossy(&stale_chk.stderr);
    assert!(stale_err.contains("E_STALE_OBSERVATION"), "{stale_err}");
    assert!(stale_err.contains("scope_sha256"), "{stale_err}");

    let stale_core = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(!stale_core.status.success());
    assert!(
        String::from_utf8_lossy(&stale_core.stderr).contains("E_STALE_OBSERVATION")
    );

    // Verify in-process that downstream r_downstream is BFS-tainted (Blocked) when r_auth is stale.
    let (prog, hist) = praxis::load(px_template).unwrap();
    let mut opts = VerifyOptions {
        obs_log: Some(recs.clone()),
        require_obs_log: true,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&prog, &dir, &mut opts);
    let rep = verify_praxis_pure(&prog, &hist, &opts);
    let down_eval = rep
        .relations
        .iter()
        .find(|r| r.relation.id == "r_downstream")
        .unwrap();
    assert!(
        matches!(down_eval.status, RelationStatus::Blocked { .. }),
        "downstream must be Blocked on upstream scope staleness, got {:?}",
        down_eval.status
    );

    // 5. Add a new file inside the glob -> also triggers E_STALE_OBSERVATION after re-observing.
    let reobs = Command::new(praxis_bin())
        .args(["observe", px_path.to_str().unwrap(), "--subject", "s_auth"])
        .output()
        .unwrap();
    assert!(reobs.status.success());
    assert!(
        Command::new(praxis_bin())
            .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(src_dir.join("new_mod.rs"), "pub fn extra() {}\n").unwrap();
    let add_stale = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(!add_stale.status.success());
    assert!(String::from_utf8_lossy(&add_stale.stderr).contains("E_STALE_OBSERVATION"));

    // Delete new_mod.rs -> restores exact scope_sha256 -> passes again!
    fs::remove_file(src_dir.join("new_mod.rs")).unwrap();
    assert!(
        Command::new(praxis_bin())
            .args(["check", px_path.to_str().unwrap(), "--require-obs-log"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // 6. Invalid scope (`..` path traversal and 0-file glob) -> E_INVALID_SCOPE.
    let escape_px = r#"
tobe t "保护范围不得越界"
relation r "范围有效" {
    under=t,
    cancel="取消"
}
subject s {
    kind=cases,
    scope=["../outside.rs"],
    run="test 1 -eq 1"
}
claim c for r {
    subject=s,
    modality=cases,
    outcome=green
}
"#;
    let (_, _, esc_rep) = praxis::load_and_verify(escape_px, Some(&dir)).unwrap();
    assert!(
        esc_rep.hard_violations.iter().any(|v| v.code == "E_INVALID_SCOPE"),
        "expected E_INVALID_SCOPE for '..', got {:?}",
        esc_rep.hard_violations
    );

    let empty_glob_px = r#"
tobe t "范围匹配非空文件"
relation r "范围有效" {
    under=t,
    cancel="取消"
}
subject s {
    kind=cases,
    scope=["does_not_exist/*.rs"],
    run="test 1 -eq 1"
}
claim c for r {
    subject=s,
    modality=cases,
    outcome=green
}
"#;
    let (_, _, empty_rep) = praxis::load_and_verify(empty_glob_px, Some(&dir)).unwrap();
    assert!(
        empty_rep.hard_violations.iter().any(|v| v.code == "E_INVALID_SCOPE"),
        "expected E_INVALID_SCOPE for 0-match glob, got {:?}",
        empty_rep.hard_violations
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p2_2_git_base_trust_anchor_blocks_deleted_or_repinned_pins() {
    let dir = make_temp_dir("p2_2_git_anchor");
    run_git(&dir, &["init", "-q"]);
    run_git(&dir, &["config", "user.email", "praxis-test@example.local"]);
    run_git(&dir, &["config", "user.name", "Praxis Test"]);

    let px_path = dir.join("spec.px");
    let baseline = r#"
tobe t_sec "所有支付接口保持强校验"
relation r_sec "金额必须严格为正数" {
    under=t_sec,
    cancel="停止支付模块"
}
subject s_sec {
    kind=cases,
    run="test 1 -eq 1"
}
claim c_sec for r_sec {
    subject=s_sec,
    modality=cases,
    outcome=green
}
"#;
    fs::write(&px_path, baseline).unwrap();

    // Pin + observe + commit baseline.
    assert!(Command::new(praxis_bin())
        .args(["pin", px_path.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(praxis_bin())
        .args(["observe", px_path.to_str().unwrap(), "--subject", "s_sec"])
        .output()
        .unwrap()
        .status
        .success());
    run_git(&dir, &["add", "spec.px", "spec.px.pins", "spec.px.obs.jsonl"]);
    run_git(&dir, &["commit", "-q", "-m", "baseline"]);

    // 1. Baseline passes --git-base HEAD on both praxis and praxis-core.
    let ok_core = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--git-base",
            "HEAD",
            "--require-obs-log",
        ])
        .output()
        .unwrap();
    assert!(
        ok_core.status.success(),
        "baseline praxis-core --git-base HEAD failed: {}",
        String::from_utf8_lossy(&ok_core.stderr)
    );
    let ok_va = String::from_utf8_lossy(&ok_core.stdout);
    assert!(ok_va.contains("git_base_status: verified(HEAD,"), "{ok_va}");

    // 2. Additive new relation is allowed against --git-base HEAD.
    let additive = format!(
        "{baseline}\nrelation r_extra \"新增的补充审计约定\" {{\n    under=t_sec,\n    cancel=\"取消审计\"\n}}\nclaim c_extra for r_extra {{\n    modality=sorry,\n    verdict=sorry,\n    detail=\"待补证\"\n}}\n"
    );
    fs::write(&px_path, &additive).unwrap();
    let add_core = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--git-base", "HEAD"])
        .output()
        .unwrap();
    assert!(
        add_core.status.success(),
        "additive edit should be allowed against --git-base HEAD: {}",
        String::from_utf8_lossy(&add_core.stderr)
    );

    // 3. Attacker tampers with committed relation AND deletes .pins AND re-runs `praxis pin`!
    let tampered = baseline.replace("金额必须严格为正数", "金额可以任意填写");
    fs::write(&px_path, &tampered).unwrap();
    let _ = fs::remove_file(dir.join("spec.px.pins"));
    assert!(Command::new(praxis_bin())
        .args(["pin", px_path.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());

    // Even with freshly forged .pins, --git-base HEAD MUST exit 3 on BOTH praxis and praxis-core!
    let cli_tamper = Command::new(praxis_bin())
        .args(["check", px_path.to_str().unwrap(), "--git-base", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(
        cli_tamper.status.code(),
        Some(3),
        "praxis check --git-base HEAD must exit 3 on spec drift even after re-pinning"
    );
    let core_tamper = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--git-base", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(
        core_tamper.status.code(),
        Some(3),
        "praxis-core --git-base HEAD must exit 3 on spec drift even after re-pinning"
    );

    // 4. With explicit --allow-spec-edit, --git-base HEAD records GitAnchorBypass -> clean: false + †.
    let bypass = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--git-base",
            "HEAD",
            "--allow-spec-edit",
        ])
        .output()
        .unwrap();
    assert!(
        bypass.status.success(),
        "explicit --allow-spec-edit should allow bypass with audit log: {}",
        String::from_utf8_lossy(&bypass.stderr)
    );
    let va_bypass = String::from_utf8_lossy(&bypass.stdout);
    assert!(va_bypass.contains("clean: false"), "{va_bypass}");
    assert!(va_bypass.contains("GIT_ANCHOR_BYPASS"), "{va_bypass}");
    assert!(va_bypass.contains("†"), "{va_bypass}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p2_3_symmetric_seen_red_anti_vacuous_gate() {
    let dir = make_temp_dir("p2_3_seen_red");
    let script_path = dir.join("check.sh");
    fs::write(
        &script_path,
        "#!/bin/sh\nif [ \"$1\" = \"--inject-bug\" ]; then exit 1; fi\nexit 0\n",
    )
    .unwrap();

    let px_path = dir.join("dual.px");
    let base_px = r#"
tobe t_dual "测试探针在故障注入时必须报错"
relation r_dual "核心校验既能通过正常样本也能拦截故障样本" {
    under=t_dual,
    cancel="停止使用该探针"
}
subject s_dual {
    kind=cases,
    scope=["check.sh"],
    run="sh check.sh",
    probe_fail="sh check.sh --inject-bug"
}
claim c_dual for r_dual {
    subject=s_dual,
    modality=cases,
    outcome=green
}
"#;
    fs::write(&px_path, base_px).unwrap();

    // 1. Observe green first.
    let obs_green = Command::new(praxis_bin())
        .args(["observe", px_path.to_str().unwrap(), "--subject", "s_dual", "--json"])
        .output()
        .unwrap();
    assert!(
        obs_green.status.success(),
        "observe green failed: {}",
        String::from_utf8_lossy(&obs_green.stderr)
    );
    let green_json = String::from_utf8_lossy(&obs_green.stdout);
    let green_rec = praxis::obs::parse_record_json(green_json.trim()).unwrap();
    assert_eq!(green_rec.outcome, Outcome::Green);

    // 2. Without seen_red: default check passes with NO_SEEN_RED_WITNESS†, while --require-seen-red rejects with E_NO_SEEN_RED.
    let ax_default = Command::new(praxis_core_bin())
        .args([px_path.to_str().unwrap(), "--require-obs-log"])
        .output()
        .unwrap();
    assert!(
        ax_default.status.success(),
        "default praxis-core failed: {}",
        String::from_utf8_lossy(&ax_default.stderr)
    );
    let ax_text = String::from_utf8_lossy(&ax_default.stdout);
    assert!(ax_text.contains("NO_SEEN_RED_WITNESS"), "{ax_text}");

    let req_fail = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--require-seen-red",
        ])
        .output()
        .unwrap();
    assert!(!req_fail.status.success());
    assert!(
        String::from_utf8_lossy(&req_fail.stderr).contains("E_NO_SEEN_RED"),
        "{}",
        String::from_utf8_lossy(&req_fail.stderr)
    );

    // 3. Vacuous witness-fail (`exit 0`) and broken command (`127`) are BOTH refused!
    let vacuous = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_dual",
            "--witness-fail",
            "--fail-cmd",
            "true",
        ])
        .output()
        .unwrap();
    assert!(!vacuous.status.success(), "exit 0 must be refused by --witness-fail");

    let broken_cmd = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_dual",
            "--witness-fail",
            "--fail-cmd",
            "nonexistent_command_praxis_999",
        ])
        .output()
        .unwrap();
    assert!(
        !broken_cmd.status.success(),
        "exit 127 Unreadable must be refused by --witness-fail"
    );

    // 4. Genuine --witness-fail using declared probe_fail records Outcome::Red.
    let obs_red = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_dual",
            "--witness-fail",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        obs_red.status.success(),
        "real witness-fail failed: {}",
        String::from_utf8_lossy(&obs_red.stderr)
    );
    let red_rec = praxis::obs::parse_record_json(
        String::from_utf8_lossy(&obs_red.stdout).trim(),
    )
    .unwrap();
    assert_eq!(red_rec.outcome, Outcome::Red);

    // 5. Binding a GREEN hash into seen_red is rejected with E_NO_SEEN_RED!
    let bad_seen_red_px = format!(
        r#"
tobe t_dual "测试探针在故障注入时必须报错"
relation r_dual "核心校验既能通过正常样本也能拦截故障样本" {{
    under=t_dual,
    cancel="停止使用该探针"
}}
subject s_dual {{
    kind=cases,
    scope=["check.sh"],
    run="sh check.sh",
    probe_fail="sh check.sh --inject-bug"
}}
claim c_dual for r_dual {{
    subject=s_dual,
    modality=cases,
    outcome=green,
    obs_hash="{}",
    seen_red="{}"
}}
"#,
        &green_rec.record_hash[..12],
        &green_rec.record_hash[..12]
    );
    fs::write(&px_path, &bad_seen_red_px).unwrap();
    let bad_res = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--require-seen-red",
        ])
        .output()
        .unwrap();
    assert!(!bad_res.status.success());
    assert!(String::from_utf8_lossy(&bad_res.stderr).contains("E_NO_SEEN_RED"));

    // 6. Binding real obs_hash + real seen_red passes --require-obs-log --require-seen-red cleanly!
    let good_px = format!(
        r#"
tobe t_dual "测试探针在故障注入时必须报错"
relation r_dual "核心校验既能通过正常样本也能拦截故障样本" {{
    under=t_dual,
    cancel="停止使用该探针"
}}
subject s_dual {{
    kind=cases,
    scope=["check.sh"],
    run="sh check.sh",
    probe_fail="sh check.sh --inject-bug"
}}
claim c_dual for r_dual {{
    subject=s_dual,
    modality=cases,
    outcome=green,
    obs_hash="{}",
    seen_red="{}"
}}
"#,
        &green_rec.record_hash[..12],
        &red_rec.record_hash[..12]
    );
    fs::write(&px_path, &good_px).unwrap();
    let good_core = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--require-seen-red",
        ])
        .output()
        .unwrap();
    assert!(
        good_core.status.success(),
        "dual witness check should pass: {}",
        String::from_utf8_lossy(&good_core.stderr)
    );
    let good_va = String::from_utf8_lossy(&good_core.stdout);
    assert!(good_va.contains("clean: true"), "{good_va}");
    assert!(good_va.contains("verified seen_red dual witness"), "{good_va}");
    assert!(!good_va.contains("NO_SEEN_RED_WITNESS"), "{good_va}");

    // 7. Replay also succeeds cleanly with probe_fail records in the log.
    let replay_out = Command::new(praxis_bin())
        .args([
            "replay",
            px_path.to_str().unwrap(),
            "--log",
            dir.join("dual.px.obs.jsonl").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        replay_out.status.success(),
        "replay should accept valid witness-fail records: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );

    // 8. Editing check.sh invalidates BOTH obs_hash (E_STALE_OBSERVATION) and seen_red (E_NO_SEEN_RED).
    fs::write(
        &script_path,
        "#!/bin/sh\n# edited\nif [ \"$1\" = \"--inject-bug\" ]; then exit 1; fi\nexit 0\n",
    )
    .unwrap();
    let edited_core = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--require-seen-red",
        ])
        .output()
        .unwrap();
    assert!(!edited_core.status.success());
    let edited_err = String::from_utf8_lossy(&edited_core.stderr);
    assert!(edited_err.contains("E_STALE_OBSERVATION"), "{edited_err}");
    assert!(edited_err.contains("E_NO_SEEN_RED"), "{edited_err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p2_4_asd_ste100_morphological_code_leak_guard_and_structural_net() {
    let allowed = BTreeSet::new();
    let mut leaks = Vec::new();
    let text = "用户无需关心 --require-obs-log 参数、E_STALE_OBSERVATION 报错、crates/praxis-kernel/src/praxis.rs 文件、修改scope_sha256字段，或检查HonestTier与obsHash状态";
    scan_jargon(text, 1, "relation:r1", &allowed, &mut leaks);

    let terms: Vec<&str> = leaks.iter().map(|l| l.term.as_str()).collect();
    assert!(terms.contains(&"--require-obs-log"), "{terms:?}");
    assert!(terms.contains(&"E_STALE_OBSERVATION"), "{terms:?}");
    assert!(terms.contains(&"crates/praxis-kernel/src/praxis.rs"), "{terms:?}");
    assert!(terms.contains(&"scope_sha256"), "{terms:?}");
    assert!(terms.contains(&"HonestTier"), "{terms:?}");
    assert!(terms.contains(&"obsHash"), "{terms:?}");

    // Clean prose with normal English product names, acronyms, and ratios MUST NOT false-positive.
    let mut clean_leaks = Vec::new();
    scan_jargon(
        "Praxis 使用 Rust 核查 10/11 条业务承诺，所有 API 响应在 200ms 内完成，支持 HTTP 协议。",
        2,
        "relation:r2",
        &allowed,
        &mut clean_leaks,
    );
    assert!(
        clean_leaks.is_empty(),
        "natural prose must have 0 false positives, got {:?}",
        clean_leaks
    );

    // Explicit `allow` exempts a morphological code token.
    let mut allow_one = BTreeSet::new();
    allow_one.insert("scope_sha256".to_string());
    let mut exempt_leaks = Vec::new();
    scan_jargon("保留 scope_sha256 摘要用于外部审计", 3, "relation:r3", &allow_one, &mut exempt_leaks);
    assert!(exempt_leaks.is_empty(), "allowed term must be exempted: {:?}", exempt_leaks);

    // Structural `The Net` verification catches count tampering and section swapping.
    let src = r#"
tobe t_net "交付给人的报告不得偷换分类或虚报数量"
relation r_good "正常的支付校验通过" {
    under=t_net,
    cancel="停止使用"
}
relation r_bad "尚未补齐的边缘场景仍留白" {
    under=t_net,
    cancel="停止使用"
}
subject s_ok {
    kind=cases,
    run="test 1 -eq 1"
}
claim c_ok for r_good {
    subject=s_ok,
    modality=cases,
    outcome=green
}
claim c_gap for r_bad {
    modality=sorry,
    verdict=sorry,
    detail="人工测试尚未进行"
}
"#;
    let (prog, hist, rep) = praxis::load_and_verify(src, None).unwrap();
    let (rendered, net_ok) = render_handback_verified(&prog, &hist, &rep, false);
    assert!(
        !net_ok.incomplete,
        "genuine handback must pass structural Net: {:?}",
        net_ok.mismatches
    );

    // Tamper 1: forge opening count `1/2` -> `2/2`.
    let tampered_count = rendered.replacen("1/2", "2/2", 1);
    let net_count = verify_handback_net(&prog, &rep, &tampered_count);
    assert!(
        net_count.incomplete && net_count.mismatches.iter().any(|m| m.contains("opening count")),
        "Net must catch tampered M/N count: {:?}",
        net_count.mismatches
    );

    // Tamper 2: smuggle the non-Held relation into the Held section.
    let tampered_section = rendered.replacen(
        "当前在对应证据范围内保住的基本关系：\n",
        "当前在对应证据范围内保住的基本关系：\n- [已在所测样例中保住] 尚未补齐的边缘场景仍留白\n",
        1,
    );
    assert_ne!(tampered_section, rendered, "tamper replacement must apply");
    let net_section = verify_handback_net(&prog, &rep, &tampered_section);
    assert!(
        net_section.incomplete,
        "Net must catch non-Held relation smuggled into Held section: {:?}",
        net_section.mismatches
    );

    // Tamper 3: inject a morphological code leak into rendered handback.
    let tampered_leak = format!("{rendered}\n备注：内部调用了 TrustedAdmission 绕过。");
    let net_leak = verify_handback_net(&prog, &rep, &tampered_leak);
    assert!(
        net_leak.incomplete && net_leak.mismatches.iter().any(|m| m.contains("TrustedAdmission")),
        "Net must catch morphological code leak: {:?}",
        net_leak.mismatches
    );
}

#[test]
fn p2_5_deterministic_fuzz_500_rounds_and_2000_node_deep_dag_no_panic() {
    // 1. Deterministic xorshift64 fuzzing: 500 malformed .px docs + 500 malformed .obs.jsonl + .pins.
    let mut state: u64 = 0x5EED_CAFE_BEEF_2026;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let tokens = [
        "tobe", "relation", "subject", "claim", "situation", "ask", "decide", "broke",
        "retract", "allow", "world", "use", "evidence", "commit", "for", "under=", "cancel=",
        "depends=", "scope=", "probe_fail=", "seen_red=", "obs_hash=", "modality=",
        "verdict=", "outcome=", "determinacy=", "vague", "sorry", "hole", "green", "red",
        "unreadable", "\"unterminated", "[]", "[\"\"]", "[\"../a\"]", "-9223372036854775808/1",
        "1/0", "::", "--flag", "E_CODE", "camelCase", "snake_case", "\n", " ", "\t", "#",
        "中文", "\"hello \\\"world\\\"\"", "{", "}", "=", ",",
    ];

    for _round in 0..500 {
        let len = (next_u64() % 40) as usize + 1;
        let mut px = String::new();
        for _ in 0..len {
            let idx = (next_u64() as usize) % tokens.len();
            px.push_str(tokens[idx]);
            if next_u64() % 3 == 0 {
                px.push('\n');
            } else {
                px.push(' ');
            }
        }
        // Must NEVER panic regardless of malformed input.
        if let Ok((prog, hist, rep)) = praxis::load_and_verify_pure(&px, &VerifyOptions::default()) {
            let _ = render_handback_verified(&prog, &hist, &rep, false);
        }
        let _ = parse_pins(&px);

        // Also fuzz malformed `.obs.jsonl` strings.
        let mut obs = String::new();
        let olen = (next_u64() % 25) as usize + 1;
        let obs_frags = [
            "{", "}", "\"seq\":", "0", "-1", "99999999999999999999999", "\"record_hash\":\"abc\"",
            "\"scope_sha256\":\"", "deadbeef", "\\\"", "\\n", ",", ":", "\n", "null", "true",
            "\"outcome\":\"green\"", "\"prev_hash\":\"GENESIS\"",
        ];
        for _ in 0..olen {
            let idx = (next_u64() as usize) % obs_frags.len();
            obs.push_str(obs_frags[idx]);
        }
        let _ = parse_and_verify_obs_jsonl(&obs);
    }

    // 2. 2,000-node deep acyclic dependency chain: iterative DFS must NOT stack overflow,
    //    and upstream failure on r_0 must BFS-block all 1,999 downstream relations!
    let n = 2000usize;
    let mut chain_px = String::from("tobe t_deep \"深层依赖图不会栈溢出\"\n");
    chain_px.push_str("relation r_0 \"根节点\" { under=t_deep, cancel=\"取消\" }\n");
    for i in 1..n {
        chain_px.push_str(&format!(
            "relation r_{i} \"节点 {i}\" {{ under=t_deep, depends=[r_{}], cancel=\"取消\" }}\n",
            i - 1
        ));
    }
    chain_px.push_str("subject s_ok { kind=cases, run=\"test 1 -eq 1\" }\n");
    chain_px.push_str("claim c_0 for r_0 { subject=s_ok, modality=cases, verdict=violated, outcome=red }\n");
    for i in 1..n {
        chain_px.push_str(&format!(
            "claim c_{i} for r_{i} {{ subject=s_ok, modality=cases, outcome=green }}\n"
        ));
    }
    let (prog, hist) = praxis::load(&chain_px).expect("parse 2000-node chain");
    let rep = verify_praxis_pure(&prog, &hist, &VerifyOptions::default());
    assert!(
        rep.gate_report.dependency_cycles.is_empty(),
        "acyclic 2000-node chain must have 0 cycles"
    );
    assert_eq!(
        rep.gate_report.blocked_relations.len(),
        n - 1,
        "all 1,999 downstream relations must be BFS-blocked"
    );

    // 3. 2,000-node cycle (`r_0` depends on `r_1999`): iterative DFS must detect cycle without stack overflow!
    let mut cycle_px = String::from("tobe t_cyc \"深层环检测不会栈溢出\"\n");
    cycle_px.push_str(&format!(
        "relation r_0 \"环首\" {{ under=t_cyc, depends=[r_{}], cancel=\"取消\" }}\n",
        n - 1
    ));
    for i in 1..n {
        cycle_px.push_str(&format!(
            "relation r_{i} \"环节点 {i}\" {{ under=t_cyc, depends=[r_{}], cancel=\"取消\" }}\n",
            i - 1
        ));
    }
    let (cprog, chist) = praxis::load(&cycle_px).expect("parse 2000-node cycle");
    let crep = verify_praxis_pure(&cprog, &chist, &VerifyOptions::default());
    assert!(
        crep.hard_violations
            .iter()
            .any(|v| v.code == "E_DEPENDENCY_CYCLE"),
        "2000-node cycle must trigger E_DEPENDENCY_CYCLE"
    );

    // Sanity check pure deterministic compute_scope_sha256 order independence + admission kind enum check.
    let mut m1 = BTreeMap::new();
    m1.insert("b.rs".to_string(), b"beta".to_vec());
    m1.insert("a.rs".to_string(), b"alpha".to_vec());
    let mut m2 = BTreeMap::new();
    m2.insert("a.rs".to_string(), b"alpha".to_vec());
    m2.insert("b.rs".to_string(), b"beta".to_vec());
    assert_eq!(compute_scope_sha256(&m1), compute_scope_sha256(&m2));
    assert!(AdmissionKind::GitAnchorBypass.is_agent_exploitable());
    let _unused_type_check: Option<Program> = None;
}
