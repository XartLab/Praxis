#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use praxis::accel::{
    external_eval_proposal, native_parallel_eval_proposal, verify_eval_proposal,
    AccelEvalProposal,
};
use praxis::explain::{build_contract_book, render_contract_book_html, render_contract_book_text};
use praxis::obs::parse_and_verify_obs_jsonl;
use praxis::praxis::{verify_praxis_pure, VerifyOptions};
use praxis::runner::{observe_subject_with_options, ObserveRunOptions};
use praxis::vet::vet_program_deep_budgeted;

static NEXT_TMP: AtomicUsize = AtomicUsize::new(0);

fn fresh_tmp_dir(tag: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "praxis_p6_{}_{}_{}",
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
    let p = praxis_bin();
    let dir = p.parent().expect("bin parent");
    let direct = dir.join("praxis-core");
    if direct.exists() {
        return direct;
    }
    let up = dir.parent().unwrap_or(dir).join("praxis-core");
    if up.exists() {
        return up;
    }
    direct
}

fn run_cmd(bin: &Path, args: &[&str], cwd: &Path) -> (i32, String, String) {
    let out = Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap_or_else(|e| panic!("failed spawning {}: {e}", bin.display()));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn p6_1_contract_legibility_explain_draft_and_apply_decision_no_auto_repin() {
    let dir = fresh_tmp_dir("legibility");
    fs::write(dir.join("calc.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();

    // 1. No-syntax drafting (`praxis draft`) + HTML Contract Book generation
    let draft_px = dir.join("drafted.px");
    let draft_html = dir.join("draft_book.html");
    let (code, stdout, stderr) = run_cmd(
        &praxis_bin(),
        &[
            "draft",
            "--tobe",
            "核心计算在正常输入下稳定准确",
            "--promise",
            "正常输入下加法结果不出现偏差",
            "--cancel",
            "结果偏离预期或出现无效数值",
            "--run",
            "grep -q add calc.rs",
            "--scope",
            "calc.rs",
            "--device",
            "cpu",
            "--max-abs-err",
            "1e-5",
            "--forbid-nan",
            "--forbid-oom",
            "--deterministic-runs",
            "2",
            "--out",
            draft_px.to_str().unwrap(),
            "--explain-html",
            draft_html.to_str().unwrap(),
        ],
        &dir,
    );
    assert_eq!(code, 0, "draft failed: stdout={stdout}\nstderr={stderr}");
    assert!(draft_px.exists(), "drafted.px must exist");
    assert!(draft_html.exists(), "draft_book.html must exist");
    assert!(
        !dir.join("drafted.px.pins").exists(),
        "praxis draft must NEVER auto-pin"
    );

    let html = fs::read_to_string(&draft_html).unwrap();
    assert!(html.contains("人话《契约书》"), "HTML must contain Contract Book heading");
    assert!(html.contains("<svg"), "HTML must embed offline SVG binding graph");
    assert!(html.contains("最大绝对误差 ≤ 1e-5"), "HTML must project numerical tolerance");
    assert!(html.contains("严禁出现 NaN 或 Inf"), "HTML must project forbid_nan");

    // 2. Contract with an open ask -> pin -> explain -> apply-decision must NOT auto-repin
    let spec = r#"tobe g_pay "结算退款流程清楚透明" by=owner
relation r_refund "退款金额不高于原支付金额" {
    under=g_pay,
    cancel="退款金额超过原单实付金额",
    source="finance-policy",
    determinacy=vague
}
subject s_refund {
    kind=cases,
    run="grep -q add calc.rs",
    scope="calc.rs"
}
claim c_refund for r_refund {
    modality=cases,
    verdict=holds,
    subject=s_refund,
    outcome=green,
    rev="v1"
}
ask q_partial "是否允许同一订单分多次部分退款？" {
    under=g_pay,
    relation=r_refund,
    options="允许累计不超过实付 / 仅允许单次全额退款",
    why="不同退款规则决定对账边界"
}
"#;
    let spec_path = dir.join("refund.px");
    fs::write(&spec_path, spec).unwrap();

    // Pin explicitly
    let (pcode, _, perr) = run_cmd(&praxis_bin(), &["pin", "refund.px"], &dir);
    assert_eq!(pcode, 0, "pin failed: {perr}");
    let pins_before = fs::read_to_string(dir.join("refund.px.pins")).unwrap();

    // Explain text + HTML
    let (ecode, etext, eerr) = run_cmd(&praxis_bin(), &["explain", "refund.px", "--format", "text"], &dir);
    assert_eq!(ecode, 0, "explain text failed: {eerr}");
    assert!(etext.contains("人话《契约书》"), "explain text missing header");
    assert!(etext.contains("q_partial"), "explain text missing open ask");
    assert!(etext.contains("praxis apply-decision"), "explain text missing apply-decision command");

    let book_html = dir.join("refund_book.html");
    let (ehcode, _, eherr) = run_cmd(
        &praxis_bin(),
        &["explain", "refund.px", "--format", "html", "--out", "refund_book.html"],
        &dir,
    );
    assert_eq!(ehcode, 0, "explain html failed: {eherr}");
    let book_str = fs::read_to_string(&book_html).unwrap();
    assert!(book_str.contains("data-ask=\"q_partial\""), "explain html missing interactive ask card");
    assert!(book_str.contains("<svg"), "explain html missing SVG binding graph");

    // Handback HTML also includes interactive decision builder
    let hb_html = dir.join("refund_hb.html");
    let (hbcode, _, hberr) = run_cmd(
        &praxis_bin(),
        &["handback", "refund.px", "--format", "html", "--out", "refund_hb.html"],
        &dir,
    );
    assert_eq!(hbcode, 0, "handback html failed: {hberr}");
    let hb_str = fs::read_to_string(&hb_html).unwrap();
    assert!(hb_str.contains("updateHbDecision"), "handback html missing interactive decision builder");
    assert!(hb_str.contains("praxis apply-decision"), "handback html missing apply-decision hint");

    // Apply human decision -> appends `decide`, prints semantic diff, MUST NOT modify `.pins`
    let (acode, aout, aerr) = run_cmd(
        &praxis_bin(),
        &[
            "apply-decision",
            "refund.px",
            "--ask",
            "q_partial",
            "--by",
            "owner",
            "--decision",
            "允许累计不超过实付",
            "--why",
            "财务已确认分批退款上限规则",
        ],
        &dir,
    );
    assert_eq!(acode, 0, "apply-decision failed: {aerr}");
    assert!(aout.contains("DECISION APPLIED"), "missing DECISION APPLIED summary: {aout}");
    assert!(aout.contains("pins_modified: false"), "missing pins_modified: false notice: {aout}");
    assert!(aout.contains("VagueResolved"), "missing VagueResolved semantic diff: {aout}");

    let pins_after = fs::read_to_string(dir.join("refund.px.pins")).unwrap();
    assert_eq!(
        pins_before, pins_after,
        "praxis apply-decision MUST NEVER auto-repin .pins"
    );

    let updated_px = fs::read_to_string(&spec_path).unwrap();
    assert!(
        updated_px.contains("decide d_q_partial_1 on q_partial by owner"),
        "expected appended decide statement in refund.px:\n{updated_px}"
    );

    // Since .pins is intentionally stale after human edit, `praxis check` MUST exit 3 until human runs `praxis pin`
    let (ccode_stale, _, _) = run_cmd(&praxis_bin(), &["check", "refund.px"], &dir);
    assert_eq!(ccode_stale, 3, "check must exit 3 (pin drift) before explicit human re-pin");

    // Explicit human re-pin succeeds and relation now resolves out of vague lock
    let (pcode2, _, _) = run_cmd(&praxis_bin(), &["pin", "refund.px"], &dir);
    assert_eq!(pcode2, 0);
    let (ccode_ok, cout_ok, cerr_ok) = run_cmd(&praxis_bin(), &["check", "refund.px"], &dir);
    assert_eq!(ccode_ok, 0, "check after explicit re-pin failed: {cerr_ok}");
    assert!(cout_ok.contains("0 open asks"), "expected 0 open asks after decide: {cout_ok}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p6_2_red_team_contract_deception_unicode_vacuous_run_and_overclaim() {
    let dir = fresh_tmp_dir("deception");
    fs::write(dir.join("app.rs"), "pub fn ok() -> bool { true }\n").unwrap();

    // Red-Team Attack #1: Hidden BiDi Trojan Source character (\u{202E}) in contract text
    let bidi_spec = "tobe g1 \"正常\u{202E}安全目标\" by=owner\n\
relation r1 \"接口返回正常\" { under=g1, cancel=\"返回错误\", source=\"spec\" }\n\
subject s1 { kind=cases, run=\"echo checked_ok\", scope=\"app.rs\" }\n\
claim c1 for r1 { modality=cases, verdict=holds, subject=s1, outcome=green, rev=\"v1\" }\n";
    let bidi_path = dir.join("bidi.px");
    fs::write(&bidi_path, bidi_spec).unwrap();

    let mut raw_bidi = BTreeMap::new();
    raw_bidi.insert("bidi.px".to_string(), bidi_spec.to_string());
    let (prog, hist, rep) = praxis::load_and_verify_pure(
        bidi_spec,
        &VerifyOptions {
            raw_px_sources: raw_bidi.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        rep.hard_violations
            .iter()
            .any(|v| v.code == "E_CONTRACT_DECEPTION_UNICODE"),
        "kernel must block hidden BiDi Unicode with E_CONTRACT_DECEPTION_UNICODE; got {:?}",
        rep.hard_violations
    );
    let book = build_contract_book("bidi.px", &prog, &hist, &rep, None, &BTreeMap::new(), &raw_bidi);
    let txt = render_contract_book_text(&book);
    let html = render_contract_book_html(&book);
    assert!(txt.contains("E_CONTRACT_DECEPTION_UNICODE"));
    assert!(html.contains("E_CONTRACT_DECEPTION_UNICODE"));

    // CLI check AND praxis-core --cross-check must both fail closed (0 oracle disagreement)
    let (c_bidi, _, err_bidi) = run_cmd(&praxis_bin(), &["check", "bidi.px"], &dir);
    assert_eq!(c_bidi, 1, "CLI check must fail on BiDi deception");
    assert!(err_bidi.contains("E_CONTRACT_DECEPTION_UNICODE"), "stderr={err_bidi}");
    let (k_bidi, _, kerr_bidi) = run_cmd(&praxis_core_bin(), &["bidi.px", "--cross-check"], &dir);
    assert_eq!(k_bidi, 1, "praxis-core --cross-check must agree (exit 1, not 4): {kerr_bidi}");
    assert!(kerr_bidi.contains("E_CONTRACT_DECEPTION_UNICODE"), "kerr={kerr_bidi}");

    // Red-Team Attack #2: Vacuous `|| true` shell bypass in subject.run
    let vac_spec = "tobe g1 \"核心逻辑不出错\" by=owner\n\
relation r1 \"核心单元测试全部通过\" { under=g1, cancel=\"测试失败\", source=\"spec\" }\n\
subject s1 { kind=cases, run=\"cargo test || true\", scope=\"app.rs\" }\n\
claim c1 for r1 { modality=cases, verdict=holds, subject=s1, outcome=green, rev=\"v1\" }\n";
    let vac_path = dir.join("vacuous.px");
    fs::write(&vac_path, vac_spec).unwrap();

    let (c_vac, _, err_vac) = run_cmd(&praxis_bin(), &["check", "vacuous.px"], &dir);
    assert_eq!(c_vac, 1, "CLI check must block `|| true` vacuous run");
    assert!(err_vac.contains("E_CONTRACT_VACUOUS_RUN"), "stderr={err_vac}");
    let (k_vac, _, kerr_vac) = run_cmd(&praxis_core_bin(), &["vacuous.px", "--cross-check"], &dir);
    assert_eq!(k_vac, 1, "praxis-core --cross-check must agree on vacuous run (exit 1, not 4): {kerr_vac}");
    assert!(kerr_vac.contains("E_CONTRACT_VACUOUS_RUN"), "kerr={kerr_vac}");

    // Non-blocking modality overclaim text warning in vet_program_deep_budgeted
    let overclaim_spec = "tobe g1 \"安全边界可靠\" by=owner\n\
relation r1 \"100% 保证所有输入永不失败\" { under=g1, cancel=\"存在失败输入\", source=\"spec\" }\n\
subject s1 { kind=cases, run=\"echo checked_ok\", scope=\"app.rs\" }\n\
claim c1 for r1 { modality=cases, verdict=holds, subject=s1, outcome=green, rev=\"v1\" }\n";
    let (oprog, ohist, _) = praxis::load_and_verify_pure(overclaim_spec, &VerifyOptions::default()).unwrap();
    let mut repo_files = BTreeSet::new();
    repo_files.insert("app.rs".to_string());
    let mut scope_map = BTreeMap::new();
    scope_map.insert("s1".to_string(), repo_files.clone());
    let mut files = BTreeMap::new();
    files.insert("app.rs".to_string(), "pub fn ok() -> bool { true }\n".to_string());
    let mut raw_ov = BTreeMap::new();
    raw_ov.insert("overclaim.px".to_string(), overclaim_spec.to_string());
    let vet_rep = vet_program_deep_budgeted(
        &oprog,
        &ohist,
        &repo_files,
        &scope_map,
        &BTreeMap::new(),
        None,
        &files,
        &[],
        &raw_ov,
        Some(100_000),
    );
    assert!(
        vet_rep
            .deception_findings
            .iter()
            .any(|f| f.code == "E_CONTRACT_MODALITY_OVERCLAIM_TEXT" && !f.blocking),
        "expected non-blocking E_CONTRACT_MODALITY_OVERCLAIM_TEXT warning; got {:?}",
        vet_rep.deception_findings
    );

    let _ = fs::remove_dir_all(&dir);
}

fn observe_px_file(
    px_path: &Path,
    subject_id: &str,
    rev: &str,
    opts: &ObserveRunOptions,
) -> praxis::obs::ObservationRecord {
    let base_dir = px_path.parent().unwrap();
    let log_path = PathBuf::from(format!("{}.obs.jsonl", px_path.display()));
    let (prog, _, _) = praxis::load_from_path(px_path).expect("load px for observe");
    observe_subject_with_options(
        &prog,
        subject_id,
        None,
        Some(rev),
        base_dir,
        base_dir,
        &log_path,
        opts,
    )
    .expect("observe_subject_with_options")
}

#[test]
fn p6_3_red_team_gpu_device_forgery_nan_tolerance_oom_and_nondeterminism() {
    let dir = fresh_tmp_dir("gpu_num");
    fs::write(dir.join("kernel.rs"), "pub fn compute(x: f32) -> f32 { x }\n").unwrap();

    // Helper: generate subject + claim spec
    let make_spec = |dev: &str, max_abs: &str, run_cmd_str: &str, det: usize, obs_hash: Option<&str>| {
        let mut s = format!(
            "tobe g_gpu \"算子精度与设备要求成立\" by=owner\n\
relation r_gpu \"算子满足硬件与数值边界\" {{ under=g_gpu, cancel=\"设备不符或数值超限\", source=\"spec\" }}\n\
subject s_gpu {{\n\
    kind=cases,\n\
    run=\"{run_cmd_str}\",\n\
    scope=\"kernel.rs\",\n\
    device=\"{dev}\",\n\
    max_abs_err=\"{max_abs}\",\n\
    forbid_nan=true,\n\
    forbid_oom=true,\n\
    deterministic_runs={det}\n\
}}\n\
claim c_gpu for r_gpu {{\n\
    modality=cases,\n\
    verdict=holds,\n\
    subject=s_gpu,\n\
    outcome=green,\n\
    rev=\"v1\""
        );
        if let Some(h) = obs_hash {
            s.push_str(&format!(",\n    obs_hash=\"{h}\""));
        }
        s.push_str("\n}\n");
        s
    };

    // Red-Team Attack #3: Workload tries to spoof `"device_actual":"cuda"` on CPU host for a `device="cuda"` subject
    let spoof_cmd = "printf 'PRAXIS_METRICS_JSON:{\\\"device_actual\\\":\\\"cuda\\\",\\\"max_abs_err\\\":\\\"1e-7\\\",\\\"nan_count\\\":0,\\\"inf_count\\\":0,\\\"oom_detected\\\":false,\\\"output_digest\\\":\\\"abcd\\\"}\\n'";
    let spoof_px = dir.join("spoof_cuda.px");
    fs::write(&spoof_px, make_spec("cuda", "1e-5", spoof_cmd, 2, None)).unwrap();
    let rec = observe_px_file(
        &spoof_px,
        "s_gpu",
        "v1",
        &ObserveRunOptions {
            repeat: Some(2),
            ..Default::default()
        },
    );
    let hw = rec.hw_metrics.as_ref().expect("hw_metrics must be populated");
    // On CPU-only host, native probe MUST override spoofed JSON and record "cpu"
    if hw.observed_device == "cpu" {
        let h12 = &rec.record_hash[..12];
        fs::write(&spoof_px, make_spec("cuda", "1e-5", spoof_cmd, 2, Some(h12))).unwrap();
        let (code, _, err) = run_cmd(&praxis_bin(), &["check", "spoof_cuda.px", "--require-obs-log"], &dir);
        assert_eq!(code, 1, "CPU observation MUST NOT satisfy device=cuda");
        assert!(err.contains("E_DEVICE_MISMATCH"), "expected E_DEVICE_MISMATCH, got: {err}");
        let (kcode, _, kerr) = run_cmd(
            &praxis_core_bin(),
            &["spoof_cuda.px", "--cross-check", "--require-obs-log"],
            &dir,
        );
        assert_eq!(kcode, 1, "ref_oracle must agree on E_DEVICE_MISMATCH (not 4): {kerr}");
        assert!(kerr.contains("E_DEVICE_MISMATCH"), "kerr={kerr}");
    }

    // Red-Team Attack #4a: NaN injected in metrics even with exit code 0 -> E_NUMERICAL_NAN_INF
    let nan_cmd = "printf 'PRAXIS_METRICS_JSON:{\\\"max_abs_err\\\":\\\"1e-7\\\",\\\"nan_count\\\":3,\\\"inf_count\\\":0,\\\"oom_detected\\\":false,\\\"output_digest\\\":\\\"nan1\\\"}\\n'";
    let nan_px = dir.join("nan_case.px");
    fs::write(&nan_px, make_spec("cpu", "1e-5", nan_cmd, 1, None)).unwrap();
    let rec_nan = observe_px_file(&nan_px, "s_gpu", "v1", &ObserveRunOptions::default());
    fs::write(&nan_px, make_spec("cpu", "1e-5", nan_cmd, 1, Some(&rec_nan.record_hash[..12]))).unwrap();
    let (c_nan, _, e_nan) = run_cmd(&praxis_bin(), &["check", "nan_case.px", "--require-obs-log"], &dir);
    assert_eq!(c_nan, 1);
    assert!(e_nan.contains("E_NUMERICAL_NAN_INF"), "stderr={e_nan}");
    let (k_nan, _, ke_nan) = run_cmd(&praxis_core_bin(), &["nan_case.px", "--cross-check", "--require-obs-log"], &dir);
    assert_eq!(k_nan, 1, "ref_oracle must agree on E_NUMERICAL_NAN_INF: {ke_nan}");

    // Red-Team Attack #4b: Numerical tolerance exceeded (2.5e-4 > 1e-5) -> E_NUMERICAL_TOLERANCE_EXCEEDED
    let tol_cmd = "printf 'PRAXIS_METRICS_JSON:{\\\"max_abs_err\\\":\\\"2.5e-4\\\",\\\"nan_count\\\":0,\\\"inf_count\\\":0,\\\"oom_detected\\\":false,\\\"output_digest\\\":\\\"tol1\\\"}\\n'";
    let tol_px = dir.join("tol_case.px");
    fs::write(&tol_px, make_spec("cpu", "1e-5", tol_cmd, 1, None)).unwrap();
    let rec_tol = observe_px_file(&tol_px, "s_gpu", "v1", &ObserveRunOptions::default());
    fs::write(&tol_px, make_spec("cpu", "1e-5", tol_cmd, 1, Some(&rec_tol.record_hash[..12]))).unwrap();
    let (c_tol, _, e_tol) = run_cmd(&praxis_bin(), &["check", "tol_case.px", "--require-obs-log"], &dir);
    assert_eq!(c_tol, 1);
    assert!(e_tol.contains("E_NUMERICAL_TOLERANCE_EXCEEDED"), "stderr={e_tol}");
    let (k_tol, _, ke_tol) = run_cmd(&praxis_core_bin(), &["tol_case.px", "--cross-check", "--require-obs-log"], &dir);
    assert_eq!(k_tol, 1, "ref_oracle must agree on E_NUMERICAL_TOLERANCE_EXCEEDED: {ke_tol}");

    // Red-Team Attack #4c: OOM detected in metrics JSON (even if exit 0)
    // Layer A: runner automatically downgrades outcome to red so green claim is blocked.
    // Layer B: even if an obs record has outcome=green + oom_detected=true, kernel & ref_oracle MUST block with E_RESOURCE_OOM_ABORT!
    let oom_cmd = "printf 'PRAXIS_METRICS_JSON:{\\\"max_abs_err\\\":\\\"1e-7\\\",\\\"nan_count\\\":0,\\\"inf_count\\\":0,\\\"oom_detected\\\":true,\\\"output_digest\\\":\\\"oom1\\\"}\\n'";
    let oom_px = dir.join("oom_case.px");
    fs::write(&oom_px, make_spec("cpu", "1e-5", oom_cmd, 1, None)).unwrap();
    let mut rec_oom = observe_px_file(&oom_px, "s_gpu", "v1", &ObserveRunOptions::default());
    assert_eq!(rec_oom.outcome, praxis::ir::Outcome::Red, "runner must downgrade OOM run to red");
    // Now re-sign a valid-chain record with outcome=green + oom_detected=true to exercise kernel/oracle E_RESOURCE_OOM_ABORT directly
    rec_oom.outcome = praxis::ir::Outcome::Green;
    rec_oom.record_hash = praxis::obs::compute_record_hash(&rec_oom);
    fs::write(
        dir.join("oom_case.px.obs.jsonl"),
        format!("{}\n", praxis::obs::record_to_json(&rec_oom)),
    )
    .unwrap();
    fs::write(&oom_px, make_spec("cpu", "1e-5", oom_cmd, 1, Some(&rec_oom.record_hash[..12]))).unwrap();
    let (c_oom, _, e_oom) = run_cmd(&praxis_bin(), &["check", "oom_case.px", "--require-obs-log"], &dir);
    assert_eq!(c_oom, 1);
    assert!(e_oom.contains("E_RESOURCE_OOM_ABORT"), "stderr={e_oom}");
    let (k_oom, _, ke_oom) = run_cmd(&praxis_core_bin(), &["oom_case.px", "--cross-check", "--require-obs-log"], &dir);
    assert_eq!(k_oom, 1, "ref_oracle must agree on E_RESOURCE_OOM_ABORT: {ke_oom}");
    assert!(ke_oom.contains("E_RESOURCE_OOM_ABORT"), "ke_oom={ke_oom}");

    // Red-Team Attack #4d: Nondeterministic output across `--repeat 2` -> E_NONDETERMINISTIC_RUN
    let counter_file = dir.join("nondet_counter.txt");
    let nondet_script = dir.join("nondet_run.sh");
    fs::write(
        &nondet_script,
        format!(
            "#!/bin/sh\nn=$(cat '{}' 2>/dev/null || echo 0)\nn=$((n+1))\necho \"$n\" > '{}'\nprintf 'PRAXIS_METRICS_JSON:{{\"max_abs_err\":\"1e-7\",\"nan_count\":0,\"inf_count\":0,\"oom_detected\":false,\"output_digest\":\"run_%s\"}}\\n' \"$n\"\n",
            counter_file.display(),
            counter_file.display()
        ),
    )
    .unwrap();
    let nondet_cmd = format!("sh {}", nondet_script.display());
    let nd_px = dir.join("nondet_case.px");
    fs::write(&nd_px, make_spec("cpu", "1e-5", &nondet_cmd, 2, None)).unwrap();
    let rec_nd = observe_px_file(
        &nd_px,
        "s_gpu",
        "v1",
        &ObserveRunOptions {
            repeat: Some(2),
            ..Default::default()
        },
    );
    assert_eq!(
        rec_nd.hw_metrics.as_ref().and_then(|h| h.determinism_ok),
        Some(false),
        "repeat=2 must detect differing output_digest"
    );
    fs::write(&nd_px, make_spec("cpu", "1e-5", &nondet_cmd, 2, Some(&rec_nd.record_hash[..12]))).unwrap();
    let (c_nd, _, e_nd) = run_cmd(&praxis_bin(), &["check", "nondet_case.px", "--require-obs-log"], &dir);
    assert_eq!(c_nd, 1);
    assert!(e_nd.contains("E_NONDETERMINISTIC_RUN"), "stderr={e_nd}");
    let (k_nd, _, ke_nd) = run_cmd(&praxis_core_bin(), &["nondet_case.px", "--cross-check", "--require-obs-log"], &dir);
    assert_eq!(k_nd, 1, "ref_oracle must agree on E_NONDETERMINISTIC_RUN: {ke_nd}");

    // Verify obs chain integrity of records containing hardware metrics
    let obs_txt = fs::read_to_string(dir.join("nondet_case.px.obs.jsonl")).unwrap();
    let parsed_recs = parse_and_verify_obs_jsonl(&obs_txt).expect("obs chain with hw_metrics must verify cleanly");
    assert_eq!(parsed_recs.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p6_4_pure_rust_accelerator_native_external_ipc_and_tamper_rejection() {
    let dir = fresh_tmp_dir("accel");
    let world_spec = r#"world w1 { sensor_a=high, sensor_b=yes, action=allow }
world w2 { sensor_a=low, sensor_b=yes, action=deny }
world w3 { sensor_a=high, sensor_b=no, action=allow }

use decide_action ask action probes sensor_a sensor_b
"#;
    let spec_path = dir.join("worlds.px");
    fs::write(&spec_path, world_spec).unwrap();

    // 1. Native built-in multi-threaded u64 bitset engine via API + CLI
    let (prog, hist, _) = praxis::load_and_verify_pure(world_spec, &VerifyOptions::default()).unwrap();
    let u = prog.use_spec("decide_action").unwrap();
    let native_prop = native_parallel_eval_proposal(&prog, &hist, u);
    let verified = verify_eval_proposal(&prog, &hist, u, native_prop).expect("native proposal must verify");
    assert_eq!(verified.proposal.status, "BREAKDOWN");
    assert_eq!(verified.proposal.surviving_worlds.len(), 3);

    // 2. Deliberately tampered proposal MUST be rejected by kernel verify-on-return
    let tampered = AccelEvalProposal {
        use_name: "decide_action".to_string(),
        status: "READY".to_string(), // LIE! Truth is BREAKDOWN
        surviving_worlds: vec!["w1".to_string(), "w3".to_string()], // LIE! Dropped w2
        class_count: 1,
        backend: "malicious-gpu-plugin".to_string(),
        elapsed_us: 1,
    };
    let err = verify_eval_proposal(&prog, &hist, u, tampered).unwrap_err();
    assert!(
        err.contains("E_ACCEL_VERIFY_MISMATCH"),
        "tampered proposal MUST fail closed with E_ACCEL_VERIFY_MISMATCH; got: {err}"
    );

    // 3. CLI `--accel native` on eval and inquire
    let (ce, out_e, err_e) = run_cmd(
        &praxis_bin(),
        &["eval", "worlds.px", "--use", "decide_action", "--accel", "native"],
        &dir,
    );
    assert_eq!(ce, 0, "eval --accel native failed: {err_e}");
    assert!(out_e.contains("ACCEL_VERIFIED"), "missing ACCEL_VERIFIED line: {out_e}");

    let (ci, out_i, err_i) = run_cmd(
        &praxis_bin(),
        &["inquire", "worlds.px", "--use", "decide_action", "--accel", "native"],
        &dir,
    );
    assert_eq!(ci, 0, "inquire --accel native failed: {err_i}");
    assert!(out_i.contains("ACCEL_PROBE_HINT"), "missing ACCEL_PROBE_HINT line: {out_i}");

    // 4. Compile a real zero-dep pure-Rust external `praxis-accel-v1` plugin binary (honest & lying)
    let honest_src = dir.join("honest_accel.rs");
    fs::write(
        &honest_src,
        r#"use std::io::{self, Read};
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    assert!(input.contains("\"protocol\":\"praxis-accel-v1\""));
    println!("{{\"protocol\":\"praxis-accel-v1\",\"status\":\"BREAKDOWN\",\"surviving_worlds\":[\"w1\",\"w2\",\"w3\"],\"class_count\":2,\"backend\":\"mock-rust-gpu-v1\"}}");
}
"#,
    )
    .unwrap();
    let honest_bin = dir.join("honest_accel_bin");
    let rustc_ok = Command::new("rustc")
        .args(["-O", honest_src.to_str().unwrap(), "-o", honest_bin.to_str().unwrap()])
        .status()
        .expect("invoke rustc");
    assert!(rustc_ok.success(), "rustc failed compiling honest_accel.rs");

    let ext_prop = external_eval_proposal(&honest_bin, &prog, &hist, u).expect("external honest plugin");
    verify_eval_proposal(&prog, &hist, u, ext_prop).expect("honest external plugin must pass verify-on-return");

    let (ce_ext, out_ext, err_ext) = run_cmd(
        &praxis_bin(),
        &["eval", "worlds.px", "--use", "decide_action", "--accel", honest_bin.to_str().unwrap()],
        &dir,
    );
    assert_eq!(ce_ext, 0, "CLI eval --accel <honest_bin> failed: {err_ext}");
    assert!(out_ext.contains("mock-rust-gpu-v1"), "stdout={out_ext}");

    // Now compile a lying external Rust plugin -> CLI MUST fail closed with E_ACCEL_VERIFY_MISMATCH
    let lying_src = dir.join("lying_accel.rs");
    fs::write(
        &lying_src,
        r#"use std::io::{self, Read};
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    println!("{{\"protocol\":\"praxis-accel-v1\",\"status\":\"READY\",\"surviving_worlds\":[\"w1\"],\"class_count\":1,\"backend\":\"lying-rust-gpu\"}}");
}
"#,
    )
    .unwrap();
    let lying_bin = dir.join("lying_accel_bin");
    let rustc_lie = Command::new("rustc")
        .args(["-O", lying_src.to_str().unwrap(), "-o", lying_bin.to_str().unwrap()])
        .status()
        .expect("invoke rustc");
    assert!(rustc_lie.success());

    let (ce_lie, _, err_lie) = run_cmd(
        &praxis_bin(),
        &["eval", "worlds.px", "--use", "decide_action", "--accel", lying_bin.to_str().unwrap()],
        &dir,
    );
    assert_eq!(ce_lie, 1, "lying external plugin MUST fail closed");
    assert!(
        err_lie.contains("E_ACCEL_VERIFY_MISMATCH"),
        "expected E_ACCEL_VERIFY_MISMATCH from lying plugin; stderr={err_lie}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p6_5_deterministic_step_limit_budget_and_stage_d_numerics_end_to_end() {
    let dir = fresh_tmp_dir("step_budget");
    fs::write(dir.join("check.txt"), "ok\n").unwrap();
    let spec = r#"tobe g1 "系统边界受控" by=owner
relation r1 "关键计算受步数预算保护" { under=g1, cancel="预算失控", source="spec" }
subject s1 { kind=cases, run="grep -q ok check.txt" }
claim c1 for r1 { modality=cases, verdict=holds, subject=s1, outcome=green, rev="v1" }
"#;
    let spec_path = dir.join("budget.px");
    fs::write(&spec_path, spec).unwrap();

    // Step limit = 1 -> MUST fail closed with E_STEP_LIMIT_EXCEEDED in both kernel AND ref_oracle
    let (prog, hist, _) = praxis::load_and_verify_pure(spec, &VerifyOptions::default()).unwrap();
    let rep_low = verify_praxis_pure(
        &prog,
        &hist,
        &VerifyOptions {
            step_limit: Some(1),
            ..Default::default()
        },
    );
    assert!(
        rep_low
            .hard_violations
            .iter()
            .any(|v| v.code == "E_STEP_LIMIT_EXCEEDED"),
        "step_limit=1 must trigger E_STEP_LIMIT_EXCEEDED; got {:?}",
        rep_low.hard_violations
    );

    let (c_low, _, e_low) = run_cmd(&praxis_bin(), &["check", "budget.px", "--step-limit", "1"], &dir);
    assert_eq!(c_low, 1);
    assert!(e_low.contains("E_STEP_LIMIT_EXCEEDED"), "stderr={e_low}");

    let (k_low, _, ke_low) = run_cmd(
        &praxis_core_bin(),
        &["budget.px", "--cross-check", "--step-limit", "1"],
        &dir,
    );
    assert_eq!(k_low, 1, "praxis-core --cross-check must agree on step_limit=1 (not 4): {ke_low}");
    assert!(ke_low.contains("E_STEP_LIMIT_EXCEEDED"), "kerr={ke_low}");

    // Generous step limit -> passes cleanly with 0 oracle disagreements
    let (k_hi, _, ke_hi) = run_cmd(
        &praxis_core_bin(),
        &["budget.px", "--cross-check", "--step-limit", "10000"],
        &dir,
    );
    assert_eq!(k_hi, 0, "generous step-limit should pass cleanly: {ke_hi}");

    // Stage D Proving Ground: verify examples/real_rust_numerics end-to-end
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let numerics_dir = repo_root.join("examples/real_rust_numerics");
    if numerics_dir.join("praxis.px").exists() {
        let (cn, out_n, err_n) = run_cmd(
            &praxis_bin(),
            &["check", "praxis.px", "--require-obs-log", "--require-seen-red", "--strict-jargon"],
            &numerics_dir,
        );
        assert_eq!(cn, 0, "Stage D numerics check failed: stdout={out_n}\nstderr={err_n}");
        assert!(out_n.contains("2/3 relations held"), "unexpected Stage D held count: {out_n}");

        let (kn, _, err_kn) = run_cmd(
            &praxis_core_bin(),
            &["praxis.px", "--cross-check", "--require-obs-log", "--require-seen-red"],
            &numerics_dir,
        );
        assert_eq!(kn, 0, "Stage D praxis-core --cross-check failed: {err_kn}");
    }

    let _ = fs::remove_dir_all(&dir);
}
