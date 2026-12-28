#![forbid(unsafe_code)]

//! Phase 7 Integration & Soundness Test Suite (`p7_1`..`p7_5`):
//! - P7-1: `--sync-claims` multi-file hash writeback, pin invariance (`M48`), `sorry` protection.
//! - P7-2: `@px-label` & multi-language symbol anchors, anchored `scope_sha256` isolation (`M45`/`M46`),
//!         3-level `SignatureCompat` (`M47`), `diff --base`, `rejected_alternatives`, `ref_oracle` parity.
//! - P7-3: `praxis onboard` hotspot tiering (`R0`–`R4`), `praxis review` (text/JSON/HTML), audited `change` windows.
//! - P7-4: `praxis hook install|verify|uninstall` (Git + Claude Code), user-hook chaining, SHA-256 tamper rejection, `doctor`.
//! - P7-5: 500-file large-repository parallel index cache (`.praxis/repo_index.v1.tsv`), invalidation,
//!         heavy-dir pruning, `--no-cache` byte-identical parity, and `praxis-core` cache isolation.

use praxis::anchor::{
    classify_signature_compat, compute_anchored_scope_sha256, extract_anchor_from_source,
    parse_anchor_spec, SignatureCompat,
};
use praxis::parser::parse_program;
use praxis::sync::verify_sync_pin_invariance;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("praxis_p7_{tag}_{pid}_{id}"));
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
    let core = dir.join("praxis-core");
    assert!(
        core.exists(),
        "expected praxis-core binary next to praxis at {}",
        core.display()
    );
    core
}

fn run_praxis(cwd: &Path, args: &[&str]) -> Output {
    Command::new(praxis_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run praxis")
}

fn run_core(cwd: &Path, args: &[&str]) -> Output {
    Command::new(praxis_core_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run praxis-core")
}

fn run_git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Praxis Test")
        .env("GIT_AUTHOR_EMAIL", "test@praxis.local")
        .env("GIT_COMMITTER_NAME", "Praxis Test")
        .env("GIT_COMMITTER_EMAIL", "test@praxis.local")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p7_1_sync_claims_multifile_pin_invariance_and_sorry_protection() {
    let dir = make_temp_dir("sync_claims");
    fs::create_dir_all(dir.join("specs")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    fs::write(
        dir.join("src/calc.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/test_calc.py"),
        "from calc import add\nassert add(2, 3) == 5\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/test_fail.py"),
        "from calc import add\nassert add(2, 3) == 999\n",
    )
    .unwrap();

    fs::write(
        dir.join("root.px"),
        "import \"specs/core.px\"\nimport \"specs/open.px\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("specs/core.px"),
        r#"tobe g_calc "计算器基础加法保持准确" by=owner

relation r_add "正整数加法返回准确和值" {
    under=g_calc,
    cancel="加法结果与数学和不一致",
    source="spec-v1"
}

subject s_add {
    kind=cases,
    scope=["src/calc.py"],
    run="python3 src/test_calc.py",
    probe_fail="python3 src/test_fail.py"
}

claim c_add for r_add {
    modality=cases,
    subject=s_add,
    outcome=green,
    obs_hash="000000000000",
    seen_red="111111111111",
    rev="v0"
}
"#,
    )
    .unwrap();
    fs::write(
        dir.join("specs/open.px"),
        r#"relation r_overflow "超大整数加法溢出策略待人拍板" {
    under=g_calc,
    cancel="未界定大数边界导致截断",
    determinacy=vague,
    source="spec-v1"
}

claim c_open for r_overflow {
    modality=sorry,
    verdict=sorry,
    subject=s_add,
    detail="等待委托人确认大数策略"
}
"#,
    )
    .unwrap();

    // Pin the multi-file specification first.
    let pin_out = run_praxis(&dir, &["pin", "root.px"]);
    assert!(
        pin_out.status.success(),
        "pin failed: {}",
        String::from_utf8_lossy(&pin_out.stderr)
    );
    let pins_before = fs::read_to_string(dir.join("root.px.pins")).unwrap();

    // Observe green + --sync-claims.
    let obs_g = run_praxis(
        &dir,
        &[
            "observe",
            "root.px",
            "--subject",
            "s_add",
            "--rev",
            "v2",
            "--sync-claims",
        ],
    );
    assert!(
        obs_g.status.success(),
        "observe green --sync-claims failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&obs_g.stdout),
        String::from_utf8_lossy(&obs_g.stderr)
    );
    let obs_g_stdout = String::from_utf8_lossy(&obs_g.stdout);
    assert!(
        obs_g_stdout.contains("SYNC_CLAIMS"),
        "expected SYNC_CLAIMS report in stdout, got: {obs_g_stdout}"
    );

    // Observe red witness + --sync-claims.
    let obs_r = run_praxis(
        &dir,
        &[
            "observe",
            "root.px",
            "--subject",
            "s_add",
            "--witness-fail",
            "--rev",
            "v2",
            "--sync-claims",
        ],
    );
    assert!(
        obs_r.status.success(),
        "observe --witness-fail --sync-claims failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&obs_r.stdout),
        String::from_utf8_lossy(&obs_r.stderr)
    );

    // Verify core.px was updated, open.px sorry claim was NEVER upgraded, and .pins stayed byte-identical.
    let core_after = fs::read_to_string(dir.join("specs/core.px")).unwrap();
    assert!(!core_after.contains("000000000000"), "obs_hash must be updated");
    assert!(!core_after.contains("111111111111"), "seen_red must be updated");
    assert!(core_after.contains("rev=\"v2\""), "rev must be updated to v2");

    let open_after = fs::read_to_string(dir.join("specs/open.px")).unwrap();
    assert!(
        open_after.contains("modality=sorry") && open_after.contains("verdict=sorry"),
        "sorry claim must never be upgraded by --sync-claims"
    );
    assert!(
        !open_after.contains("obs_hash="),
        "sorry claim must not receive obs_hash"
    );

    let pins_after = fs::read_to_string(dir.join("root.px.pins")).unwrap();
    assert_eq!(
        pins_before, pins_after,
        "--sync-claims must never alter .pins file"
    );

    // End-to-end check with --require-obs-log --require-seen-red must succeed without re-pinning!
    let chk = run_praxis(
        &dir,
        &[
            "check",
            "root.px",
            "--require-obs-log",
            "--require-seen-red",
        ],
    );
    assert!(
        chk.status.success(),
        "check after --sync-claims failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    // Direct kernel unit guard for M48_sync_claims_pin_guard_bypass:
    // Any 1-bit change in a pinned entity (e.g., relation.cancel) MUST trigger E_SYNC_CLAIMS_PIN_DRIFT.
    let p_orig = parse_program(
        r#"tobe g "goal" by=owner
relation r "rel" { under=g, cancel="original cancel" }
subject s { kind=cases, run="cargo test" }
claim c for r { modality=cases, subject=s, outcome=green, obs_hash="aaaaaaaaaaaa" }
"#,
    )
    .unwrap();
    let p_same_pins = parse_program(
        r#"tobe g "goal" by=owner
relation r "rel" { under=g, cancel="original cancel" }
subject s { kind=cases, run="cargo test" }
claim c for r { modality=cases, subject=s, outcome=green, obs_hash="bbbbbbbbbbbb" }
"#,
    )
    .unwrap();
    let p_drifted_pins = parse_program(
        r#"tobe g "goal" by=owner
relation r "rel" { under=g, cancel="tampered cancel" }
subject s { kind=cases, run="cargo test" }
claim c for r { modality=cases, subject=s, outcome=green, obs_hash="bbbbbbbbbbbb" }
"#,
    )
    .unwrap();

    assert!(
        verify_sync_pin_invariance(&p_orig, &p_same_pins).is_ok(),
        "changing only claim.obs_hash must preserve spec pins"
    );
    let err = verify_sync_pin_invariance(&p_orig, &p_drifted_pins)
        .expect_err("mutating relation.cancel must abort with E_SYNC_CLAIMS_PIN_DRIFT");
    assert!(
        err.contains("E_SYNC_CLAIMS_PIN_DRIFT"),
        "expected E_SYNC_CLAIMS_PIN_DRIFT, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p7_2_anchors_px_label_symbols_signature_compat_and_rejected_alternatives() {
    // 1. Multi-language pure anchor extraction (Rust, Python, TypeScript, Go) + error codes.
    let rs_src = r#"
// @px-label:start guard_block
pub fn guarded_add(x: i32, y: i32) -> i32 {
    x.saturating_add(y)
}
// @px-label:end guard_block

fn unrelated() -> i32 { 42 }
"#;
    let py_src = "# @px-label:start py_core\ndef compute(x: int, y: int) -> int:\n    return x + y\n# @px-label:end py_core\n";
    let ts_src = "export function scale(v: number, k: number): number {\n  return v * k;\n}\n";
    let go_src = "package mathx\n\nfunc Normalize(xs []float64) []float64 {\n\treturn xs\n}\n";

    let a_rs_lbl = parse_anchor_spec("src/lib.rs::@px-label:guard_block").unwrap();
    let e_rs_lbl = extract_anchor_from_source(&a_rs_lbl, rs_src).unwrap();
    assert!(e_rs_lbl.body.contains("saturating_add"));

    let a_rs_fn = parse_anchor_spec("src/lib.rs::fn guarded_add").unwrap();
    let e_rs_fn = extract_anchor_from_source(&a_rs_fn, rs_src).unwrap();
    assert!(e_rs_fn.signature.contains("pub fn guarded_add(x: i32, y: i32) -> i32"));

    let a_py = parse_anchor_spec("pkg/calc.py::def compute").unwrap();
    assert!(extract_anchor_from_source(&a_py, py_src).is_ok());

    let a_ts = parse_anchor_spec("web/scale.ts::function scale").unwrap();
    assert!(extract_anchor_from_source(&a_ts, ts_src).is_ok());

    let a_go = parse_anchor_spec("pkg/norm.go::func Normalize").unwrap();
    assert!(extract_anchor_from_source(&a_go, go_src).is_ok());

    // Error codes: E_ANCHOR_MALFORMED, E_ANCHOR_UNCLOSED, E_ANCHOR_NOT_FOUND
    assert_eq!(
        parse_anchor_spec("no_separator_here").unwrap_err().code,
        "E_ANCHOR_MALFORMED"
    );
    assert_eq!(
        parse_anchor_spec("../escape.rs::fn f").unwrap_err().code,
        "E_ANCHOR_MALFORMED"
    );
    let unclosed = extract_anchor_from_source(
        &a_rs_lbl,
        "// @px-label:start guard_block\npub fn x() {}\n",
    )
    .unwrap_err();
    assert_eq!(unclosed.code, "E_ANCHOR_UNCLOSED");
    let missing = extract_anchor_from_source(
        &parse_anchor_spec("src/lib.rs::fn does_not_exist").unwrap(),
        rs_src,
    )
    .unwrap_err();
    assert_eq!(missing.code, "E_ANCHOR_NOT_FOUND");

    // 2. 3-level SignatureCompat classification (kills M47_signature_breaking_downgrade_bypass).
    let rs_same_sig_diff_body = r#"
pub fn guarded_add(x: i32, y: i32) -> i32 {
    x.wrapping_add(y)
}
"#;
    let rs_param_rename = r#"
pub fn guarded_add(a: i32, b: i32) -> i32 {
    a.saturating_add(b)
}
"#;
    let rs_arity_breaking = r#"
pub fn guarded_add(x: i32, y: i32, z: i32) -> i32 {
    x.saturating_add(y).saturating_add(z)
}
"#;
    let rs_ret_breaking = r#"
pub fn guarded_add(x: i32, y: i32) -> i64 {
    (x as i64) + (y as i64)
}
"#;
    let rs_vis_breaking = r#"
fn guarded_add(x: i32, y: i32) -> i32 {
    x.saturating_add(y)
}
"#;

    let ext_orig = extract_anchor_from_source(&a_rs_fn, rs_src).unwrap();
    let ext_body = extract_anchor_from_source(&a_rs_fn, rs_same_sig_diff_body).unwrap();
    let ext_rename = extract_anchor_from_source(&a_rs_fn, rs_param_rename).unwrap();
    let ext_arity = extract_anchor_from_source(&a_rs_fn, rs_arity_breaking).unwrap();
    let ext_ret = extract_anchor_from_source(&a_rs_fn, rs_ret_breaking).unwrap();
    let ext_vis = extract_anchor_from_source(&a_rs_fn, rs_vis_breaking).unwrap();

    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_orig)).0,
        SignatureCompat::Compatible
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_body)).0,
        SignatureCompat::Review
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_rename)).0,
        SignatureCompat::Review
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_arity)).0,
        SignatureCompat::Breaking
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_ret)).0,
        SignatureCompat::Breaking
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), Some(&ext_vis)).0,
        SignatureCompat::Breaking
    );
    assert_eq!(
        classify_signature_compat(Some(&ext_orig), None).0,
        SignatureCompat::Breaking
    );

    // Pure anchored scope hash ignores edits outside the anchor.
    let mut files_a = BTreeMap::new();
    files_a.insert("src/lib.rs".to_string(), rs_src.as_bytes().to_vec());
    let mut files_b = BTreeMap::new();
    files_b.insert(
        "src/lib.rs".to_string(),
        rs_src.replace("42", "9999").as_bytes().to_vec(),
    );
    let anchors = vec![
        "src/lib.rs::@px-label:guard_block".to_string(),
        "src/lib.rs::fn guarded_add".to_string(),
    ];
    let h_a = compute_anchored_scope_sha256(&anchors, &files_a).unwrap();
    let h_b = compute_anchored_scope_sha256(&anchors, &files_b).unwrap();
    assert_eq!(h_a, h_b, "unrelated edit outside anchors must keep hash identical");

    // 3. End-to-end CLI + praxis-core --cross-check + git diff --base + rejected_alternatives.
    let dir = make_temp_dir("anchors_e2e");
    fs::create_dir_all(dir.join("src")).unwrap();
    let initial_py = r#"# @px-label:start rate_limit
def allow_request(count: int, limit: int) -> bool:
    return count <= limit
# @px-label:end rate_limit

def unrelated_banner() -> str:
    return "v1"
"#;
    fs::write(dir.join("src/rate.py"), initial_py).unwrap();
    fs::write(
        dir.join("src/test_rate.py"),
        "from rate import allow_request\nassert allow_request(5, 5)\nassert not allow_request(6, 5)\n",
    )
    .unwrap();
    fs::write(
        dir.join("app.px"),
        r#"tobe g_rate "限流规则在边界请求数下准确放行并拦截超限流量" by=owner

relation r_rate "请求计数不超过阈值时放行，超出时拒绝" {
    under=g_rate,
    cancel="超限请求被错误放行或边界合法请求被误杀",
    source="gateway-policy",
    rejected_alternatives=["采用随机采样限流会导致边界请求行为不可复现", "全局互斥锁限流会在高并发下造成吞吐雪崩"]
}

subject s_rate {
    kind=cases,
    scope=["src/rate.py"],
    anchors=["src/rate.py::@px-label:rate_limit", "src/rate.py::def allow_request"],
    run="python3 src/test_rate.py"
}

claim c_rate for r_rate {
    modality=cases,
    subject=s_rate,
    outcome=green,
    rev="v1"
}
"#,
    )
    .unwrap();

    run_git(&dir, &["init", "-q"]);
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-q", "-m", "init"]);

    // Observe + sync claims.
    let obs = run_praxis(
        &dir,
        &[
            "observe",
            "app.px",
            "--subject",
            "s_rate",
            "--rev",
            "v1",
            "--sync-claims",
        ],
    );
    assert!(
        obs.status.success(),
        "observe anchored subject failed: {}",
        String::from_utf8_lossy(&obs.stderr)
    );

    // Contract and explain must surface anchors + rejected_alternatives.
    let contract_out = run_praxis(&dir, &["contract", "app.px", "--file", "src/rate.py"]);
    assert!(contract_out.status.success());
    let contract_txt = String::from_utf8_lossy(&contract_out.stdout);
    assert!(
        contract_txt.contains("src/rate.py::@px-label:rate_limit")
            && contract_txt.contains("随机采样限流"),
        "contract output must include anchors & rejected_alternatives:\n{contract_txt}"
    );
    let explain_out = run_praxis(&dir, &["explain", "app.px"]);
    assert!(explain_out.status.success());
    let explain_txt = String::from_utf8_lossy(&explain_out.stdout);
    assert!(
        explain_txt.contains("随机采样限流"),
        "explain output must surface rejected_alternatives:\n{explain_txt}"
    );

    // Edit unrelated function outside anchors -> check AND praxis-core --cross-check MUST stay GREEN!
    fs::write(
        dir.join("src/rate.py"),
        initial_py.replace("return \"v1\"", "return \"v2-unrelated\""),
    )
    .unwrap();
    let chk_unrel = run_praxis(&dir, &["check", "app.px", "--require-obs-log"]);
    assert!(
        chk_unrel.status.success(),
        "unrelated edit outside anchor must not stale obs_hash:\n{}",
        String::from_utf8_lossy(&chk_unrel.stderr)
    );
    let core_unrel = run_core(
        &dir,
        &["app.px", "--require-obs-log", "--cross-check"],
    );
    assert!(
        core_unrel.status.success(),
        "praxis-core --cross-check must agree on anchored unrelated edit:\n{}",
        String::from_utf8_lossy(&core_unrel.stderr)
    );

    // Edit INSIDE anchored function body -> MUST trigger E_STALE_OBSERVATION (kills M46!).
    fs::write(
        dir.join("src/rate.py"),
        initial_py.replace("count <= limit", "count < limit"),
    )
    .unwrap();
    let chk_drift = run_praxis(&dir, &["check", "app.px", "--require-obs-log"]);
    assert!(
        !chk_drift.status.success(),
        "edit inside anchor must fail check with E_STALE_OBSERVATION"
    );
    let drift_out = format!(
        "{}{}",
        String::from_utf8_lossy(&chk_drift.stdout),
        String::from_utf8_lossy(&chk_drift.stderr)
    );
    assert!(
        drift_out.contains("E_STALE_OBSERVATION"),
        "expected E_STALE_OBSERVATION on anchored body drift, got:\n{drift_out}"
    );
    let core_drift = run_core(
        &dir,
        &["app.px", "--require-obs-log", "--cross-check"],
    );
    assert_eq!(
        core_drift.status.code(),
        Some(1),
        "praxis-core --cross-check must return exit 1 (not 4) on anchored drift"
    );

    // Change function signature arity (Breaking) -> `praxis diff --base HEAD --fail-on breaking` MUST fail!
    fs::write(
        dir.join("src/rate.py"),
        initial_py.replace(
            "def allow_request(count: int, limit: int) -> bool:",
            "def allow_request(count: int, limit: int, burst: int) -> bool:",
        ),
    )
    .unwrap();
    let diff_brk = run_praxis(
        &dir,
        &["diff", "--base", "HEAD", "app.px", "--fail-on", "breaking"],
    );
    assert!(
        !diff_brk.status.success(),
        "diff --base HEAD --fail-on breaking must fail on Breaking signature change:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&diff_brk.stdout),
        String::from_utf8_lossy(&diff_brk.stderr)
    );
    let diff_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&diff_brk.stdout),
        String::from_utf8_lossy(&diff_brk.stderr)
    );
    assert!(
        diff_txt.contains("BREAKING") || diff_txt.contains("Breaking") || diff_txt.contains("breaking"),
        "diff output should report Breaking signature change:\n{diff_txt}"
    );

    // Delete anchored label & symbol -> MUST fail with E_ANCHOR_NOT_FOUND (kills M45!).
    fs::write(dir.join("src/rate.py"), "def other() -> int:\n    return 1\n").unwrap();
    let chk_missing = run_praxis(&dir, &["check", "app.px"]);
    assert!(!chk_missing.status.success());
    let miss_out = format!(
        "{}{}",
        String::from_utf8_lossy(&chk_missing.stdout),
        String::from_utf8_lossy(&chk_missing.stderr)
    );
    assert!(
        miss_out.contains("E_ANCHOR_NOT_FOUND"),
        "expected E_ANCHOR_NOT_FOUND when anchor deleted, got:\n{miss_out}"
    );
    let core_missing = run_core(&dir, &["app.px", "--cross-check"]);
    assert_eq!(
        core_missing.status.code(),
        Some(1),
        "praxis-core --cross-check must agree on E_ANCHOR_NOT_FOUND (exit 1, not 4)"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p7_3_onboard_hotspot_tiering_review_and_change_windows() {
    let dir = make_temp_dir("onboard_review");
    fs::create_dir_all(dir.join("src/auth")).unwrap();
    fs::create_dir_all(dir.join("src/api")).unwrap();

    fs::write(
        dir.join("src/auth/token.rs"),
        "pub fn verify_token(tok: &str) -> bool {\n    !tok.is_empty()\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/api/handler.rs"),
        "use crate::auth::token::verify_token;\npub fn handle(t: &str) -> bool { verify_token(t) }\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/api/admin.rs"),
        "use crate::auth::token::verify_token;\npub fn admin_handle(t: &str) -> bool { verify_token(t) }\n",
    )
    .unwrap();

    run_git(&dir, &["init", "-q"]);
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-q", "-m", "initial commit"]);

    // Create git churn on src/auth/token.rs so onboard ranks it as a hotspot.
    for i in 1..=3 {
        fs::write(
            dir.join("src/auth/token.rs"),
            format!(
                "// rev {i}\npub fn verify_token(tok: &str) -> bool {{\n    tok.len() >= {i}\n}}\n"
            ),
        )
        .unwrap();
        run_git(&dir, &["add", "src/auth/token.rs"]);
        run_git(&dir, &["commit", "-q", "-m", &format!("churn {i}")]);
    }

    // 1. Run `praxis onboard` -> generates starter .px + JSON report on stdout, no false auto-forbids.
    let onb = run_praxis(
        &dir,
        &[
            "onboard",
            "--root",
            dir.to_str().unwrap(),
            "--out",
            "starter.px",
            "--json",
        ],
    );
    assert!(
        onb.status.success(),
        "praxis onboard failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&onb.stdout),
        String::from_utf8_lossy(&onb.stderr)
    );
    let starter = fs::read_to_string(dir.join("starter.px")).unwrap();
    assert!(
        !starter.contains("\nforbids "),
        "onboard must NEVER auto-emit false forbids rules:\n{starter}"
    );
    assert!(
        starter.contains("src/auth/token.rs"),
        "starter.px should mention hotspot file:\n{starter}"
    );
    let onb_json = String::from_utf8_lossy(&onb.stdout);
    assert!(
        onb_json.contains("src/auth/token.rs") && onb_json.contains("\"tier\""),
        "onboard JSON output should include hotspot tiering:\n{onb_json}"
    );

    // Starter .px must pass `praxis check` cleanly.
    let chk_starter = run_praxis(&dir, &["check", "starter.px"]);
    assert!(
        chk_starter.status.success(),
        "onboard starter.px failed check:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&chk_starter.stdout),
        String::from_utf8_lossy(&chk_starter.stderr)
    );

    // 2. Audited `change` window + `praxis review` (text, json, html).
    fs::write(
        dir.join("review.px"),
        r#"tobe g_auth "令牌校验维持最小长度与稳定接口" by=owner

relation r_token "令牌校验拒绝空串与过短令牌" {
    under=g_auth,
    cancel="非法空令牌绕过鉴权",
    source="security-policy",
    rejected_alternatives=["允许无签名明文令牌会造成伪造风险"]
}

change ch_token_v2 "令牌接口新增租户参数变更窗口" {
    allows=["src/auth/token.rs"],
    expires="2027-01-01",
    by="owner"
}

subject s_token {
    kind=cases,
    scope=["src/auth/token.rs"],
    anchors=["src/auth/token.rs::fn verify_token"],
    run="test -f src/auth/token.rs"
}

claim c_token for r_token {
    modality=cases,
    subject=s_token,
    outcome=green,
    rev="v1"
}
"#,
    )
    .unwrap();
    run_git(&dir, &["add", "review.px"]);
    run_git(&dir, &["commit", "-q", "-m", "add review.px"]);

    // Verify `change` window emits CHANGE_WINDOW axiom in praxis-core --cross-check.
    let core_ch = run_core(
        &dir,
        &["review.px", "--cross-check", "--out-axioms", "rev.axioms"],
    );
    assert!(
        core_ch.status.success(),
        "praxis-core failed on change window:\n{}",
        String::from_utf8_lossy(&core_ch.stderr)
    );
    let axioms = fs::read_to_string(dir.join("rev.axioms")).unwrap();
    assert!(
        axioms.contains("CHANGE_WINDOW"),
        "expected CHANGE_WINDOW axiom in .axioms:\n{axioms}"
    );

    // Make a non-breaking body tweak in src/auth/token.rs and run `praxis review` in text, json, html.
    fs::write(
        dir.join("src/auth/token.rs"),
        "// rev 4\npub fn verify_token(tok: &str) -> bool {\n    tok.len() >= 4\n}\n",
    )
    .unwrap();

    let rev_txt = run_praxis(&dir, &["review", "review.px", "--base", "HEAD"]);
    assert!(
        rev_txt.status.success(),
        "review text failed: {}",
        String::from_utf8_lossy(&rev_txt.stderr)
    );
    let rev_s = String::from_utf8_lossy(&rev_txt.stdout);
    assert!(
        rev_s.contains("ch_token_v2") && rev_s.contains("无签名明文令牌"),
        "review output must show active change window and touched rejected_alternatives:\n{rev_s}"
    );

    let rev_json = run_praxis(
        &dir,
        &["review", "review.px", "--base", "HEAD", "--format", "json"],
    );
    assert!(rev_json.status.success());
    let rev_j = String::from_utf8_lossy(&rev_json.stdout);
    assert!(rev_j.contains("\"verdict\"") && rev_j.contains("\"anchor_diffs\""));

    let rev_html = run_praxis(
        &dir,
        &[
            "review",
            "review.px",
            "--base",
            "HEAD",
            "--format",
            "html",
            "--out",
            "pr_review.html",
        ],
    );
    assert!(
        rev_html.status.success(),
        "review html failed: {}",
        String::from_utf8_lossy(&rev_html.stderr)
    );
    let html = fs::read_to_string(dir.join("pr_review.html")).unwrap();
    assert!(
        html.to_ascii_lowercase().contains("<!doctype html>") && html.contains("ch_token_v2"),
        "review HTML must be self-contained and contain change window"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p7_4_hooks_install_verify_uninstall_and_doctor() {
    let dir = make_temp_dir("hooks");
    run_git(&dir, &["init", "-q"]);

    // 1. Pre-existing unmanaged user pre-commit hook must be preserved without --force!
    let user_hook_path = dir.join(".git/hooks/pre-commit");
    fs::create_dir_all(user_hook_path.parent().unwrap()).unwrap();
    let orig_user_hook = "#!/bin/sh\necho user-existing-hook-ok\n";
    fs::write(&user_hook_path, orig_user_hook).unwrap();

    let inst_preserve = run_praxis(
        &dir,
        &[
            "hook",
            "install",
            "--target",
            "all",
            "--root",
            dir.to_str().unwrap(),
        ],
    );
    assert!(
        !inst_preserve.status.success(),
        "hook install without --force must refuse to overwrite unmanaged user hook"
    );
    assert_eq!(
        fs::read_to_string(&user_hook_path).unwrap(),
        orig_user_hook,
        "unmanaged user pre-commit hook must stay untouched"
    );

    // 2. With --force (or on clean hooks dir), install both git + claude hooks cleanly.
    let inst = run_praxis(
        &dir,
        &[
            "hook",
            "install",
            "--target",
            "all",
            "--force",
            "--root",
            dir.to_str().unwrap(),
        ],
    );
    assert!(
        inst.status.success(),
        "hook install --force failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );

    let pre_commit_now = fs::read_to_string(&user_hook_path).unwrap();
    assert!(
        pre_commit_now.contains("PRAXIS-MANAGED-HOOK v1 sha256="),
        "managed git pre-commit hook must carry SHA-256 marker:\n{pre_commit_now}"
    );
    assert!(dir.join(".claude/settings.json").exists());
    let claude_json = fs::read_to_string(dir.join(".claude/settings.json")).unwrap();
    assert!(
        claude_json.contains("PreToolUse")
            && claude_json.contains("PostToolUse")
            && claude_json.contains("_praxis_managed_sha256"),
        "expected Claude PreToolUse/PostToolUse hooks in settings.json:\n{claude_json}"
    );

    // 3. Verify hooks pass SHA-256 check.
    let ver = run_praxis(
        &dir,
        &[
            "hook",
            "verify",
            "--target",
            "all",
            "--root",
            dir.to_str().unwrap(),
        ],
    );
    assert!(
        ver.status.success(),
        "hook verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );

    // Doctor should report hooks check cleanly.
    let doc = run_praxis(&dir, &["doctor", "--root", dir.to_str().unwrap(), "--json"]);
    let doc_txt = String::from_utf8_lossy(&doc.stdout);
    assert!(
        doc_txt.contains("hooks"),
        "doctor output should include hooks check:\n{doc_txt}"
    );

    // 4. Tamper with managed git hook script -> verify MUST fail!
    fs::write(
        &user_hook_path,
        pre_commit_now.replace("--require-obs-log", "--tampered"),
    )
    .unwrap();
    let ver_tampered = run_praxis(
        &dir,
        &[
            "hook",
            "verify",
            "--target",
            "git",
            "--root",
            dir.to_str().unwrap(),
        ],
    );
    assert!(
        !ver_tampered.status.success(),
        "hook verify must reject tampered managed hook script"
    );

    // 5. Uninstall with --force removes both managed hooks cleanly.
    let uninst = run_praxis(
        &dir,
        &[
            "hook",
            "uninstall",
            "--target",
            "all",
            "--force",
            "--root",
            dir.to_str().unwrap(),
        ],
    );
    assert!(
        uninst.status.success(),
        "hook uninstall failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninst.stdout),
        String::from_utf8_lossy(&uninst.stderr)
    );
    assert!(!user_hook_path.exists(), "managed git hook should be removed");
    assert!(
        !dir.join(".claude/settings.json").exists(),
        "managed claude settings.json should be removed"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p7_5_large_repo_500_files_parallel_index_cache_and_parity() {
    let dir = make_temp_dir("large_repo_500");
    fs::create_dir_all(dir.join("src")).unwrap();

    // Synthesize 500 Rust modules across 10 subsystems (triggers parallel >64-file indexing).
    for g in 0..10 {
        let sub = dir.join(format!("src/mod_{g:02}"));
        fs::create_dir_all(&sub).unwrap();
        for i in 0..50 {
            let content = if i > 0 {
                format!(
                    "use crate::mod_{g:02}::item_{prev:02}::val;\npub fn val_{i}() -> usize {{ val() + {i} }}\npub fn val() -> usize {{ {i} }}\n",
                    prev = i - 1
                )
            } else {
                format!("pub fn val() -> usize {{ {g} }}\n")
            };
            fs::write(sub.join(format!("item_{i:02}.rs")), content).unwrap();
        }
    }

    // Plant heavy directories that MUST be pruned automatically (never scanned).
    for heavy in ["node_modules/pkg", "target/debug", "vendor/lib", ".venv/lib"] {
        let p = dir.join(heavy);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("ignored.rs"), "pub fn should_be_pruned() {}\n").unwrap();
    }

    fs::write(
        dir.join("large.px"),
        r#"tobe g_large "大型五百文件代码库保持全量契约覆盖与快速体检" by=owner

relation r_large "全部核心模块均被契约范围覆盖" {
    under=g_large,
    cancel="核心模块漏管",
    source="scale-test"
}

subject s_large {
    kind=cases,
    scope=["src/**/*.rs"],
    run="test -d src"
}

claim c_large for r_large {
    modality=cases,
    subject=s_large,
    outcome=green,
    rev="v1"
}
"#,
    )
    .unwrap();

    // 1. Cold cached vet (populates .praxis/repo_index.v1.tsv).
    let cold = run_praxis(
        &dir,
        &["vet", "large.px", "--root", dir.to_str().unwrap(), "--json"],
    );
    assert!(
        cold.status.success(),
        "cold vet on 500-file repo failed: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    let cache_path = dir.join(".praxis/repo_index.v1.tsv");
    assert!(
        cache_path.exists(),
        "expected .praxis/repo_index.v1.tsv to be created"
    );
    let cold_json = String::from_utf8_lossy(&cold.stdout).to_string();
    assert!(
        cold_json.contains("\"total_source_files\":500"),
        "expected exactly 500 scanned files (heavy dirs pruned), got:\n{cold_json}"
    );
    assert!(
        !cold_json.contains("ignored.rs"),
        "heavy directory files must be pruned from vet output"
    );

    // 2. Warm cached vet vs `--no-cache` -> MUST be byte-identical!
    let warm = run_praxis(
        &dir,
        &["vet", "large.px", "--root", dir.to_str().unwrap(), "--json"],
    );
    assert!(warm.status.success());
    let nocache = run_praxis(
        &dir,
        &[
            "vet",
            "large.px",
            "--root",
            dir.to_str().unwrap(),
            "--no-cache",
            "--json",
        ],
    );
    assert!(nocache.status.success());
    assert_eq!(
        cold.stdout, warm.stdout,
        "cold and warm cached vet JSON must be byte-identical"
    );
    assert_eq!(
        warm.stdout, nocache.stdout,
        "warm cached vet JSON and --no-cache JSON must be byte-identical"
    );

    // 3. Single-file edit invalidation + new-file addition invalidation must match `--no-cache`.
    fs::write(
        dir.join("src/mod_00/item_00.rs"),
        "use crate::mod_09::item_49::val as v9;\npub fn val() -> usize { v9() + 1 }\n",
    )
    .unwrap();
    fs::write(dir.join("src/extra_uncovered.py"), "def extra():\n    return 1\n").unwrap();

    let warm2 = run_praxis(
        &dir,
        &["vet", "large.px", "--root", dir.to_str().unwrap(), "--json"],
    );
    let nocache2 = run_praxis(
        &dir,
        &[
            "vet",
            "large.px",
            "--root",
            dir.to_str().unwrap(),
            "--no-cache",
            "--json",
        ],
    );
    assert!(warm2.status.success() && nocache2.status.success());
    assert_eq!(
        warm2.stdout, nocache2.stdout,
        "cache invalidation after 1 edit + 1 new file must match --no-cache byte-for-byte"
    );
    let warm2_txt = String::from_utf8_lossy(&warm2.stdout);
    assert!(
        warm2_txt.contains("\"total_source_files\":501")
            && warm2_txt.contains("src/extra_uncovered.py"),
        "expected 501 files with new uncovered file detected:\n{warm2_txt}"
    );

    // 4. Corrupt the untrusted cache file -> `praxis-core --cross-check` MUST ignore it completely!
    fs::write(&cache_path, "CORRUPTED_GARBAGE_CACHE_BYTES\0\x01\x02").unwrap();
    let core_out = run_core(&dir, &["large.px", "--cross-check"]);
    assert!(
        core_out.status.success(),
        "praxis-core must never depend on or fail from corrupted .praxis/repo_index.v1.tsv:\n{}",
        String::from_utf8_lossy(&core_out.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}
