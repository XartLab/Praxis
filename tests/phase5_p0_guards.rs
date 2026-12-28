//! Phase 5 P0 Soundness Guards (`I29`: `E_ZERO_TESTS_EXECUTED`).
//!
//! Verifies:
//! - Pure zero-I/O `detect_zero_tests_output` across Cargo, Python unittest/pytest, Go, and JS/TS
//! - Zero false positives on multi-target `cargo test`, multi-package `go test`, and non-test scripts
//! - End-to-end `observe_subject` downgrade of exit-0 zero-test runs to `Outcome::Unreadable`
//! - Cryptographic hash-chain tamper sensitivity on `vacuous_reason`
//! - Kernel + `praxis-core --cross-check` parity on `E_ZERO_TESTS_EXECUTED` and downstream BFS taint

use praxis::history::{resolve_history, sha256_hex};
use praxis::ir::Outcome;
use praxis::obs::{
    compute_record_hash, detect_zero_tests_output, parse_and_verify_obs_jsonl, record_to_json,
    ObservationRecord, GENESIS_HASH,
};
use praxis::parser::parse_program;
use praxis::praxis::{verify_praxis_pure, RelationStatus, VerifyOptions};
use praxis::runner::{observe_subject, observe_subject_witness_fail};
use praxis::PRAXIS_KERNEL_BUILD_ID;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("praxis_p5_{tag}_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn core_bin() -> PathBuf {
    let name = if cfg!(windows) {
        "praxis-core.exe"
    } else {
        "praxis-core"
    };
    let mut candidates = Vec::new();
    let praxis_exe = PathBuf::from(env!("CARGO_BIN_EXE_praxis"));
    if let Some(dir) = praxis_exe.parent() {
        candidates.push(dir.join(name));
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&target_dir).join("debug").join(name));
        candidates.push(PathBuf::from(&target_dir).join("release").join(name));
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            candidates.push(anc.join(name));
        }
    }
    for cand in &candidates {
        if cand.exists() {
            return cand.clone();
        }
    }
    panic!(
        "praxis-core binary missing; checked {:?} (build workspace bins first)",
        candidates
    );
}

#[test]
fn i29_zero_tests_output_classifier_matrix() {
    // 1. Cargo / rustc vacuous run vs multi-target real run.
    let cargo_vac = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
    assert_eq!(
        detect_zero_tests_output(cargo_vac, ""),
        Some("cargo:running 0 tests")
    );
    let cargo_multi_ok = "running 0 tests\ntest result: ok. 0 passed; 0 failed\n\nrunning 5 tests\ntest a ... ok\ntest result: ok. 5 passed; 0 failed; 0 ignored\n";
    assert_eq!(detect_zero_tests_output(cargo_multi_ok, ""), None);

    // 2. Python unittest vacuous vs real.
    let unittest_vac = "----------------------------------------------------------------------\nRan 0 tests in 0.000s\n\nOK\n";
    assert_eq!(
        detect_zero_tests_output("", unittest_vac),
        Some("unittest:ran 0 tests")
    );
    let unittest_ok = "Ran 3 tests in 0.004s\n\nOK\n";
    assert_eq!(detect_zero_tests_output("", unittest_ok), None);

    // 3. pytest vacuous (collected 0 / deselected 0 selected) vs real.
    let pytest_vac = "collected 0 items\n\n============================== no tests ran in 0.01s ==============================\n";
    assert_eq!(
        detect_zero_tests_output(pytest_vac, ""),
        Some("pytest:0 tests ran")
    );
    let pytest_desel = "collected 8 items / 8 deselected / 0 selected\n==== 8 deselected in 0.02s ====\n";
    assert_eq!(
        detect_zero_tests_output(pytest_desel, ""),
        Some("pytest:0 tests ran")
    );
    let pytest_ok = "collected 4 items\n==== 4 passed in 0.03s ====\n";
    assert_eq!(detect_zero_tests_output(pytest_ok, ""), None);

    // 4. Go test vacuous (`-run` warning emits PASS + ok!) vs multi-package real run.
    let go_warn_vac = "testing: warning: no tests to run\nPASS\nok  \texample.com/pkg\t0.002s\n";
    assert_eq!(
        detect_zero_tests_output(go_warn_vac, ""),
        Some("go:no tests to run")
    );
    let go_nofiles_vac = "?   \texample.com/empty\t[no test files]\n";
    assert_eq!(
        detect_zero_tests_output(go_nofiles_vac, ""),
        Some("go:no test files")
    );
    let go_multi_ok = "?   \texample.com/empty\t[no test files]\nok  \texample.com/real\t0.014s\n";
    assert_eq!(detect_zero_tests_output(go_multi_ok, ""), None);

    // 5. JS/TS (Jest / Vitest / Mocha / Node --test) vacuous vs real.
    assert_eq!(
        detect_zero_tests_output("Tests:       0 total\nSnapshots:   0 total\n", ""),
        Some("js:0 tests executed")
    );
    assert_eq!(
        detect_zero_tests_output("", "No test files found, exiting with code 0\n"),
        Some("js:0 tests executed")
    );
    assert_eq!(
        detect_zero_tests_output("  0 passing (1ms)\n", ""),
        Some("js:0 tests executed")
    );
    assert_eq!(
        detect_zero_tests_output("# tests 0\n# pass 0\n# fail 0\n", ""),
        Some("js:0 tests executed")
    );
    assert_eq!(
        detect_zero_tests_output("Tests:       3 passed, 3 total\n", ""),
        None
    );
    assert_eq!(
        detect_zero_tests_output("  3 passing (5ms)\n", ""),
        None
    );
    assert_eq!(
        detect_zero_tests_output("# tests 2\n# pass 2\n# fail 0\n", ""),
        None
    );

    // 6. Non-test assertion scripts MUST NOT false-positive.
    assert_eq!(detect_zero_tests_output("", ""), None);
    assert_eq!(detect_zero_tests_output("all invariants verified ok\n", ""), None);
}

#[test]
fn i29_end_to_end_observe_kernel_and_oracle_e_zero_tests_executed() {
    let dir = fresh_temp_dir("i29_e2e");
    let log_path = dir.join("spec.px.obs.jsonl");

    let base_px = r#"tobe g_main "每条验收必须真正跑过测试" by=owner
relation r_base "基础校验必须真实执行至少一条用例" { under=g_main, cancel="空跑被当成通过", source="owner-req" }
relation r_down "依赖基础校验的下游结论受上游约束" { under=g_main, cancel="上游空跑污染下游", source="owner-req", depends=[r_base] }
subject s_vac { kind=cases, run="printf 'running 0 tests\ntest result: ok. 0 passed; 0 failed\n'", probe_fail="printf 'running 0 tests\n'" }
subject s_real { kind=cases, run="python3 -c 'assert 2 + 2 == 4'" }
claim c_vac for r_base { modality=cases, subject=s_vac, outcome=green, rev="v1" }
claim c_down for r_down { modality=cases, subject=s_real, outcome=green, rev="v1" }
"#;
    let prog = parse_program(base_px).unwrap();

    // 1. Live `observe_subject` downgrades exit-0 zero-test command to Outcome::Unreadable with vacuous_reason.
    let rec_vac = observe_subject(&prog, "s_vac", None, Some("v1"), &dir, &dir, &log_path).unwrap();
    assert_eq!(rec_vac.exit_code, 0);
    assert_eq!(rec_vac.outcome, Outcome::Unreadable);
    assert_eq!(rec_vac.vacuous_reason, "cargo:running 0 tests");
    assert!(rec_vac.note.contains("E_ZERO_TESTS_EXECUTED"));

    // 2. Live `observe_subject` on a non-test Python assertion script stays Green with empty vacuous_reason.
    let rec_real =
        observe_subject(&prog, "s_real", None, Some("v1"), &dir, &dir, &log_path).unwrap();
    assert_eq!(rec_real.exit_code, 0);
    assert_eq!(rec_real.outcome, Outcome::Green);
    assert!(rec_real.vacuous_reason.is_empty());

    // 3. `observe_subject_witness_fail` rejects a zero-test probe as Unreadable.
    let wf_err =
        observe_subject_witness_fail(&prog, "s_vac", None, None, Some("v1"), &dir, &dir, &log_path);
    assert!(wf_err.is_err());

    // 4. Cryptographic hash-chain tamper check: stripping `vacuous_reason` from JSONL breaks verification.
    let log_text = fs::read_to_string(&log_path).unwrap();
    let parsed_ok = parse_and_verify_obs_jsonl(&log_text).unwrap();
    assert_eq!(parsed_ok.len(), 2);
    assert_eq!(parsed_ok[0].vacuous_reason, "cargo:running 0 tests");
    let tampered = log_text.replace(",\"vacuous_reason\":\"cargo:running 0 tests\"", "");
    assert!(parse_and_verify_obs_jsonl(&tampered).is_err());

    // 5a. Auto-matched claim (without obs_hash) hits E_ZERO_TESTS_EXECUTED and BFS-blocks r_down.
    let hist = resolve_history(&prog).unwrap();
    let mut opts = VerifyOptions::default();
    opts.obs_log = Some(parsed_ok.clone());
    opts.require_obs_log = true;
    let rep_auto = verify_praxis_pure(&prog, &hist, &opts);
    assert!(
        rep_auto
            .hard_violations
            .iter()
            .any(|v| v.code == "E_ZERO_TESTS_EXECUTED"),
        "expected E_ZERO_TESTS_EXECUTED in auto-match mode, got: {:?}",
        rep_auto.hard_violations
    );
    let r_down = rep_auto
        .relations
        .iter()
        .find(|r| r.relation.id == "r_down")
        .unwrap();
    assert!(
        matches!(r_down.status, RelationStatus::Blocked { .. }),
        "expected downstream r_down Blocked by zero-test taint, got {:?}",
        r_down.status
    );

    // 5b. Explicit obs_hash pointing to the vacuous Unreadable record with outcome=green -> E_ZERO_TESTS_EXECUTED.
    let px_explicit = format!(
        r#"tobe g_main "每条验收必须真正跑过测试" by=owner
relation r_base "基础校验必须真实执行至少一条用例" {{ under=g_main, cancel="空跑被当成通过", source="owner-req" }}
relation r_down "依赖基础校验的下游结论受上游约束" {{ under=g_main, cancel="上游空跑污染下游", source="owner-req", depends=[r_base] }}
subject s_vac {{ kind=cases, run="printf 'running 0 tests\ntest result: ok. 0 passed; 0 failed\n'" }}
subject s_real {{ kind=cases, run="python3 -c 'assert 2 + 2 == 4'" }}
claim c_vac for r_base {{ modality=cases, subject=s_vac, outcome=green, rev="v1", obs_hash="{}" }}
claim c_down for r_down {{ modality=cases, subject=s_real, outcome=green, rev="v1", obs_hash="{}" }}
"#,
        rec_vac.record_hash, rec_real.record_hash
    );
    let px_file = dir.join("explicit.px");
    fs::write(&px_file, &px_explicit).unwrap();

    // Verify `praxis-core --cross-check` exits 1 (kernel violation) and NEVER exits 4 (oracle disagreement).
    let out = Command::new(core_bin())
        .args([
            px_file.to_str().unwrap(),
            "--log",
            log_path.to_str().unwrap(),
            "--require-obs-log",
            "--cross-check",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 (kernel violation, 0 oracle disagreement), stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("E_ZERO_TESTS_EXECUTED"),
        "expected E_ZERO_TESTS_EXECUTED in praxis-core stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5c. Forged green record carrying vacuous_reason is also rejected with E_ZERO_TESTS_EXECUTED.
    let mut forged_green = ObservationRecord {
        seq: 0,
        timestamp_s: 1_700_000_001,
        subject_id: "s_vac".to_string(),
        subject_kind: "cases".to_string(),
        instrument: "shell".to_string(),
        situation_id: String::new(),
        rev: "v1".to_string(),
        command_sha256: sha256_hex(
            b"printf 'running 0 tests\ntest result: ok. 0 passed; 0 failed\n'",
        ),
        artifact_sha256: String::new(),
        scope_sha256: String::new(),
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        mutation_witness: None,
        slot: String::new(),
        env_mode: String::new(),
        vacuous_reason: "cargo:running 0 tests".to_string(),
        exit_code: 0,
        outcome: Outcome::Green,
        stdout_sha256: sha256_hex(b""),
        stderr_sha256: sha256_hex(b""),
        prev_hash: GENESIS_HASH.to_string(),
        record_hash: String::new(),
        hw_metrics: None,
        note: String::new(),
    };
    forged_green.record_hash = compute_record_hash(&forged_green);
    assert!(record_to_json(&forged_green).contains("\"vacuous_reason\":\"cargo:running 0 tests\""));
    let forged_log = dir.join("forged.obs.jsonl");
    fs::write(&forged_log, format!("{}\n", record_to_json(&forged_green))).unwrap();
    let px_forged = px_explicit.replace(&rec_vac.record_hash, &forged_green.record_hash);
    let px_forged_file = dir.join("forged.px");
    fs::write(&px_forged_file, &px_forged).unwrap();
    let out_f = Command::new(core_bin())
        .args([
            px_forged_file.to_str().unwrap(),
            "--log",
            forged_log.to_str().unwrap(),
            "--cross-check",
        ])
        .output()
        .unwrap();
    assert_eq!(out_f.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_f.stderr).contains("E_ZERO_TESTS_EXECUTED"));

    let _ = fs::remove_dir_all(&dir);
}
