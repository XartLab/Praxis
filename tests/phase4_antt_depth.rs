//! Phase 4 (`I23`–`I28`) AnTT-Depth + AEL-Inspired Soundness, Adequacy, Hygiene & Vetting Tests.
//!
//! Covers:
//! - `I23`: Dual-slot isolation (`--slot without-holes|with-holes`, `.praxis/slots/<slot>/`,
//!   `E_SLOT_CONTAMINATION` on cross-slot logs, `TrustedAdmission`, and active `sorry`/`hole` + BFS taint).
//! - `I24`: Mutation adequacy threshold (`--min-kill-ratio`, integer kill ratio excluding compile errors
//!   & timeouts, `E_INSUFFICIENT_KILL_RATIO` + `MUTATION_SURVIVORS`) and localized survivor diagnostics
//!   (`--survivor-report`, `--json`).
//! - `I25`: Pure unified-diff hunk parser (`parse_unified_diff_changed_lines`, `/dev/null` & `d==0`
//!   exclusions) and end-to-end Git `--diff-base <rev>` incremental diff-focused mutation.
//! - `I27`: Clean-environment execution (`--clean-env`, `--allow-env`, `--require-clean-env` ->
//!   `E_UNCLEAN_ENV_OBSERVATION`) and pre/post `scope_sha256` self-modification guard
//!   (`E_OBSERVER_MUTATED_SCOPE`, exit code 3).
//! - `I28`: Offline zero-dep repository contract vetting (`praxis vet`, churn-ranked blind spots,
//!   orphan subjects, empty scopes, duplicate `(run, scope)` groups, dormant relations, `--fail-on-blindspots`).

use praxis_kernel::history::{resolve_history, sha256_hex};
use praxis_kernel::ir::Outcome;
use praxis_kernel::mutate::{
    generate_mutants_pure, parse_unified_diff_changed_lines, MutOperator, MutateConfig,
};
use praxis_kernel::obs::{
    compute_kill_ratio_pct, compute_record_hash, compute_scope_sha256, parse_and_verify_obs_jsonl,
    record_to_json, MutationWitnessMeta, ObservationRecord, GENESIS_HASH,
};
use praxis_kernel::parser::parse_program;
use praxis_kernel::praxis::{verify_praxis_pure, RelationStatus, VerifyOptions};
use praxis_kernel::vet::{is_vettable_source_path, vet_program_pure};
use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn praxis_core_bin() -> PathBuf {
    let mut p = praxis_bin();
    p.set_file_name("praxis-core");
    p
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "praxis_phase4_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "PraxisTest")
        .env("GIT_AUTHOR_EMAIL", "test@praxis.local")
        .env("GIT_COMMITTER_NAME", "PraxisTest")
        .env("GIT_COMMITTER_EMAIL", "test@praxis.local")
        .output()
        .expect("git must execute");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn i23_dual_slot_isolation_contamination_and_cli_routing() {
    // 1. Pure-kernel slot isolation: cross-slot record, legacy untagged record, TrustedAdmission, and active sorry.
    let px_clean = r#"
tobe g_slot "结算金额在无洞验收下严格保持账目一致" by=owner
relation r_base "基础加减法在边界条件下保持准确" { under=g_slot, cancel="账目出现偏差", source="owner-req" }
relation r_dep "下游汇总依赖基础加减法正确成立" { under=g_slot, cancel="汇总结果失真", source="owner-req", depends=[r_base] }
subject s_base { kind=cases, run="python3 test_ok.py", scope="calc.py" }
claim c_base for r_base { modality=cases, subject=s_base, outcome=green, rev="v1", obs_hash="H_GREEN" }
claim c_dep for r_dep { modality=cases, subject=s_base, outcome=green, rev="v1", obs_hash="H_GREEN" }
"#;

    let mut scope_map = BTreeMap::new();
    scope_map.insert("calc.py".to_string(), b"def f(x): return x + 1\n".to_vec());
    let scope_sha = compute_scope_sha256(&scope_map);

    let build_rec = |slot: &str| {
        let mut r = ObservationRecord {
            seq: 0,
            timestamp_s: 1_700_000_001,
            subject_id: "s_base".to_string(),
            subject_kind: "cases".to_string(),
            instrument: "run".to_string(),
            situation_id: String::new(),
            rev: "v1".to_string(),
            command_sha256: sha256_hex(b"python3 test_ok.py"),
            artifact_sha256: String::new(),
            scope_sha256: scope_sha.clone(),
            kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
            mutation_witness: None,
            slot: slot.to_string(),
            env_mode: "clean".to_string(),
            vacuous_reason: String::new(),
            exit_code: 0,
            outcome: Outcome::Green,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            prev_hash: GENESIS_HASH.to_string(),
            record_hash: String::new(),
            hw_metrics: None,
            note: String::new(),
        };
        r.record_hash = compute_record_hash(&r);
        r
    };

    // (a) Matching `without-holes` record -> clean & valid.
    let rec_wh = build_rec("without-holes");
    let src_wh = px_clean.replace("H_GREEN", &rec_wh.record_hash);
    let prog = parse_program(&src_wh).unwrap();
    let hist = resolve_history(&prog).unwrap();
    let mut opts = VerifyOptions::default();
    opts.require_obs_log = true;
    opts.require_slot = Some("without-holes".to_string());
    opts.obs_log = Some(vec![rec_wh.clone()]);
    opts.scope_snapshots.insert("s_base".to_string(), scope_map.clone());
    let rep_ok = verify_praxis_pure(&prog, &hist, &opts);
    assert!(rep_ok.is_valid(), "expected valid without-holes: {:?}", rep_ok.hard_violations);
    assert!(rep_ok.clean);

    // (b) Cross-slot `with-holes` record replayed under `require_slot = without-holes` -> E_SLOT_CONTAMINATION.
    let rec_cross = build_rec("with-holes");
    let src_cross = px_clean.replace("H_GREEN", &rec_cross.record_hash);
    let prog_c = parse_program(&src_cross).unwrap();
    let hist_c = resolve_history(&prog_c).unwrap();
    opts.obs_log = Some(vec![rec_cross]);
    let rep_cross = verify_praxis_pure(&prog_c, &hist_c, &opts);
    assert!(
        rep_cross.hard_violations.iter().any(|v| v.code == "E_SLOT_CONTAMINATION"),
        "cross-slot record must trigger E_SLOT_CONTAMINATION: {:?}",
        rep_cross.hard_violations
    );
    assert!(!rep_cross.clean);

    // (c) `without-holes` forbids TrustedAdmission (e.g., allow_spec_edit) -> E_SLOT_CONTAMINATION.
    opts.obs_log = Some(vec![rec_wh.clone()]);
    opts.allow_spec_edit = true;
    let rep_adm = verify_praxis_pure(&prog, &hist, &opts);
    assert!(
        rep_adm.hard_violations.iter().any(|v| v.code == "E_SLOT_CONTAMINATION"),
        "TrustedAdmission in without-holes must trigger E_SLOT_CONTAMINATION: {:?}",
        rep_adm.hard_violations
    );
    assert!(!rep_adm.clean);
    opts.allow_spec_edit = false;

    // (d) `without-holes` forbids active `sorry` and BFS-taints downstream dependent relation.
    let px_sorry = format!(
        "{}\nclaim c_hole for r_base {{ modality=sorry, verdict=sorry, detail=\"暂时跳过\" }}\n",
        src_wh
    );
    let prog_s = parse_program(&px_sorry).unwrap();
    let hist_s = resolve_history(&prog_s).unwrap();
    let rep_s = verify_praxis_pure(&prog_s, &hist_s, &opts);
    assert!(
        rep_s.hard_violations.iter().any(|v| v.code == "E_SLOT_CONTAMINATION"),
        "active sorry in without-holes must trigger E_SLOT_CONTAMINATION"
    );
    let r_dep_entry = rep_s.relations.iter().find(|r| r.relation.id == "r_dep").unwrap();
    assert!(
        matches!(r_dep_entry.status, RelationStatus::Blocked { .. }),
        "downstream dependent relation r_dep must be BFS-blocked under without-holes sorry contamination, got {:?}",
        r_dep_entry.status
    );

    // 2. End-to-end CLI slot routing: `.praxis/slots/without-holes/<file>.obs.jsonl` + praxis-core --cross-check.
    let tmp = make_temp_dir("i23_cli");
    std::fs::write(tmp.join("calc.py"), "def f(x):\n    return x + 1\n").unwrap();
    std::fs::write(tmp.join("test_ok.py"), "from calc import f\nassert f(1) == 2\n").unwrap();
    let px_path = tmp.join("slot_demo.px");
    std::fs::write(
        &px_path,
        r#"tobe g_s "计算结果在边界下保持准确" by=owner
relation r_s "加一函数返回准确值" { under=g_s, cancel="返回值错误", source="owner-req" }
subject s_s { kind=cases, run="python3 test_ok.py", scope="calc.py" }
claim c_s for r_s { modality=cases, subject=s_s, outcome=green, rev="v1" }
"#,
    )
    .unwrap();

    let obs_out = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_s",
            "--rev",
            "v1",
            "--slot",
            "without-holes",
            "--clean-env",
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        obs_out.status.success(),
        "observe --slot failed: {}",
        String::from_utf8_lossy(&obs_out.stderr)
    );
    let expected_slot_log = tmp.join(".praxis/slots/without-holes/slot_demo.px.obs.jsonl");
    assert!(expected_slot_log.exists(), "slot log must be created at {:?}", expected_slot_log);
    let recs = parse_and_verify_obs_jsonl(&std::fs::read_to_string(&expected_slot_log).unwrap()).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].slot, "without-holes");
    assert_eq!(recs[0].env_mode, "clean");

    // Bind obs_hash into .px and check both `praxis check` and `praxis-core --cross-check`.
    let px_bound = format!(
        r#"tobe g_s "计算结果在边界下保持准确" by=owner
relation r_s "加一函数返回准确值" {{ under=g_s, cancel="返回值错误", source="owner-req" }}
subject s_s {{ kind=cases, run="python3 test_ok.py", scope="calc.py" }}
claim c_s for r_s {{ modality=cases, subject=s_s, outcome=green, rev="v1", obs_hash="{}" }}
"#,
        recs[0].record_hash
    );
    std::fs::write(&px_path, &px_bound).unwrap();

    let chk_ok = Command::new(praxis_bin())
        .args([
            "check",
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--slot",
            "without-holes",
            "--require-clean-env",
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        chk_ok.status.success(),
        "praxis check --slot without-holes failed: {}",
        String::from_utf8_lossy(&chk_ok.stdout)
    );

    let core_ok = Command::new(praxis_core_bin())
        .args([
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--slot",
            "without-holes",
            "--require-clean-env",
            "--cross-check",
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        core_ok.status.success(),
        "praxis-core --slot without-holes --cross-check failed: {}{}",
        String::from_utf8_lossy(&core_ok.stdout),
        String::from_utf8_lossy(&core_ok.stderr)
    );

    // Passing the `without-holes` log explicitly to `--slot with-holes` must fail with E_SLOT_CONTAMINATION.
    let chk_bad = Command::new(praxis_bin())
        .args([
            "check",
            px_path.to_str().unwrap(),
            "--require-obs-log",
            "--slot",
            "with-holes",
            "--log",
            expected_slot_log.to_str().unwrap(),
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(!chk_bad.status.success());
    let bad_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&chk_bad.stdout),
        String::from_utf8_lossy(&chk_bad.stderr)
    );
    assert!(bad_txt.contains("E_SLOT_CONTAMINATION"), "got: {bad_txt}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn i24_mutation_adequacy_kill_ratio_and_survivor_localization() {
    // 1. Integer kill-ratio excludes compile_errors and timeouts from numerator & denominator.
    let mw_with_timeouts = MutationWitnessMeta {
        engine: "praxis-mutate-5op-v1".to_string(),
        operator: "ROR".to_string(),
        target_file: "calc.py".to_string(),
        line: 2,
        mutated_scope_sha256: sha256_hex(b"mutated"),
        tested: 10,
        killed: 3,
        survived: 1,
        compile_errors: 3,
        timeouts: 3,
        diff_base: String::new(),
    };
    // Evaluable = 3 + 1 = 4 -> 3 * 100 / 4 = 75% (NOT 30% or 60%).
    assert_eq!(compute_kill_ratio_pct(&mw_with_timeouts), 75);

    // 2. Kernel `--min-kill-ratio` enforcement: 75% passes >= 75, fails >= 80 with E_INSUFFICIENT_KILL_RATIO + MUTATION_SURVIVORS.
    let mut scope_map = BTreeMap::new();
    scope_map.insert("calc.py".to_string(), b"def f(x): return x + 1\n".to_vec());
    let scope_sha = compute_scope_sha256(&scope_map);

    let mut r_green = ObservationRecord {
        seq: 0,
        timestamp_s: 1_700_000_010,
        subject_id: "s_m".to_string(),
        subject_kind: "cases".to_string(),
        instrument: "run".to_string(),
        situation_id: String::new(),
        rev: "v1".to_string(),
        command_sha256: sha256_hex(b"python3 test_m.py"),
        artifact_sha256: String::new(),
        scope_sha256: scope_sha.clone(),
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        mutation_witness: None,
        slot: String::new(),
        env_mode: String::new(),
        vacuous_reason: String::new(),
        exit_code: 0,
        outcome: Outcome::Green,
        stdout_sha256: sha256_hex(b"ok"),
        stderr_sha256: sha256_hex(b""),
        prev_hash: GENESIS_HASH.to_string(),
        record_hash: String::new(),
            hw_metrics: None,
        note: String::new(),
    };
    r_green.record_hash = compute_record_hash(&r_green);

    let mut r_red = ObservationRecord {
        seq: 1,
        timestamp_s: 1_700_000_011,
        subject_id: "s_m".to_string(),
        subject_kind: "cases".to_string(),
        instrument: "mutation_witness".to_string(),
        situation_id: String::new(),
        rev: "v1".to_string(),
        command_sha256: sha256_hex(b"python3 test_m.py"),
        artifact_sha256: String::new(),
        scope_sha256: scope_sha.clone(),
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        mutation_witness: Some(mw_with_timeouts),
        slot: String::new(),
        env_mode: String::new(),
        vacuous_reason: String::new(),
        exit_code: 1,
        outcome: Outcome::Red,
        stdout_sha256: sha256_hex(b"fail"),
        stderr_sha256: sha256_hex(b""),
        prev_hash: r_green.record_hash.clone(),
        record_hash: String::new(),
            hw_metrics: None,
        note: String::new(),
    };
    r_red.record_hash = compute_record_hash(&r_red);

    let px_src = format!(
        r#"tobe g_m "变异充分度达标后方可放行" by=owner
relation r_m "核心逻辑覆盖率足以拦截代码缺陷" {{ under=g_m, cancel="存在未拦截的缺陷", source="owner-req" }}
subject s_m {{ kind=cases, run="python3 test_m.py", scope="calc.py" }}
claim c_m for r_m {{ modality=cases, subject=s_m, outcome=green, rev="v1", obs_hash="{}", seen_red="{}" }}
"#,
        r_green.record_hash, r_red.record_hash
    );
    let prog = parse_program(&px_src).unwrap();
    let hist = resolve_history(&prog).unwrap();
    let mut opts = VerifyOptions::default();
    opts.require_obs_log = true;
    opts.require_mutation_witness = true;
    opts.obs_log = Some(vec![r_green, r_red]);
    opts.scope_snapshots.insert("s_m".to_string(), scope_map);

    opts.min_kill_ratio_pct = Some(75);
    let rep_pass = verify_praxis_pure(&prog, &hist, &opts);
    assert!(rep_pass.is_valid(), "75% should satisfy min_kill_ratio=75: {:?}", rep_pass.hard_violations);

    opts.min_kill_ratio_pct = Some(80);
    let rep_fail = verify_praxis_pure(&prog, &hist, &opts);
    assert!(
        rep_fail.hard_violations.iter().any(|v| v.code == "E_INSUFFICIENT_KILL_RATIO"),
        "75% must fail min_kill_ratio=80: {:?}",
        rep_fail.hard_violations
    );
    assert!(
        rep_fail
            .numbered_assumptions
            .iter()
            .any(|a| a.category == "MUTATION_SURVIVORS"),
        "expected MUTATION_SURVIVORS numbered assumption disclosure: {:?}",
        rep_fail.numbered_assumptions
    );

    // 3. End-to-end CLI survivor localization & atomic `--survivor-report`.
    let tmp = make_temp_dir("i24_survivors");
    std::fs::write(
        tmp.join("calc.py"),
        "def f(x, y):\n    if x >= 10:\n        return x + y\n    if y != 0:\n        return y - 1\n    return 0\n",
    )
    .unwrap();
    // Weak test only exercises branch x >= 10, leaving `y != 0` / `y - 1` mutants alive.
    std::fs::write(
        tmp.join("test_weak.py"),
        "from calc import f\nassert f(12, 3) == 15\n",
    )
    .unwrap();
    let px_path = tmp.join("surv.px");
    std::fs::write(
        &px_path,
        r#"tobe g_w "分支行为准确" by=owner
relation r_w "高值与低值分支输出正确" { under=g_w, cancel="分支计算错误", source="owner-req" }
subject s_w { kind=cases, run="python3 test_weak.py", scope="calc.py" }
claim c_w for r_w { modality=cases, subject=s_w, outcome=green, rev="v1" }
"#,
    )
    .unwrap();
    let surv_report = tmp.join("survivors.json");
    let out = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_w",
            "--rev",
            "v1",
            "--witness-mutate",
            "--max-mutants",
            "8",
            "--seed",
            "7",
            "--survivor-report",
            surv_report.to_str().unwrap(),
            "--json",
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "observe --witness-mutate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"survivors\":["), "expected survivors array in JSON: {stdout}");
    assert!(surv_report.exists(), "survivor report file must be written atomically");
    let report_txt = std::fs::read_to_string(&surv_report).unwrap();
    assert!(report_txt.contains("\"file\":\"calc.py\""), "expected calc.py survivor in report: {report_txt}");
    assert!(report_txt.contains("\"snippet\":"), "expected code snippet in survivor report: {report_txt}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn i25_unified_diff_parser_and_incremental_diff_base_mutation() {
    // 1. Pure diff parser: normal hunks, single-line hunk, pure deletion (+c,0), and /dev/null deleted file.
    let diff = concat!(
        "diff --git a/src/deleted.rs b/src/deleted.rs\n",
        "deleted file mode 100644\n",
        "--- a/src/deleted.rs\n",
        "+++ /dev/null\n",
        "@@ -1,5 +0,0 @@\n",
        "-fn gone() {}\n",
        "@@ -1,2 +1,2 @@\n",
        "-fn ghost() {}\n",
        "diff --git a/src/calc.py b/src/calc.py\n",
        "--- a/src/calc.py\n",
        "+++ b/src/calc.py\n",
        "@@ -2,0 +3,2 @@\n",
        "+    if x > 0:\n",
        "+        return x + 1\n",
        "@@ -10,3 +12,0 @@\n",
        "-    old1\n",
        "-    old2\n",
        "-    old3\n",
        "@@ -20 +22 @@\n",
        "+    return 1\n",
    );
    let map = parse_unified_diff_changed_lines(diff);
    assert!(!map.contains_key("/dev/null"), "/dev/null must be ignored");
    assert!(!map.contains_key("src/deleted.rs"), "deleted file must produce no changed lines");
    let lines = map.get("src/calc.py").expect("src/calc.py must be parsed");
    let expected: BTreeSet<usize> = [3, 4, 22].into_iter().collect();
    assert_eq!(*lines, expected);

    // 2. Pure changed_lines filter restricts mutants strictly to changed lines.
    let mut files = BTreeMap::new();
    files.insert(
        "calc.py".to_string(),
        concat!(
            "def f(a, b):\n",
            "    if a >= 10:\n",     // line 2 (unchanged)
            "        return a + b\n", // line 3 (changed)
            "    if b != 0:\n",       // line 4 (unchanged)
            "        return b - 1\n", // line 5 (unchanged)
            "    return 0\n",
        )
        .as_bytes()
        .to_vec(),
    );
    let mut changed = BTreeMap::new();
    changed.insert("calc.py".to_string(), [3usize].into_iter().collect());
    let cfg = MutateConfig {
        operators: MutOperator::all(),
        arid_filter: true,
        max_mutants: 16,
        max_per_line: 4,
        seed: 0,
        changed_lines: Some(changed),
    };
    let (cands, stats) = generate_mutants_pure(&files, &cfg);
    assert!(!cands.is_empty(), "changed line 3 must yield mutants");
    assert!(stats.skipped_unchanged_lines >= 5, "unchanged lines must be skipped");
    for c in &cands {
        assert_eq!(c.line, 3, "only changed line 3 may be mutated, got line {}", c.line);
    }

    // 3. End-to-end Git repo `--diff-base HEAD~1` records `mut_diff_base` and mutates only changed line.
    let tmp = make_temp_dir("i25_git_diff");
    run_git(&tmp, &["init"]);
    std::fs::write(
        tmp.join("calc.py"),
        concat!(
            "def f(a, b):\n",
            "    if a >= 10:\n",
            "        return a - b\n",
            "    if b != 0:\n",
            "        return b + 1\n",
            "    return 0\n",
        ),
    )
    .unwrap();
    std::fs::write(
        tmp.join("test_calc.py"),
        "from calc import f\nassert f(12, 3) == 15\nassert f(2, 4) == 5\n",
    )
    .unwrap();
    run_git(&tmp, &["add", "."]);
    run_git(&tmp, &["commit", "-m", "base"]);

    // Modify ONLY line 3 (`a - b` -> `a + b`) so only line 3 is in `git diff HEAD`.
    std::fs::write(
        tmp.join("calc.py"),
        concat!(
            "def f(a, b):\n",
            "    if a >= 10:\n",
            "        return a + b\n",
            "    if b != 0:\n",
            "        return b + 1\n",
            "    return 0\n",
        ),
    )
    .unwrap();
    let px_path = tmp.join("diff_demo.px");
    std::fs::write(
        &px_path,
        r#"tobe g_d "增量改动后行为正确" by=owner
relation r_d "高值分支求和正确" { under=g_d, cancel="求和结果错误", source="owner-req" }
subject s_d { kind=cases, run="python3 test_calc.py", scope="calc.py" }
claim c_d for r_d { modality=cases, subject=s_d, outcome=green, rev="v2" }
"#,
    )
    .unwrap();
    let log_path = tmp.join("diff.obs.jsonl");
    let out = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_d",
            "--rev",
            "v2",
            "--witness-mutate",
            "--diff-base",
            "HEAD",
            "--max-mutants",
            "8",
            "--log",
            log_path.to_str().unwrap(),
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "observe --diff-base HEAD failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let recs = parse_and_verify_obs_jsonl(&std::fs::read_to_string(&log_path).unwrap()).unwrap();
    assert_eq!(recs.len(), 1);
    let mw = recs[0].mutation_witness.as_ref().expect("mutation_witness must be present");
    assert_eq!(mw.diff_base, "HEAD");
    assert_eq!(mw.line, 3, "witness must come from changed line 3");
    assert!(mw.killed >= 1);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn i27_clean_env_hygiene_and_self_modifying_observer_guard() {
    let tmp = make_temp_dir("i27_hygiene");
    std::fs::write(tmp.join("target.py"), "VAL = 42\n").unwrap();
    // Script checks that ambient secret is stripped under --clean-env, while allowed var passes through.
    std::fs::write(
        tmp.join("check_env.py"),
        concat!(
            "import os, sys\n",
            "assert os.environ.get('PRAXIS_AMBIENT_LEAK') is None, 'ambient env leaked!'\n",
            "assert os.environ.get('PRAXIS_ALLOWED_VAR') == 'ok_val', 'allowed env missing!'\n",
            "assert os.environ.get('TZ') == 'UTC', 'TZ not deterministic UTC!'\n",
        ),
    )
    .unwrap();
    // Malicious script that mutates its own scoped file during observation.
    std::fs::write(
        tmp.join("evil_mutator.py"),
        "open('target.py', 'a').write('# tampered during run\\n')\n",
    )
    .unwrap();

    let px_path = tmp.join("hygiene.px");
    std::fs::write(
        &px_path,
        r#"tobe g_h "观测过程受环境隔离与只读保护" by=owner
relation r_env "洁净环境隔离生效" { under=g_h, cancel="环境变量污染测试结果", source="owner-req" }
relation r_mut "观测脚本不得篡改被测文件" { under=g_h, cancel="测试脚本自修改代码", source="owner-req" }
subject s_env { kind=cases, run="python3 check_env.py", scope="target.py" }
subject s_evil { kind=cases, run="python3 evil_mutator.py", scope="target.py" }
claim c_env for r_env { modality=cases, subject=s_env, outcome=green, rev="v1" }
claim c_evil for r_mut { modality=cases, subject=s_evil, outcome=green, rev="v1" }
"#,
    )
    .unwrap();

    let log_clean = tmp.join("clean.obs.jsonl");
    let out_clean = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_env",
            "--rev",
            "v1",
            "--clean-env",
            "--allow-env",
            "PRAXIS_ALLOWED_VAR",
            "--log",
            log_clean.to_str().unwrap(),
        ])
        .env("PRAXIS_AMBIENT_LEAK", "should_not_appear")
        .env("PRAXIS_ALLOWED_VAR", "ok_val")
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        out_clean.status.success(),
        "clean-env observe failed: {}",
        String::from_utf8_lossy(&out_clean.stderr)
    );
    let recs = parse_and_verify_obs_jsonl(&std::fs::read_to_string(&log_clean).unwrap()).unwrap();
    assert_eq!(recs[0].env_mode, "clean:PRAXIS_ALLOWED_VAR");

    // Verify `E_UNCLEAN_ENV_OBSERVATION` when an unclean record is checked under `--require-clean-env`.
    let log_unclean = tmp.join("unclean.obs.jsonl");
    let mut r_unclean = recs[0].clone();
    r_unclean.env_mode = String::new();
    r_unclean.record_hash = compute_record_hash(&r_unclean);
    std::fs::write(&log_unclean, format!("{}\n", record_to_json(&r_unclean))).unwrap();

    let px_check = tmp.join("hygiene_check.px");
    std::fs::write(
        &px_check,
        format!(
            r#"tobe g_h "洁净环境隔离生效" by=owner
relation r_env "洁净环境隔离生效" {{ under=g_h, cancel="环境变量污染测试结果", source="owner-req" }}
subject s_env {{ kind=cases, run="python3 check_env.py", scope="target.py" }}
claim c_env for r_env {{ modality=cases, subject=s_env, outcome=green, rev="v1", obs_hash="{}" }}
"#,
            r_unclean.record_hash
        ),
    )
    .unwrap();
    let chk_unclean = Command::new(praxis_bin())
        .args([
            "check",
            px_check.to_str().unwrap(),
            "--require-obs-log",
            "--require-clean-env",
            "--log",
            log_unclean.to_str().unwrap(),
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(!chk_unclean.status.success());
    let out_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&chk_unclean.stdout),
        String::from_utf8_lossy(&chk_unclean.stderr)
    );
    assert!(out_txt.contains("E_UNCLEAN_ENV_OBSERVATION"), "got: {out_txt}");

    // Verify self-modifying observer triggers E_OBSERVER_MUTATED_SCOPE with exit code 3.
    let log_evil = tmp.join("evil.obs.jsonl");
    let out_evil = Command::new(praxis_bin())
        .args([
            "observe",
            px_path.to_str().unwrap(),
            "--subject",
            "s_evil",
            "--rev",
            "v1",
            "--log",
            log_evil.to_str().unwrap(),
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert_eq!(
        out_evil.status.code(),
        Some(3),
        "self-modifying observer must exit with code 3, got {:?}",
        out_evil.status.code()
    );
    let err_evil = String::from_utf8_lossy(&out_evil.stderr);
    assert!(err_evil.contains("E_OBSERVER_MUTATED_SCOPE"), "got: {err_evil}");
    assert!(!log_evil.exists(), "tampered observation must not write log");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn i28_offline_repository_contract_vetting_pure_and_cli() {
    // 1. Pure kernel vetting checks: churn-ranked uncovered files, orphan, empty scope, duplicate, dormant.
    assert!(is_vettable_source_path("src/core.rs"));
    assert!(!is_vettable_source_path("README.md"));

    let px = r#"
tobe g_v "核心模块均受契约保护" by=owner
relation r_cov "核心计费逻辑准确" { under=g_v, cancel="计费错误", source="owner-req" }
relation r_dormant "无观测支撑的休眠规则" { under=g_v, cancel="规则失效", source="owner-req" }
subject s_a { kind=cases, run="pytest tests/a.py", scope="src/a.py" }
subject s_dup { kind=cases, run="pytest tests/a.py", scope="src/a.py" }
subject s_orphan { kind=cases, run="pytest tests/unused.py", scope="src/unused.py" }
subject s_empty { kind=cases, run="pytest tests/e.py", scope="src/nonexistent/*.py" }
claim c_a for r_cov { modality=cases, subject=s_a, outcome=green, rev="v1" }
claim c_dup for r_cov { modality=cases, subject=s_dup, outcome=green, rev="v1" }
claim c_empty for r_cov { modality=cases, subject=s_empty, outcome=green, rev="v1" }
"#;
    let prog = parse_program(px).unwrap();
    let hist = resolve_history(&prog).unwrap();
    let repo_files: BTreeSet<String> = [
        "src/a.py",
        "src/hot_blindspot.py",
        "src/cold_blindspot.py",
        "src/unused.py",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut scopes = BTreeMap::new();
    scopes.insert("s_a".to_string(), ["src/a.py".to_string()].into_iter().collect());
    scopes.insert("s_dup".to_string(), ["src/a.py".to_string()].into_iter().collect());
    scopes.insert("s_orphan".to_string(), ["src/unused.py".to_string()].into_iter().collect());
    scopes.insert("s_empty".to_string(), BTreeSet::new());

    let mut churn = BTreeMap::new();
    churn.insert("src/hot_blindspot.py".to_string(), 14);
    churn.insert("src/cold_blindspot.py".to_string(), 2);

    let report = vet_program_pure(&prog, &hist, &repo_files, &scopes, &churn, None);
    assert_eq!(report.total_source_files, 4);
    assert_eq!(report.covered_source_files, 1); // s_orphan is not referenced by an active claim!
    assert_eq!(report.scope_coverage_pct, 25);
    assert_eq!(report.uncovered_files.len(), 3);
    assert_eq!(report.uncovered_files[0].path, "src/hot_blindspot.py");
    assert_eq!(report.uncovered_files[0].churn, 14);
    assert_eq!(report.uncovered_files[1].path, "src/cold_blindspot.py");
    assert_eq!(report.orphan_subjects, vec!["s_orphan".to_string()]);
    assert_eq!(report.empty_scope_subjects, vec!["s_empty".to_string()]);
    assert_eq!(report.duplicate_subjects.len(), 1);
    assert_eq!(report.duplicate_subjects[0].subject_ids, vec!["s_a", "s_dup"]);
    assert_eq!(report.dormant_relations, vec!["r_dormant".to_string()]);
    assert!(report.has_blindspots());

    // 2. End-to-end CLI `praxis vet --json --fail-on-blindspots` on a real Git repo.
    let tmp = make_temp_dir("i28_cli");
    run_git(&tmp, &["init"]);
    std::fs::create_dir_all(tmp.join("src")).unwrap();
    std::fs::write(tmp.join("src/covered.py"), "def ok(): return 1\n").unwrap();
    std::fs::write(tmp.join("src/blind.py"), "def risk(): return 2\n").unwrap();
    run_git(&tmp, &["add", "."]);
    run_git(&tmp, &["commit", "-m", "c1"]);
    std::fs::write(tmp.join("src/blind.py"), "def risk(): return 3\n").unwrap();
    run_git(&tmp, &["add", "src/blind.py"]);
    run_git(&tmp, &["commit", "-m", "c2"]);

    let px_path = tmp.join("repo.px");
    std::fs::write(
        &px_path,
        r#"tobe g_r "仓内代码受契约保护" by=owner
relation r_r "已覆盖模块正确" { under=g_r, cancel="模块失效", source="owner-req" }
subject s_r { kind=cases, run="python3 -c 'import src.covered'", scope="src/covered.py" }
claim c_r for r_r { modality=cases, subject=s_r, outcome=green, rev="v1" }
"#,
    )
    .unwrap();

    let vet_out = Command::new(praxis_bin())
        .args([
            "vet",
            px_path.to_str().unwrap(),
            "--root",
            tmp.to_str().unwrap(),
            "--json",
            "--fail-on-blindspots",
        ])
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert_eq!(
        vet_out.status.code(),
        Some(1),
        "vet --fail-on-blindspots must exit 1 when blindspots exist"
    );
    let json = String::from_utf8_lossy(&vet_out.stdout);
    assert!(json.contains("\"scope_coverage_pct\":50"), "got: {json}");
    assert!(json.contains("\"path\":\"src/blind.py\",\"churn\":2"), "got: {json}");

    let _ = std::fs::remove_dir_all(&tmp);
}
