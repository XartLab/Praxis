//! P1-B Integration & Soundness Test Suite:
//! 1. Per-subject sharded hash-chained observation logs + 0-conflict parallel Git merge + exit-3 tamper
//! 2. `praxis obs migrate` + lossless `praxis obs compact` (0 `.px` hash churn, `COMPACTED_OBS_EPOCH`, post-compaction append, header tamper)
//! 3. Post-hoc batch acceptance (`praxis observe --stale`), Domain Core vs. Stage Task (`tier = core|task`, `status = active|retired`), `E_RETIRE_CORE_FORBIDDEN` parity, and projection-first `vet --fail-on-violations`
//! 4. Deterministic Architectural Simplification & Adjustment Advisor (`praxis advise`: rules A1–A7 + live Praxis self-repo parity)

use praxis::advise::{advise_architecture_pure, advise_to_json, advise_to_text, find_sccs_iterative};
use praxis::praxis::{verify_praxis_pure, VerifyOptions};
use praxis::vet::{vet_program_deep_with_graph, ImportEdge};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("praxis_p1b_{tag}_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp test dir");
    p
}

fn praxis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_praxis"))
}

fn praxis_core_bin() -> PathBuf {
    let main_bin = praxis_bin();
    let dir = main_bin.parent().expect("bin parent");
    let candidate = dir.join("praxis-core");
    if candidate.exists() {
        return candidate;
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_dir = dir
        .parent()
        .expect("debug dir parent")
        .to_path_buf();
    let status = Command::new("cargo")
        .args(["build", "-p", "praxis-core", "--bin", "praxis-core"])
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&manifest_dir)
        .status()
        .expect("build praxis-core");
    assert!(status.success(), "cargo build praxis-core failed");
    assert!(candidate.exists(), "praxis-core binary missing at {}", candidate.display());
    candidate
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p1b_sharded_obs_parallel_branch_zero_conflict_and_tamper_exit3() {
    let dir = unique_tmp_dir("sharded_git");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
    fs::write(dir.join("src/b.rs"), "pub fn b() -> i32 { 2 }\n").unwrap();

    let spec = r#"tobe g_main "Keep module A and module B independently verified" by=owner
relation r_a "Module A passes verification" {
  under=g_main,
  cancel="Module A guarantee drops",
  source="owner-req"
}
relation r_b "Module B passes verification" {
  under=g_main,
  cancel="Module B guarantee drops",
  source="owner-req"
}
subject s_a { kind=cases, run="test -f src/a.rs", scope="src/a.rs" }
subject s_b { kind=cases, run="test -f src/b.rs", scope="src/b.rs" }
claim c_a for r_a { modality=cases, subject=s_a, outcome=green, rev="init", obs_hash="000000000000" }
claim c_b for r_b { modality=cases, subject=s_b, outcome=green, rev="init", obs_hash="000000000000" }
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, spec).unwrap();

    // Initialize git repo and commit baseline.
    run_git(&dir, &["init", "-b", "main"]);
    run_git(&dir, &["config", "user.email", "praxis-test@example.com"]);
    run_git(&dir, &["config", "user.name", "Praxis Test"]);
    run_git(&dir, &["add", "."]);
    run_git(&dir, &["commit", "-m", "baseline"]);

    // Branch A: observe s_a into .praxis/obs/s_a.jsonl (sharded).
    run_git(&dir, &["checkout", "-b", "branch-a"]);
    let out_a = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--subject", "s_a", "--sharded"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out_a.status.success(),
        "observe s_a failed: {}",
        String::from_utf8_lossy(&out_a.stderr)
    );
    assert!(dir.join(".praxis/obs/s_a.jsonl").is_file());
    run_git(&dir, &["add", ".praxis/obs/s_a.jsonl"]);
    run_git(&dir, &["commit", "-m", "observe s_a"]);

    // Branch B from main: observe s_b into .praxis/obs/s_b.jsonl (sharded).
    run_git(&dir, &["checkout", "main"]);
    run_git(&dir, &["checkout", "-b", "branch-b"]);
    let out_b = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--subject", "s_b", "--sharded"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out_b.status.success(),
        "observe s_b failed: {}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert!(dir.join(".praxis/obs/s_b.jsonl").is_file());
    run_git(&dir, &["add", ".praxis/obs/s_b.jsonl"]);
    run_git(&dir, &["commit", "-m", "observe s_b"]);

    // Merge both parallel branches into main with ZERO conflicts!
    run_git(&dir, &["checkout", "main"]);
    run_git(&dir, &["merge", "--no-edit", "branch-a"]);
    run_git(&dir, &["merge", "--no-edit", "branch-b"]);
    assert!(dir.join(".praxis/obs/s_a.jsonl").is_file());
    assert!(dir.join(".praxis/obs/s_b.jsonl").is_file());

    // Sync claims from merged sharded obs directory.
    let sync_rep = praxis::runner::sync_claims_from_log(
        &px_path,
        &dir.join(".praxis/obs"),
        &[],
    )
    .expect("sync claims from merged sharded dir");
    assert_eq!(sync_rep.updated_claims.len(), 2);

    // Both `praxis check --require-obs-log` and `praxis-core --cross-check` auto-discover .praxis/obs and PASS.
    let chk = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "praxis check failed on sharded dir: stdout={} stderr={}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    let core = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        core.status.success(),
        "praxis-core failed on sharded dir: stdout={} stderr={}",
        String::from_utf8_lossy(&core.stdout),
        String::from_utf8_lossy(&core.stderr)
    );

    // Adversarial test 1: 1-byte tamper in shard s_a.jsonl -> exit code 3 in both praxis and praxis-core.
    let shard_a = dir.join(".praxis/obs/s_a.jsonl");
    let orig_a = fs::read_to_string(&shard_a).unwrap();
    let tampered_a = orig_a.replacen("\"exit_code\":0", "\"exit_code\":1", 1);
    assert_ne!(orig_a, tampered_a);
    fs::write(&shard_a, &tampered_a).unwrap();

    let chk_t = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(chk_t.status.code(), Some(3), "1-byte shard tamper must exit 3");

    let core_t = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(core_t.status.code(), Some(3), "praxis-core must reject 1-byte shard tamper with exit 3");

    // Adversarial test 2: swap valid shard s_b content into s_a.jsonl (subject_id mismatch) -> exit code 3.
    let orig_b = fs::read_to_string(dir.join(".praxis/obs/s_b.jsonl")).unwrap();
    fs::write(&shard_a, &orig_b).unwrap();

    let chk_swap = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(chk_swap.status.code(), Some(3), "shard subject_id swap must exit 3");

    let core_swap = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(core_swap.status.code(), Some(3), "praxis-core must reject shard subject_id swap with exit 3");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p1b_obs_migrate_and_epoch_compaction_zero_px_churn() {
    let dir = unique_tmp_dir("compact");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/core.rs"), "pub fn core() -> i32 { 42 }\n").unwrap();

    let spec = r#"tobe g_main "Keep core verified across log compaction epochs" by=owner
relation r_core "Core module passes verification" {
  under=g_main,
  cancel="Core guarantee drops",
  source="owner-req"
}
subject s_core { kind=cases, run="test -f src/core.rs", scope="src/core.rs" }
claim c_core for r_core { modality=cases, subject=s_core, outcome=green, rev="v0", obs_hash="000000000000" }
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, spec).unwrap();

    // Create 6 legacy monolithic observations.
    for i in 0..6 {
        let rev = format!("v{i}");
        let out = Command::new(praxis_bin())
            .args(["observe", "praxis.px", "--subject", "s_core", "--rev", &rev, "--sync-claims"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "legacy observe {i} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(dir.join("praxis.px.obs.jsonl").is_file());

    // Migrate legacy monolithic log to per-subject sharded dir and sync claims.
    let mig = Command::new(praxis_bin())
        .args(["obs", "migrate", "praxis.px", "--sync-claims", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        mig.status.success(),
        "obs migrate failed: {}",
        String::from_utf8_lossy(&mig.stderr)
    );
    let mig_stdout = String::from_utf8_lossy(&mig.stdout);
    assert!(mig_stdout.contains("\"shards_written\":1"), "mig={mig_stdout}");
    assert!(mig_stdout.contains("\"source_records\":6"), "mig={mig_stdout}");

    // Snapshot .px bytes and latest record_hash BEFORE compaction.
    let px_before = fs::read_to_string(&px_path).unwrap();
    let shard_path = dir.join(".praxis/obs/s_core.jsonl");
    let before_recs = praxis::runner::read_and_verify_log(&shard_path).unwrap();
    assert_eq!(before_recs.len(), 6);
    let tail_hashes_before: Vec<String> = before_recs[4..]
        .iter()
        .map(|r| r.record_hash.clone())
        .collect();

    // Compact keeping only the last 2 records!
    let cmp = Command::new(praxis_bin())
        .args(["obs", "compact", "praxis.px", "--keep-tail", "2", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        cmp.status.success(),
        "obs compact failed: {}",
        String::from_utf8_lossy(&cmp.stderr)
    );
    let cmp_stdout = String::from_utf8_lossy(&cmp.stdout);
    assert!(cmp_stdout.contains("\"total_archived_records\":4"), "stdout={cmp_stdout}");
    assert!(cmp_stdout.contains("\"total_retained_records\":2"), "stdout={cmp_stdout}");

    // Verify retained tail kept EXACT original record_hash values -> ZERO .px churn!
    let (after_recs, epochs, _) = praxis::runner::read_and_verify_log_with_meta(&shard_path).unwrap();
    assert_eq!(after_recs.len(), 2);
    assert_eq!(epochs.len(), 1);
    assert_eq!(epochs[0].archived_count, 4);
    assert_eq!(epochs[0].archived_seq_start, 0);
    assert_eq!(epochs[0].archived_seq_end, 3);
    let tail_hashes_after: Vec<String> = after_recs.iter().map(|r| r.record_hash.clone()).collect();
    assert_eq!(tail_hashes_before, tail_hashes_after, "compaction must NOT alter retained record_hash values");
    assert_eq!(px_before, fs::read_to_string(&px_path).unwrap(), "compaction requires ZERO .px churn");

    // Verify both `praxis check --require-obs-log` and `praxis-core --cross-check` PASS
    // AND surface `COMPACTED_OBS_EPOCH` transparently in numbered assumptions / axioms!
    let chk = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(chk.status.success(), "check after compact failed: {}", String::from_utf8_lossy(&chk.stderr));

    let ax = Command::new(praxis_bin())
        .args(["axioms", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(ax.status.success());
    let ax_out = String::from_utf8_lossy(&ax.stdout);
    assert!(
        ax_out.contains("COMPACTED_OBS_EPOCH"),
        "compacted epoch assumption must be surfaced transparently in axioms: {ax_out}"
    );

    let core = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        core.status.success(),
        "praxis-core failed after compact: stdout={} stderr={}",
        String::from_utf8_lossy(&core.stdout),
        String::from_utf8_lossy(&core.stderr)
    );

    // Append another observation AFTER compaction -> must chain smoothly with seq=6!
    let obs_post = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--subject", "s_core", "--rev", "v6", "--sync-claims"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        obs_post.status.success(),
        "post-compaction observe failed: {}",
        String::from_utf8_lossy(&obs_post.stderr)
    );
    let (post_recs, post_epochs, _) = praxis::runner::read_and_verify_log_with_meta(&shard_path).unwrap();
    assert_eq!(post_recs.len(), 3);
    assert_eq!(post_recs.last().unwrap().seq, 6);
    assert_eq!(post_epochs.len(), 1);

    let chk_post = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(chk_post.status.success());

    // Tamper 1 byte in the leading epoch_checkpoint header -> exit code 3 in both praxis and praxis-core!
    let raw_shard = fs::read_to_string(&shard_path).unwrap();
    let tampered = raw_shard.replacen("\"archived_seq_end\":3", "\"archived_seq_end\":2", 1);
    assert_ne!(raw_shard, tampered);
    fs::write(&shard_path, &tampered).unwrap();

    let chk_t = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(chk_t.status.code(), Some(3), "epoch_checkpoint tamper must exit 3");

    let core_t = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(core_t.status.code(), Some(3), "praxis-core must reject epoch_checkpoint tamper with exit 3");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p1b_observe_stale_batch_contract_tier_lifecycle_and_vet_gate() {
    let dir = unique_tmp_dir("stale_tier");
    fs::create_dir_all(dir.join("src/core")).unwrap();
    fs::create_dir_all(dir.join("src/task")).unwrap();
    fs::create_dir_all(dir.join("src/ui")).unwrap();
    fs::write(dir.join("src/core/mod.rs"), "pub fn core_val() -> i32 { 1 }\n").unwrap();
    fs::write(dir.join("src/task/mod.rs"), "pub fn task_val() -> i32 { 2 }\n").unwrap();
    fs::write(dir.join("src/ui/mod.rs"), "pub fn ui_val() -> i32 { 3 }\n").unwrap();

    let spec = r#"tobe g_main "Keep domain core locked while stage task constraints retire cleanly" by=owner
relation r_core "Core invariant always holds" {
  under=g_main,
  tier=core,
  cancel="Core safety broken",
  source="owner-req"
}
relation r_task_active "Current stage migration check holds" {
  under=g_main,
  tier=task,
  status=active,
  cancel="Stage migration check dropped",
  source="stage-plan"
}
relation r_task_retired "Legacy temporary migration check retired" {
  under=g_main,
  tier=task,
  status=retired,
  cancel="No longer required after migration",
  source="stage-plan"
}
forbids f_core_no_ui "Core must not import UI" { from="src/core/**", to="src/ui/**" }
subject s_core { kind=cases, run="test -f src/core/mod.rs", scope="src/core/**" }
subject s_task { kind=cases, run="test -f src/task/mod.rs", scope="src/task/**" }
subject s_retired { kind=cases, run="exit 99", scope="src/task/**" }
claim c_core for r_core { modality=cases, subject=s_core, outcome=green, rev="v1", obs_hash="000000000000" }
claim c_task for r_task_active { modality=cases, subject=s_task, outcome=green, rev="v1", obs_hash="000000000000" }
claim c_retired for r_task_retired { modality=sorry, verdict=sorry, subject=s_retired, detail="retired stage task" }
"#;
    let px_path = dir.join("praxis.px");
    fs::write(&px_path, spec).unwrap();

    // Pass 1: `praxis observe --stale --sharded --sync-claims` observes s_core + s_task, skips s_retired!
    let pass1 = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--stale", "--sharded", "--sync-claims", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        pass1.status.success(),
        "stale pass 1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pass1.stdout),
        String::from_utf8_lossy(&pass1.stderr)
    );
    let p1 = String::from_utf8_lossy(&pass1.stdout);
    assert!(p1.contains("\"observed\":2"), "p1={p1}");
    assert!(p1.contains("\"skipped_fresh\":0"), "p1={p1}");
    assert!(p1.contains("\"skipped_retired\":1"), "p1={p1}");

    // Pass 2: no edits -> skips both fresh subjects (`observed=0`, `skipped_fresh=2`, `skipped_retired=1`).
    let pass2 = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--stale", "--sharded", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(pass2.status.success());
    let p2 = String::from_utf8_lossy(&pass2.stdout);
    assert!(p2.contains("\"observed\":0"), "p2={p2}");
    assert!(p2.contains("\"skipped_fresh\":2"), "p2={p2}");
    assert!(p2.contains("\"skipped_retired\":1"), "p2={p2}");

    // Edit ONLY src/task/mod.rs -> Pass 3 re-observes ONLY s_task (`observed=1`, `skipped_fresh=1`, `skipped_retired=1`).
    fs::write(dir.join("src/task/mod.rs"), "pub fn task_val() -> i32 { 200 }\n").unwrap();
    let pass3 = Command::new(praxis_bin())
        .args(["observe", "praxis.px", "--stale", "--sharded", "--sync-claims", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(pass3.status.success());
    let p3 = String::from_utf8_lossy(&pass3.stdout);
    assert!(p3.contains("\"observed\":1"), "p3={p3}");
    assert!(p3.contains("\"skipped_fresh\":1"), "p3={p3}");
    assert!(p3.contains("\"skipped_retired\":1"), "p3={p3}");
    assert!(p3.contains("\"subject_id\":\"s_task\""), "p3={p3}");

    // Both `praxis check --require-obs-log` and `praxis-core --cross-check` PASS cleanly (retired task sorry doesn't block!).
    let chk = Command::new(praxis_bin())
        .args(["check", "praxis.px", "--require-obs-log", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "check failed with retired task: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let core = Command::new(praxis_core_bin())
        .args(["praxis.px", "--require-obs-log", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        core.status.success(),
        "praxis-core failed with retired task: {}",
        String::from_utf8_lossy(&core.stderr)
    );

    // Projection-first `praxis vet`: src/ui/mod.rs is uncovered (blindspot), no hard violation:
    // - default `praxis vet` -> exit 0
    // - `praxis vet --fail-on-violations` -> exit 0 (blindspots are informational, not hard violations!)
    // - `praxis vet --fail-on-blindspots` -> exit 1
    let vet_def = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(vet_def.status.success());
    let vet_j = String::from_utf8_lossy(&vet_def.stdout);
    assert!(!vet_j.contains("\"r_task_retired\""), "retired task must be excluded from dormant_relations: {vet_j}");

    let vet_viol_ok = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--fail-on-violations"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        vet_viol_ok.status.success(),
        "blindspot-only repo must pass --fail-on-violations: {}",
        String::from_utf8_lossy(&vet_viol_ok.stderr)
    );

    let vet_blind_fail = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--fail-on-blindspots"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!vet_blind_fail.status.success(), "--fail-on-blindspots must fail on uncovered src/ui/mod.rs");

    // Introduce a `forbids` boundary leak (`src/core/mod.rs` importing `src/ui/mod.rs`) -> `--fail-on-violations` FAILS!
    fs::write(
        dir.join("src/core/mod.rs"),
        "use crate::ui::ui_val;\npub fn core_val() -> i32 { ui_val() }\n",
    )
    .unwrap();
    let vet_viol_fail = Command::new(praxis_bin())
        .args(["vet", "praxis.px", "--fail-on-violations", "--no-cache"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        !vet_viol_fail.status.success(),
        "--fail-on-violations must fail on forbids boundary leak"
    );

    // Soundness check: retiring a `tier = core` relation MUST be rejected with `E_RETIRE_CORE_FORBIDDEN`
    // in BOTH `praxis check` AND `praxis-core --cross-check`!
    let illegal_spec = spec.replace("tier=core,\n", "tier=core,\n  status=retired,\n");
    fs::write(&px_path, &illegal_spec).unwrap();

    let chk_bad = Command::new(praxis_bin())
        .args(["check", "praxis.px"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!chk_bad.status.success());
    let chk_bad_err = String::from_utf8_lossy(&chk_bad.stderr);
    assert!(
        chk_bad_err.contains("E_RETIRE_CORE_FORBIDDEN"),
        "expected E_RETIRE_CORE_FORBIDDEN in praxis check stderr: {chk_bad_err}"
    );

    let core_bad = Command::new(praxis_core_bin())
        .args(["praxis.px", "--cross-check"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!core_bad.status.success());
    let core_bad_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&core_bad.stdout),
        String::from_utf8_lossy(&core_bad.stderr)
    );
    assert!(
        core_bad_out.contains("E_RETIRE_CORE_FORBIDDEN"),
        "expected E_RETIRE_CORE_FORBIDDEN in praxis-core output: {core_bad_out}"
    );
    assert!(
        !core_bad_out.contains("ORACLE DISAGREEMENT"),
        "ref_oracle must agree with kernel on E_RETIRE_CORE_FORBIDDEN: {core_bad_out}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p1b_advise_deterministic_rules_a1_to_a7_and_self_repo() {
    // 1. Verify iterative Tarjan SCC handles cycles cleanly with zero recursion.
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    adj.entry("a.rs".into()).or_default().insert("b.rs".into());
    adj.entry("b.rs".into()).or_default().insert("c.rs".into());
    adj.entry("c.rs".into()).or_default().insert("a.rs".into());
    adj.entry("d.rs".into()).or_default().insert("e.rs".into());
    let sccs = find_sccs_iterative(&adj);
    assert_eq!(sccs, vec![vec!["a.rs".to_string(), "b.rs".to_string(), "c.rs".to_string()]]);

    // 2. Construct a deterministic synthetic architecture triggering A1, A2, A3, A4, A5, A6, A7.
    let px = r#"tobe g_arch "Keep module architecture simple and decoupled" by=owner
relation r_a "Module A stays decoupled from UI" {
  under=g_arch,
  tier=core,
  cancel="Core leaks into UI",
  source="owner-req"
}
relation r_b "Module B stays well-formed" {
  under=g_arch,
  tier=core,
  cancel="Module B drifts",
  source="owner-req"
}
relation r_dormant_core "Dormant unverified core contract" {
  under=g_arch,
  tier=core,
  cancel="Dormant contract noise",
  source="owner-req"
}
relation r_old_task "Stage task already holding" {
  under=g_arch,
  tier=task,
  status=active,
  cancel="Stage task drops",
  source="stage-plan"
}
forbids f_a_no_ui "Module A must not import UI" { from="src/a/**", to="src/ui/**" }
subject s_a { kind=cases, run="true", scope="src/a/**" }
subject s_b { kind=cases, run="true", scope="src/b/**" }
subject s_broad { kind=cases, run="true", scope="src/**" }
subject s_orphan { kind=cases, run="true", scope="src/orphan.rs" }
claim c_a for r_a { modality=cases, subject=s_a, outcome=green, rev="v1" }
claim c_b for r_b { modality=cases, subject=s_b, outcome=green, rev="v1" }
claim c_task for r_old_task { modality=cases, subject=s_broad, outcome=green, rev="v1" }
"#;
    let (prog, hist, _) = praxis::load_and_verify_pure(px, &VerifyOptions::default()).unwrap();
    let praxis_report = verify_praxis_pure(&prog, &hist, &VerifyOptions::default());

    let mut file_lines: BTreeMap<String, usize> = BTreeMap::new();
    file_lines.insert("src/a/god.rs".into(), 1200);
    file_lines.insert("src/a/helper.rs".into(), 100);
    file_lines.insert("src/b/mod.rs".into(), 200);
    file_lines.insert("src/ui/view.rs".into(), 150);
    file_lines.insert("src/x1.rs".into(), 80);
    file_lines.insert("src/x2.rs".into(), 80);
    file_lines.insert("src/x3.rs".into(), 80);
    file_lines.insert("src/x4.rs".into(), 80);
    file_lines.insert("src/x5.rs".into(), 80);
    file_lines.insert("src/x6.rs".into(), 80);
    file_lines.insert("src/orphan.rs".into(), 50);

    let repo_sources: BTreeSet<String> = file_lines.keys().cloned().collect();
    let mut scope_set: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    scope_set.insert(
        "s_a".into(),
        ["src/a/god.rs", "src/a/helper.rs"]
            .into_iter()
            .map(String::from)
            .collect(),
    );
    scope_set.insert(
        "s_b".into(),
        ["src/b/mod.rs"].into_iter().map(String::from).collect(),
    );
    scope_set.insert("s_broad".into(), repo_sources.clone());
    scope_set.insert(
        "s_orphan".into(),
        ["src/orphan.rs"].into_iter().map(String::from).collect(),
    );

    let edge = |t: &str| ImportEdge {
        target: t.to_string(),
        type_only: false,
    };
    let mut import_graph: BTreeMap<String, Vec<ImportEdge>> = BTreeMap::new();
    import_graph.insert(
        "src/a/god.rs".into(),
        vec![
            edge("src/b/mod.rs"),
            edge("src/ui/view.rs"),
            edge("src/x1.rs"),
            edge("src/x2.rs"),
            edge("src/x3.rs"),
            edge("src/x4.rs"),
            edge("src/x5.rs"),
            edge("src/x6.rs"),
        ],
    );
    import_graph.insert("src/b/mod.rs".into(), vec![edge("src/a/god.rs")]);
    import_graph.insert("src/a/helper.rs".into(), vec![edge("src/ui/view.rs")]);
    import_graph.insert("src/x1.rs".into(), vec![edge("src/a/god.rs")]);
    import_graph.insert("src/x2.rs".into(), vec![edge("src/a/god.rs")]);
    import_graph.insert("src/x3.rs".into(), vec![edge("src/a/god.rs")]);

    let mut churn: BTreeMap<String, usize> = BTreeMap::new();
    churn.insert("src/a/god.rs".into(), 10);
    churn.insert("src/b/mod.rs".into(), 8);

    let mut cochange = Vec::new();
    for _ in 0..5 {
        let mut s = BTreeSet::new();
        s.insert("src/a/god.rs".to_string());
        s.insert("src/b/mod.rs".to_string());
        cochange.push(s);
    }

    let vrep = vet_program_deep_with_graph(
        &prog,
        &hist,
        &repo_sources,
        &scope_set,
        &churn,
        None,
        &import_graph,
        &cochange,
        &BTreeMap::new(),
        None,
    );
    let scope_vec: BTreeMap<String, Vec<String>> = scope_set
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
        .collect();
    let arep = advise_architecture_pure(
        &prog,
        &praxis_report,
        &vrep,
        &file_lines,
        &import_graph,
        &scope_vec,
        &churn,
        &cochange,
        "praxis.px",
    );

    let fired_rules: BTreeSet<&str> = arep.suggestions.iter().map(|s| s.rule).collect();
    for required in [
        "A1_BREAK_IMPORT_CYCLE",
        "A2_SPLIT_GOD_MODULE",
        "A3_REBOUND_LOW_COHESION_MODULE",
        "A4_ELIMINATE_BOUNDARY_LEAK",
        "A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE",
        "A6_RETIRE_OR_TIER_CONTRACTS",
        "A7_CONSOLIDATE_HIGH_COCHANGE",
    ] {
        assert!(
            fired_rules.contains(required),
            "expected rule {required} to fire; got {:?}",
            fired_rules
        );
    }

    let txt = advise_to_text(&arep, 0);
    let js = advise_to_json(&arep, 0);
    assert!(txt.contains("PRAXIS ADVISE:"));
    assert!(txt.contains("ADV-01"));
    assert!(js.contains("\"suggestions\":["));

    // 3. Live CLI `praxis advise` on Praxis's own repository: warm vs --no-cache byte-identical parity!
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_nocache = Command::new(praxis_bin())
        .args(["advise", "praxis.px", "--no-cache", "--top", "10", "--json"])
        .current_dir(&repo_root)
        .output()
        .unwrap();
    assert!(
        self_nocache.status.success(),
        "praxis advise on self repo failed: {}",
        String::from_utf8_lossy(&self_nocache.stderr)
    );
    let self_warm = Command::new(praxis_bin())
        .args(["advise", "praxis.px", "--top", "10", "--json"])
        .current_dir(&repo_root)
        .output()
        .unwrap();
    assert!(self_warm.status.success());
    assert_eq!(
        self_nocache.stdout, self_warm.stdout,
        "praxis advise warm cache must be byte-identical to --no-cache"
    );
    let self_json = String::from_utf8_lossy(&self_nocache.stdout);
    assert!(self_json.contains("\"total_files\":"));
    assert!(self_json.contains("\"suggestions\":["));
}
