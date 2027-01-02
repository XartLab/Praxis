#![forbid(unsafe_code)]

use praxis::accel::{native_parallel_probe_proposal, run_accelerated_eval, AccelMode};
use praxis::advise::{advise_architecture_pure, advise_to_json, advise_to_text};
use praxis::anchor::{anchor_referenced_files, diff_subject_anchors, AnchorDiffEntry};
use praxis::diff::{
    compute_change_impact_pure, diff_programs, diff_to_json, diff_to_text, impact_to_json,
    impact_to_text,
};
use praxis::doctor::run_doctor;
use praxis::eval::{
    eval_all, eval_use, eval_use_budgeted, sensitivity, CommitStatus, EvalStatus, UseEval,
};
use praxis::explain::{
    build_contract_book, render_contract_book_html, render_contract_book_text, render_draft_px,
    DraftSpecInput,
};
use praxis::history::{NodeStatus, ResolvedHistory};
use praxis::hook::{install_hooks, uninstall_hooks, verify_hooks, HookTarget};
use praxis::inquire::{
    inquire_adaptive, inquire_adaptive_budgeted, inquire_batch, BatchOutcome, PlanNode, Strategy,
};
use praxis::ir::{escape_str, DeviceTarget, Program, StepBudget, SubjectKind, Value};
use praxis::mutate::MutOperator;
use praxis::obs::EpochCheckpointMeta;
use praxis::onboard::{compute_onboard_from_inputs, render_onboard_json, render_onboard_text};
use praxis::pin::{
    compute_pins, compute_spec_pins_pure, read_pins_file, verify_pins, write_pins_file, PinDrift,
    EXIT_SPEC_TAMPER,
};
use praxis::praxis::{
    contract_for_file, contract_to_json, contract_to_text, expand_scope_paths_for_program,
    PraxisReport, RelationStatus, VerifyOptions,
};
use praxis::render::{
    render_handback, render_handback_html_with_evidence, render_handback_verified,
    HandbackEvidence,
};
use praxis::repo_cache::scan_repo_index;
use praxis::review::{
    build_pr_review, render_pr_review_html, render_pr_review_json, render_pr_review_text,
    ReviewVerdict,
};
use praxis::runner::{
    compact_obs_log_or_dir, compute_kill_ratio_pct, default_sharded_obs_dir,
    migrate_obs_log_to_shards, observe_all_in_part_with_options, observe_stale_subjects,
    observe_subject_with_options, observe_subject_witness_fail_with_options,
    observe_subject_witness_mutate, read_and_verify_log_with_meta, record_to_json, replay_log,
    sync_claims_from_log, InPartSummary, MutateWitnessOptions, ObserveRunOptions, RunnerError,
    StaleBatchSummary,
};
use praxis::sarif::{
    check_report_to_sarif, mutation_survivors_to_sarif, vet_report_to_sarif, SarifSurvivorLoc,
};
use praxis::scaffold::{scaffold_repo, InitLang};
use praxis::skill::{
    install_skills, list_skills_output, show_skill_output, verify_installed_skills,
};
use praxis::survey::{
    build_survey_pure, render_survey_html, render_survey_json, render_survey_text,
};
use praxis::trust::{format_verdict_axioms, verdict_axioms_to_json};
use praxis::vet::{vet_program_deep_with_graph, vet_to_json, vet_to_text};
use praxis::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

enum CliErr {
    Error(String),
    Tamper(String),
    OutputWithCode { stdout: String, code: u8 },
}

impl From<String> for CliErr {
    fn from(s: String) -> Self {
        CliErr::Error(s)
    }
}

fn usage_text() -> &'static str {
    "PX 0.6 minimal pure-Rust Possibility-Space Scale & verification kernel (practice, historicity, modality, MUS/MCS, anti-tamper pins, Git anchor, CRLF-normalized scope hashing, 4-lang import graph & type-import rules, anchored caller-impact signature compat, controlled --sync-claims, per-subject sharded hash-chained logs & epoch compaction, Domain Core vs. Stage Task lifecycle, post-hoc --stale batch acceptance, zero-ceremony survey projection, deterministic architectural advisor, automated diff-focused mutation witness, dual-slot isolation, clean-env guard, large-repo parallel index cache, onboard hotspot tiering, change-impact blast radius, PR review sheet, Git/Claude hook manager, contract legibility book, dual-layer GPU/numerical verification, pure-Rust accelerator protocol, deterministic step limits, SARIF 2.1.0, embedded skills, BFS taint, semantic diff, round-trip handback Net, offline interactive HTML audit view)\n\n\
     Usage:\n\
       praxis --version\n\
       praxis skill <list|show <name>|install [--dir <dir>] [--target skills|agents|claude] [--dry-run] [--force]|verify [--dir <dir>] [--target skills|agents|claude]> [--json]\n\
       praxis hook <install|verify|uninstall> [--dir <dir>] [--spec <file.px>] [--target git|claude|all] [--dry-run] [--force] [--json]\n\
       praxis init [--lang rust|python|generic] [--dir <dir>] [--force]\n\
       praxis survey [--dir <dir>] [--base <git-rev>] [--top <N>] [--git-commits <N>] [--cochange-commits <N>] [--format text|html|json] [--out <file>] [--no-cache] [--jobs <N>] [--json]\n\
       praxis onboard [--dir <dir>] [--top <N>] [--git-commits <N>] [--out <file.px>] [--no-cache] [--jobs <N>] [--json]\n\
       praxis advise <file.px> [--root <dir>] [--top <N>] [--git-commits <N>] [--cochange-commits <N>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--step-limit <N>] [--no-cache] [--jobs <N>] [--json]\n\
       praxis obs <migrate|compact> <file.px> [--log <path>] [--obs-dir <dir>] [--out-dir <dir>] [--slot <without-holes|with-holes>] [--keep-tail <N>] [--sync-claims] [--json]\n\
       praxis review <file.px> [--base <git-rev>] [--root <dir>] [--log <path>] [--slot <without-holes|with-holes>] [--format text|json|html] [--out <file>] [--no-cache] [--jobs <N>] [--fail-on-block] [--json]\n\
       praxis impact <file.px> [--base <git-rev>] [--files <a,b>] [--root <dir>] [--fail-on breaking|review-required] [--json]\n\
       praxis draft --tobe <text> --promise <text> --cancel <text> --run <cmd> [--kind <kind>] [--scope <glob>]... [--device cpu|cuda|rocm|mps|gpu] [--max-abs-err <val>] [--max-rel-err <val>] [--forbid-nan] [--forbid-oom] [--deterministic-runs <N>] [--source <text>] [--out <file.px>] [--explain-html <file.html>]\n\
       praxis explain <file.px> [--root <dir>] [--format text|html] [--out <file>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--step-limit <N>] [--no-cache]\n\
       praxis apply-decision <file.px> --ask <id> --by <actor> --decision <text> [--why <text>] [--target <file.px>] [--dry-run] [--json]\n\
       praxis record-broke <file.px> --relation <id> --by <actor> --what <text> [--at <text>] [--target <file.px>] [--dry-run] [--json]\n\
       praxis change-tobe <file.px> --tobe <id> --by <actor> --text <new_text> --because <reason> [--target <file.px>] [--dry-run] [--json]\n\
       praxis commit <file.px> --on <tobe_or_use_id> --by <actor> [--note <text>] [--target <file.px>] [--dry-run] [--json]\n\
       praxis doctor [file.px] [--root <dir>] [--git-base <rev>] [--slot <without-holes|with-holes>] [--json]\n\
       praxis check <file.px> [--pins <file.pins>] [--git-base <rev>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--min-kill-ratio <0..=100>] [--require-clean-env] [--require-obs-log] [--require-seen-red] [--require-mutation-witness] [--allow-spec-edit] [--strict-jargon] [--step-limit <N>] [--accel off|native|<bin>] [--verdict-axioms <file>] [--format text|json|sarif] [--json]\n\
       praxis handback <file.px> [--full] [--format text|json|html] [--out <file>] [--root <dir>] [--pins <file.pins>] [--git-base <rev>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--min-kill-ratio <0..=100>] [--require-clean-env] [--require-obs-log] [--require-seen-red] [--require-mutation-witness] [--allow-spec-edit] [--strict-jargon] [--step-limit <N>] [--no-cache] [--verdict-axioms <file>] [--json]\n\
       praxis axioms <file.px> [--git-base <rev>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--min-kill-ratio <0..=100>] [--require-clean-env] [--require-obs-log] [--require-seen-red] [--require-mutation-witness] [--allow-spec-edit] [--step-limit <N>] [--verdict-axioms <file>] [--json]\n\
       praxis contract <file.px> --file <path> [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--json]\n\
       praxis vet <file.px> [--root <dir>] [--git-commits <N>] [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--max-uncovered <K>] [--step-limit <N>] [--no-cache] [--jobs <N>] [--fail-on-violations] [--fail-on-blindspots] [--format text|json|sarif] [--json]\n\
       praxis diff <old.px> <new.px> [--old-log <path>] [--new-log <path>] [--fail-on breaking|weakening|review-required] [--json]\n\
       praxis diff --base <git-rev> <file.px> [--new-log <path>] [--fail-on breaking|weakening|review-required] [--json]\n\
       praxis pin <file.px> [--pins <file.pins>]\n\
       praxis observe <file.px> --subject <id> [--sync-claims] [--sharded] [--device cpu|cuda|rocm|mps|gpu] [--metrics-file <file.json>] [--repeat <N>] [--slot <without-holes|with-holes>] [--clean-env] [--allow-env <VAR>] [--witness-fail [--fail-cmd <cmd>] | --witness-mutate [--diff-base <git-rev>] [--survivor-report <file>] [--max-mutants <N>] [--seed <U64>] [--jobs <N>] [--mutant-timeout <S>] [--build-cmd <cmd>] [--in-place-restore] [--no-arid] [--ops <ROR,LCR,...>] [--no-compile-gate]] [--situation <id>] [--rev <rev>] [--cwd <dir>] [--log <path>] [--obs-dir <dir>] [--pins <file.pins>] [--allow-spec-edit] [--format text|json|sarif] [--json]\n\
       praxis observe <file.px> --all [--in-part] [--sync-claims] [--sharded] [--device cpu|cuda|rocm|mps|gpu] [--metrics-file <file.json>] [--repeat <N>] [--slot <without-holes|with-holes>] [--clean-env] [--allow-env <VAR>] [--rev <rev>] [--cwd <dir>] [--log <path>] [--obs-dir <dir>] [--pins <file.pins>] [--allow-spec-edit] [--json]\n\
       praxis observe <file.px> --stale [--in-part] [--sync-claims] [--sharded] [--witness-fail] [--device cpu|cuda|rocm|mps|gpu] [--metrics-file <file.json>] [--repeat <N>] [--slot <without-holes|with-holes>] [--clean-env] [--allow-env <VAR>] [--rev <rev>] [--cwd <dir>] [--log <path>] [--obs-dir <dir>] [--pins <file.pins>] [--allow-spec-edit] [--json]\n\
       praxis replay <file.px> [--log <path>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--cwd <dir>] [--exec] [--allow-spec-edit] [--json]\n\
       praxis eval <file.px> [--use <name>] [--step-limit <N>] [--accel off|native|<bin>] [--json]\n\
       praxis inquire <file.px> --use <name> [--mode adaptive|batch] [--strategy auto|exact|ec2] [--step-limit <N>] [--accel off|native|<bin>] [--json]\n\
       praxis sensitivity <file.px> [--use <name>] [--json]\n\
       praxis trace <file.px> [--json]\n\
       praxis scale <weigh <file.pxs> [--pins <file.pins>] [--json] | pin <file.pxs> [--pins <file.pins>] | unfold <file.px> [--use <name>] [--json]>\n\n\
     Exit codes:\n\
       0  OK\n\
       1  Verification, parse, diff/impact/vet/doctor/review/hook gate, handback Net, step budget, accelerator mismatch, or runtime error\n\
       3  Unauthorized spec, artifact, Git anchor, scope self-modification, --sync-claims pin drift, or observation-log tampering\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage_text());
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!(
            "praxis 0.6.0 (kernel_build_id: {})",
            PRAXIS_KERNEL_BUILD_ID
        );
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(out) => {
            if !out.is_empty() {
                if out.ends_with('\n') {
                    print!("{out}");
                } else {
                    println!("{out}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(CliErr::OutputWithCode { stdout, code }) => {
            if !stdout.is_empty() {
                if stdout.ends_with('\n') {
                    print!("{stdout}");
                } else {
                    println!("{stdout}");
                }
            }
            ExitCode::from(code)
        }
        Err(CliErr::Tamper(err)) => {
            eprintln!("tamper: {err}");
            ExitCode::from(EXIT_SPEC_TAMPER)
        }
        Err(CliErr::Error(err)) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn default_pins_path(px_file: &Path) -> PathBuf {
    let mut s = px_file.as_os_str().to_os_string();
    s.push(".pins");
    PathBuf::from(s)
}

fn default_log_path(px_file: &Path) -> PathBuf {
    let mut s = px_file.as_os_str().to_os_string();
    s.push(".obs.jsonl");
    PathBuf::from(s)
}

fn validate_slot_name(slot: &str) -> Result<String, CliErr> {
    match slot {
        "without-holes" | "with-holes" => Ok(slot.to_string()),
        other => Err(CliErr::Error(format!(
            "unknown --slot '{other}' (expected 'without-holes' or 'with-holes')"
        ))),
    }
}

fn default_slot_log_path(px_file: &Path, slot: &str) -> PathBuf {
    let base_dir = px_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = px_file
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "praxis.px".to_string());
    base_dir
        .join(".praxis")
        .join("slots")
        .join(slot)
        .join(format!("{fname}.obs.jsonl"))
}

fn collect_git_history_metrics(
    root_dir: &Path,
    churn_commits: usize,
    cochange_commits: usize,
) -> (BTreeMap<String, usize>, Vec<BTreeSet<String>>) {
    let mut churn = BTreeMap::new();
    let mut commits: Vec<BTreeSet<String>> = Vec::new();
    let max_commits = churn_commits.max(cochange_commits);
    if max_commits == 0 {
        return (churn, commits);
    }
    let top_out = match Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(root_dir)
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return (churn, commits),
    };
    let repo_root_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    let repo_root =
        fs::canonicalize(&repo_root_raw).unwrap_or_else(|_| PathBuf::from(&repo_root_raw));
    let canon_root = fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
    let root_prefix = canon_root
        .strip_prefix(&repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let pref_slash = if root_prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", root_prefix.trim_end_matches('/'))
    };

    let n_arg = format!("-n{max_commits}");
    let log_out = match Command::new("git")
        .args([
            "log",
            &n_arg,
            "--name-only",
            "--pretty=format:---PRAXIS-COMMIT---",
        ])
        .current_dir(&repo_root)
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return (churn, commits),
    };
    let mut commit_idx: usize = 0;
    let mut cur_set: BTreeSet<String> = BTreeSet::new();
    let mut started = false;
    for raw_line in String::from_utf8_lossy(&log_out.stdout).lines() {
        let trimmed = raw_line.trim().replace('\\', "/");
        if trimmed == "---PRAXIS-COMMIT---" {
            if started {
                if commit_idx < cochange_commits && !cur_set.is_empty() {
                    commits.push(std::mem::take(&mut cur_set));
                } else {
                    cur_set.clear();
                }
                commit_idx += 1;
            }
            started = true;
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        let rel = if !pref_slash.is_empty() {
            match trimmed.strip_prefix(&pref_slash) {
                Some(rest) => rest.to_string(),
                None => continue,
            }
        } else {
            trimmed
        };
        if commit_idx < churn_commits {
            *churn.entry(rel.clone()).or_insert(0) += 1;
        }
        if commit_idx < cochange_commits {
            cur_set.insert(rel);
        }
    }
    if started && commit_idx < cochange_commits && !cur_set.is_empty() {
        commits.push(cur_set);
    }
    (churn, commits)
}

fn write_verdict_axioms_atomic(path: &Path, content: &str) -> Result<(), CliErr> {
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    fs::write(&tmp, content)
        .map_err(|e| CliErr::Error(format!("cannot write temp '{}': {e}", tmp.display())))?;
    let back = fs::read_to_string(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CliErr::Error(format!("read_back failed for '{}': {e}", tmp.display()))
    })?;
    if back != content || !back.starts_with("# praxis-verdict-axioms v1\n") {
        let _ = fs::remove_file(&tmp);
        return Err(CliErr::Error(format!(
            "read_back integrity mismatch for '{}'",
            path.display()
        )));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CliErr::Error(format!("atomic rename to '{}' failed: {e}", path.display()))
    })?;
    Ok(())
}

fn check_pins_if_present(
    prog: &praxis::ir::Program,
    px_path: &Path,
    base_dir: &Path,
    explicit_pins: Option<&Path>,
    allow_spec_edit: bool,
) -> Result<String, CliErr> {
    if allow_spec_edit {
        return Ok("bypassed(--allow-spec-edit)".to_string());
    }
    let pins_path = match explicit_pins {
        Some(p) => p.to_path_buf(),
        None => {
            let candidate = default_pins_path(px_path);
            if !candidate.exists() {
                return Ok("no_pins_file".to_string());
            }
            candidate
        }
    };
    let pinned = read_pins_file(&pins_path).map_err(CliErr::Tamper)?;
    let current = compute_pins(prog, Some(base_dir));
    let drifts = verify_pins(&pinned, &current);
    if !drifts.is_empty() {
        let mut lines = vec![format!(
            "pinned spec/artifact tampered against '{}' ({} drift(s); re-run with --allow-spec-edit or 'praxis pin' after human review):",
            pins_path.display(),
            drifts.len()
        )];
        for d in drifts {
            match d {
                PinDrift::Modified {
                    key,
                    expected,
                    actual,
                } => lines.push(format!(
                    "  - MODIFIED {key} (pinned {}.. != current {}..)",
                    &expected[..12],
                    &actual[..12]
                )),
                PinDrift::Deleted { key, expected } => lines.push(format!(
                    "  - DELETED {key} (pinned {}..)",
                    &expected[..12]
                )),
            }
        }
        return Err(CliErr::Tamper(lines.join("\n")));
    }
    Ok(format!("verified({})", pinned.len()))
}

fn check_git_base_anchor(
    prog: &praxis::ir::Program,
    px_path: &Path,
    base_dir: &Path,
    git_rev: &str,
    allow_spec_edit: bool,
) -> Result<(bool, String), CliErr> {
    let canon_px = fs::canonicalize(px_path).map_err(|e| {
        CliErr::Error(format!(
            "cannot resolve canonical path for '{}': {e}",
            px_path.display()
        ))
    })?;
    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(base_dir)
        .output()
        .map_err(|e| CliErr::Error(format!("cannot run git rev-parse: {e}")))?;
    if !top_out.status.success() {
        return Err(CliErr::Error(format!(
            "git-base check requires a git repository: {}",
            String::from_utf8_lossy(&top_out.stderr).trim()
        )));
    }
    let repo_root_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    let repo_root = fs::canonicalize(&repo_root_raw).unwrap_or_else(|_| PathBuf::from(&repo_root_raw));
    let rel_px = canon_px.strip_prefix(&repo_root).map_err(|_| {
        CliErr::Error(format!(
            "file '{}' is outside git repository '{}'",
            canon_px.display(),
            repo_root.display()
        ))
    })?;
    let git_rel = rel_px.to_string_lossy().replace('\\', "/");
    let spec = format!("{git_rev}:{git_rel}");
    let (base_prog, _, _) = praxis::load_from_git(&repo_root, git_rev, &git_rel)
        .map_err(|e| CliErr::Error(format!("cannot load baseline spec '{spec}': {e}")))?;

    let base_pins = compute_spec_pins_pure(&base_prog);
    let cur_pins = compute_spec_pins_pure(prog);
    let drifts = verify_pins(&base_pins, &cur_pins);
    if !drifts.is_empty() {
        if allow_spec_edit {
            return Ok((
                true,
                format!("bypassed({git_rev}, {} drift(s))", drifts.len()),
            ));
        }
        let mut lines = vec![format!(
            "spec drifted against read-only Git anchor '{}' ({} drift(s); even deleted/re-pinned .pins cannot bypass --git-base):",
            spec,
            drifts.len()
        )];
        for d in drifts {
            match d {
                PinDrift::Modified {
                    key,
                    expected,
                    actual,
                } => lines.push(format!(
                    "  - MODIFIED {key} (git {git_rev} {}.. != working {}..)",
                    &expected[..12],
                    &actual[..12]
                )),
                PinDrift::Deleted { key, expected } => lines.push(format!(
                    "  - DELETED {key} (git {git_rev} {}..)",
                    &expected[..12]
                )),
            }
        }
        return Err(CliErr::Tamper(lines.join("\n")));
    }
    Ok((
        false,
        format!("verified({git_rev}, {} entries)", base_pins.len()),
    ))
}

fn load_obs_log_if_present(
    px_path: &Path,
    explicit_log: Option<&Path>,
    slot_opt: Option<&str>,
) -> Result<
    (
        Option<Vec<praxis::obs::ObservationRecord>>,
        Vec<EpochCheckpointMeta>,
        String,
    ),
    CliErr,
> {
    match explicit_log {
        Some(lp) => {
            let (recs, epochs, status) = read_and_verify_log_with_meta(lp).map_err(|e| match e {
                RunnerError::Tamper(s) => CliErr::Tamper(s),
                RunnerError::Error(s) => CliErr::Error(s),
            })?;
            Ok((Some(recs), epochs, status))
        }
        None => {
            let sharded = default_sharded_obs_dir(px_path, slot_opt);
            if sharded.is_dir() {
                let (recs, epochs, status) =
                    read_and_verify_log_with_meta(&sharded).map_err(|e| match e {
                        RunnerError::Tamper(s) => CliErr::Tamper(s),
                        RunnerError::Error(s) => CliErr::Error(s),
                    })?;
                return Ok((Some(recs), epochs, status));
            }
            let auto = match slot_opt {
                Some(slot) => default_slot_log_path(px_path, slot),
                None => default_log_path(px_path),
            };
            if auto.exists() {
                let (recs, epochs, status) =
                    read_and_verify_log_with_meta(&auto).map_err(|e| match e {
                        RunnerError::Tamper(s) => CliErr::Tamper(s),
                        RunnerError::Error(s) => CliErr::Error(s),
                    })?;
                Ok((Some(recs), epochs, status))
            } else {
                Ok((None, Vec::new(), "none".to_string()))
            }
        }
    }
}

fn collect_git_changed_files(root_dir: &Path, base_rev: &str) -> Vec<String> {
    let top_out = match Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(root_dir)
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let repo_root_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    let repo_root =
        fs::canonicalize(&repo_root_raw).unwrap_or_else(|_| PathBuf::from(&repo_root_raw));
    let canon_root = fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
    let root_prefix = canon_root
        .strip_prefix(&repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let pref_slash = if root_prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", root_prefix.trim_end_matches('/'))
    };

    let mut out_set = BTreeSet::new();
    for args in [
        vec!["diff", "--name-only", base_rev],
        vec!["diff", "--cached", "--name-only"],
        vec!["ls-files", "--others", "--exclude-standard"],
    ] {
        if let Ok(o) = Command::new("git").args(&args).current_dir(root_dir).output() {
            if o.status.success() {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    let t = line.trim().replace('\\', "/");
                    if t.is_empty() {
                        continue;
                    }
                    let rel = if pref_slash.is_empty() {
                        t
                    } else if let Some(rest) = t.strip_prefix(&pref_slash) {
                        rest.to_string()
                    } else {
                        continue;
                    };
                    if is_praxis_runtime_artifact(&rel) {
                        continue;
                    }
                    out_set.insert(rel);
                }
            }
        }
    }
    out_set.into_iter().collect()
}

fn is_praxis_runtime_artifact(rel: &str) -> bool {
    let norm = rel.trim_start_matches("./");
    norm == ".praxis"
        || norm.starts_with(".praxis/")
        || norm.contains("/.praxis/")
        || norm.ends_with(".obs.jsonl")
        || norm.ends_with(".verdict.axioms")
        || norm.ends_with(".pins")
        || norm.ends_with(".praxis-cache.tsv")
}

fn compute_git_anchor_diffs(
    base_dir: &Path,
    base_rev: &str,
    prog: &Program,
) -> Vec<AnchorDiffEntry> {
    let mut all_anchors = Vec::new();
    for s in &prog.subjects {
        all_anchors.extend(s.anchors.iter().cloned());
    }
    let ref_files = anchor_referenced_files(&all_anchors);
    if ref_files.is_empty() {
        return Vec::new();
    }

    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(base_dir)
        .output()
        .ok()
        .filter(|o| o.status.success());
    let (repo_root, pref_slash) = if let Some(o) = top_out {
        let rr_raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let rr = fs::canonicalize(&rr_raw).unwrap_or_else(|_| PathBuf::from(&rr_raw));
        let cb = fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
        let rp = cb
            .strip_prefix(&rr)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let ps = if rp.is_empty() {
            String::new()
        } else {
            format!("{}/", rp.trim_end_matches('/'))
        };
        (Some(rr), ps)
    } else {
        (None, String::new())
    };

    let mut old_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut new_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for rel in &ref_files {
        if let Ok(bytes) = fs::read(base_dir.join(rel)) {
            new_files.insert(rel.clone(), bytes);
        }
        if let Some(rr) = &repo_root {
            let git_spec = format!("{base_rev}:{pref_slash}{rel}");
            if let Ok(o) = Command::new("git")
                .args(["show", &git_spec])
                .current_dir(rr)
                .output()
            {
                if o.status.success() {
                    old_files.insert(rel.clone(), o.stdout);
                }
            }
        }
    }

    diff_subject_anchors(prog, &old_files, &new_files)
}

fn anchor_diffs_to_json(entries: &[AnchorDiffEntry]) -> String {
    let items: Vec<String> = entries
        .iter()
        .map(|e| {
            let old_s = match &e.old_signature {
                Some(s) => format!("\"{}\"", escape_str(s)),
                None => "null".to_string(),
            };
            let new_s = match &e.new_signature {
                Some(s) => format!("\"{}\"", escape_str(s)),
                None => "null".to_string(),
            };
            format!(
                "{{\"subject_id\":\"{}\",\"anchor\":\"{}\",\"compat\":\"{}\",\"old_signature\":{},\"new_signature\":{},\"reason\":\"{}\"}}",
                escape_str(&e.subject_id),
                escape_str(&e.anchor),
                e.compat.as_str(),
                old_s,
                new_s,
                escape_str(&e.reason)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn run_diff(args: &[String]) -> Result<String, CliErr> {
    let mut base_rev: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut old_log_opt: Option<PathBuf> = None;
    let mut new_log_opt: Option<PathBuf> = None;
    let mut fail_on: Option<String> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base_rev = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--base requires a git revision".to_string()))?
                        .clone(),
                );
            }
            "--old-log" => {
                i += 1;
                old_log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--old-log requires a path".to_string()))?,
                ));
            }
            "--new-log" => {
                i += 1;
                new_log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--new-log requires a path".to_string()))?,
                ));
            }
            "--fail-on" => {
                i += 1;
                fail_on = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            CliErr::Error(
                                "--fail-on requires 'breaking', 'weakening', or 'review-required'"
                                    .to_string(),
                            )
                        })?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            flag if flag.starts_with("--") => {
                return Err(CliErr::Error(format!("unknown diff flag '{flag}'")));
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    let base_rev_for_anchors = base_rev.clone();
    let (old_prog, old_hist, old_base_dir, new_path) = if let Some(rev) = base_rev {
        let file = positional
            .first()
            .ok_or_else(|| CliErr::Error("diff --base <git-rev> requires <file.px>".to_string()))?;
        let new_p = PathBuf::from(file);
        let dir = new_p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let top_out = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(dir)
            .output()
            .map_err(|e| CliErr::Error(format!("cannot run git rev-parse: {e}")))?;
        let repo_root = if top_out.status.success() {
            PathBuf::from(String::from_utf8_lossy(&top_out.stdout).trim())
        } else {
            PathBuf::from(".")
        };
        let (p, h, _) = praxis::load_from_git(&repo_root, &rev, file)
            .map_err(|e| CliErr::Error(format!("cannot load baseline '{rev}:{file}': {e}")))?;
        (p, h, Some(dir.to_path_buf()), new_p)
    } else {
        if positional.len() < 2 {
            return Err(CliErr::Error(
                "diff requires <old.px> <new.px> or --base <git-rev> <file.px>".to_string(),
            ));
        }
        let old_p = PathBuf::from(&positional[0]);
        let new_p = PathBuf::from(&positional[1]);
        let (p, h, _) = praxis::load_from_path(&old_p)?;
        let old_dir = old_p
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (p, h, Some(old_dir), new_p)
    };

    let (old_obs, old_epochs, old_obs_status) = match old_log_opt.as_deref() {
        Some(p) => {
            let (recs, epochs, status) = read_and_verify_log_with_meta(p).map_err(|e| match e {
                RunnerError::Tamper(s) => CliErr::Tamper(s),
                RunnerError::Error(s) => CliErr::Error(s),
            })?;
            (Some(recs), epochs, status)
        }
        None => (None, Vec::new(), "none".to_string()),
    };
    let (new_obs, new_epochs, new_obs_status) =
        load_obs_log_if_present(&new_path, new_log_opt.as_deref(), None)?;

    let mut old_opts = VerifyOptions {
        obs_log: old_obs,
        compacted_epochs: old_epochs,
        obs_log_status: old_obs_status,
        ..Default::default()
    };
    if let Some(dir) = old_base_dir.as_deref() {
        praxis::praxis::populate_artifacts_from_dir(&old_prog, dir, &mut old_opts);
    }
    let old_rep = praxis::praxis::verify_praxis_pure(&old_prog, &old_hist, &old_opts);

    let new_opts = VerifyOptions {
        obs_log: new_obs,
        compacted_epochs: new_epochs,
        obs_log_status: new_obs_status,
        ..Default::default()
    };
    let (new_prog, _, new_rep) = praxis::load_path_and_verify_with_options(&new_path, new_opts)?;

    let diff_rep = diff_programs(&old_prog, &old_rep, &new_prog, &new_rep);
    let anchor_diffs = if let Some(ref rev) = base_rev_for_anchors {
        let dir = new_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        compute_git_anchor_diffs(dir, rev, &new_prog)
    } else {
        Vec::new()
    };
    let has_anchor_breaking = anchor_diffs.iter().any(|a| a.compat.is_breaking());
    let has_anchor_review = anchor_diffs.iter().any(|a| a.compat.needs_review());

    let rendered = if as_json {
        let mut base_j = diff_to_json(&diff_rep);
        if !anchor_diffs.is_empty() && base_j.ends_with('}') {
            base_j.pop();
            base_j.push_str(&format!(
                ",\"has_anchor_breaking\":{},\"has_anchor_review\":{},\"anchor_diffs\":{}}}",
                has_anchor_breaking,
                has_anchor_review,
                anchor_diffs_to_json(&anchor_diffs)
            ));
        }
        base_j
    } else {
        let mut txt = diff_to_text(&diff_rep);
        if !anchor_diffs.is_empty() {
            txt.push_str("\nAnchor signature compatibility:");
            for a in &anchor_diffs {
                txt.push_str(&format!(
                    "\n  - [{}] {} ({}): {}",
                    a.compat.as_str(),
                    a.anchor,
                    a.subject_id,
                    a.reason
                ));
            }
        }
        txt
    };

    if let Some(level) = fail_on.as_deref() {
        match level {
            "breaking" if diff_rep.has_breaking || has_anchor_breaking => {
                return Err(CliErr::Error(format!(
                    "diff gate failed (--fail-on breaking):\n{rendered}"
                )));
            }
            "weakening" if diff_rep.has_breaking || diff_rep.has_weakening || has_anchor_breaking => {
                return Err(CliErr::Error(format!(
                    "diff gate failed (--fail-on weakening):\n{rendered}"
                )));
            }
            "review-required"
                if diff_rep.has_breaking
                    || diff_rep.has_weakening
                    || has_anchor_breaking
                    || has_anchor_review =>
            {
                return Err(CliErr::Error(format!(
                    "diff gate failed (--fail-on review-required):\n{rendered}"
                )));
            }
            "breaking" | "weakening" | "review-required" => {}
            other => {
                return Err(CliErr::Error(format!(
                    "unknown --fail-on value '{other}' (expected breaking|weakening|review-required)"
                )));
            }
        }
    }

    Ok(rendered)
}

fn run_impact(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("impact requires <file.px>".to_string()))?;
    let px_path = Path::new(file);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut base_rev = "HEAD".to_string();
    let mut explicit_files: Vec<String> = Vec::new();
    let mut root_opt: Option<PathBuf> = None;
    let mut fail_on: Option<String> = None;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base_rev = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--base requires a git revision".to_string()))?
                    .clone();
            }
            "--files" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--files requires comma-separated paths".to_string()))?;
                for part in raw.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        explicit_files.push(t.to_string());
                    }
                }
            }
            "--root" => {
                i += 1;
                root_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--root requires a directory".to_string()))?,
                ));
            }
            "--fail-on" => {
                i += 1;
                fail_on = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            CliErr::Error(
                                "--fail-on requires 'breaking' or 'review-required'".to_string(),
                            )
                        })?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis impact`"
                )));
            }
        }
        i += 1;
    }

    let (prog, hist, _) = praxis::load_from_path(px_path)?;
    let impact_root = root_opt.as_deref().unwrap_or(base_dir);
    let scope_files_by_subject = expand_scope_paths_for_program(&prog, impact_root);

    let changed_set: BTreeSet<String> = if !explicit_files.is_empty() {
        explicit_files.into_iter().collect()
    } else {
        collect_git_changed_files(impact_root, &base_rev)
            .into_iter()
            .collect()
    };

    // Load old/new bytes only for anchor-referenced files touched by this change set.
    let mut old_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut new_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut all_anchors = Vec::new();
    for s in &prog.subjects {
        all_anchors.extend(s.anchors.iter().cloned());
    }
    let ref_files = anchor_referenced_files(&all_anchors);
    let touched_anchors: Vec<String> = ref_files
        .into_iter()
        .filter(|rel| changed_set.contains(rel))
        .collect();
    if !touched_anchors.is_empty() {
        let top_out = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(impact_root)
            .output()
            .ok()
            .filter(|o| o.status.success());
        let (repo_root, pref_slash) = if let Some(o) = top_out {
            let rr_raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let rr = fs::canonicalize(&rr_raw).unwrap_or_else(|_| PathBuf::from(&rr_raw));
            let cb = fs::canonicalize(impact_root).unwrap_or_else(|_| impact_root.to_path_buf());
            let rp = cb
                .strip_prefix(&rr)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let ps = if rp.is_empty() {
                String::new()
            } else {
                format!("{}/", rp.trim_end_matches('/'))
            };
            (Some(rr), ps)
        } else {
            (None, String::new())
        };
        for rel in &touched_anchors {
            if let Ok(bytes) = fs::read(impact_root.join(rel)) {
                new_files.insert(rel.clone(), bytes);
            }
            if let Some(rr) = &repo_root {
                let git_spec = format!("{base_rev}:{pref_slash}{rel}");
                if let Ok(o) = Command::new("git")
                    .args(["show", &git_spec])
                    .current_dir(rr)
                    .output()
                {
                    if o.status.success() {
                        old_files.insert(rel.clone(), o.stdout);
                    }
                }
            }
        }
    }

    let rep = compute_change_impact_pure(
        &prog,
        &hist,
        &scope_files_by_subject,
        &changed_set,
        &old_files,
        &new_files,
        file,
    );
    let rendered = if as_json {
        impact_to_json(&rep)
    } else {
        impact_to_text(&rep)
    };

    if let Some(level) = fail_on.as_deref() {
        match level {
            "breaking" if rep.has_breaking_anchor => {
                return Err(CliErr::Error(format!(
                    "impact gate failed (--fail-on breaking):\n{rendered}"
                )));
            }
            "review-required" if rep.has_breaking_anchor || rep.has_review_anchor => {
                return Err(CliErr::Error(format!(
                    "impact gate failed (--fail-on review-required):\n{rendered}"
                )));
            }
            "breaking" | "review-required" => {}
            other => {
                return Err(CliErr::Error(format!(
                    "unknown --fail-on value '{other}' (expected breaking|review-required)"
                )));
            }
        }
    }

    Ok(rendered)
}

fn run_skill(args: &[String]) -> Result<String, CliErr> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    let mut as_json = false;
    let mut dir_opt: Option<PathBuf> = None;
    let mut target = "skills".to_string();
    let mut dry_run = false;
    let mut force = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "--dir" | "--root" => {
                i += 1;
                dir_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--dir/--root requires a path".to_string()))?,
                ));
            }
            "--target" => {
                i += 1;
                target = args
                    .get(i)
                    .ok_or_else(|| {
                        CliErr::Error("--target requires skills|agents|claude".to_string())
                    })?
                    .clone();
            }
            other if other.starts_with("--") => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis skill`"
                )));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    match sub {
        "list" => Ok(list_skills_output(as_json)),
        "show" => {
            let name = positional
                .first()
                .map(String::as_str)
                .unwrap_or("praxis");
            show_skill_output(name, as_json).map_err(CliErr::Error)
        }
        "install" => {
            let root = dir_opt.unwrap_or_else(|| PathBuf::from("."));
            let items = install_skills(&root, &target, dry_run, force).map_err(CliErr::Error)?;
            if as_json {
                let arr: Vec<String> = items
                    .iter()
                    .map(|it| {
                        format!(
                            "{{\"name\":\"{}\",\"path\":\"{}\",\"action\":\"{}\"}}",
                            escape_str(&it.name),
                            escape_str(&it.path.display().to_string()),
                            it.action
                        )
                    })
                    .collect();
                Ok(format!(
                    "{{\"dry_run\":{},\"target\":\"{}\",\"items\":[{}]}}",
                    dry_run,
                    escape_str(&target),
                    arr.join(",")
                ))
            } else {
                let mut lines = vec![format!(
                    "PRAXIS SKILL INSTALL (target={}, dry_run={}):",
                    target, dry_run
                )];
                for it in &items {
                    lines.push(format!("  [{}] {} -> {}", it.action, it.name, it.path.display()));
                }
                Ok(lines.join("\n"))
            }
        }
        "verify" => {
            let root = dir_opt.unwrap_or_else(|| PathBuf::from("."));
            let items = verify_installed_skills(&root, &target).map_err(CliErr::Error)?;
            let all_ok = items.iter().all(|it| it.status == "ok");
            let rendered = if as_json {
                let arr: Vec<String> = items
                    .iter()
                    .map(|it| {
                        let actual_json = match &it.actual_sha256 {
                            Some(h) => format!("\"{h}\""),
                            None => "null".to_string(),
                        };
                        format!(
                            "{{\"name\":\"{}\",\"path\":\"{}\",\"status\":\"{}\",\"expected_sha256\":\"{}\",\"actual_sha256\":{}}}",
                            escape_str(&it.name),
                            escape_str(&it.path.display().to_string()),
                            it.status,
                            it.expected_sha256,
                            actual_json
                        )
                    })
                    .collect();
                format!(
                    "{{\"ok\":{},\"target\":\"{}\",\"items\":[{}]}}",
                    all_ok,
                    escape_str(&target),
                    arr.join(",")
                )
            } else {
                let mut lines = vec![format!(
                    "PRAXIS SKILL VERIFY (target={}, ok={}):",
                    target, all_ok
                )];
                for it in &items {
                    lines.push(format!(
                        "  [{}] {} ({})",
                        it.status.to_uppercase(),
                        it.name,
                        it.path.display()
                    ));
                }
                lines.join("\n")
            };
            if all_ok {
                Ok(rendered)
            } else {
                Err(CliErr::OutputWithCode {
                    stdout: rendered,
                    code: 1,
                })
            }
        }
        other => Err(CliErr::Error(format!(
            "unknown `praxis skill` subcommand '{other}' (expected list|show|install|verify)"
        ))),
    }
}

fn run_init(args: &[String]) -> Result<String, CliErr> {
    let mut lang = InitLang::Rust;
    let mut dir = PathBuf::from(".");
    let mut force = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--lang" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--lang requires rust|python|generic".to_string()))?;
                lang = InitLang::parse(s).map_err(CliErr::Error)?;
            }
            "--dir" => {
                i += 1;
                dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--dir requires a path".to_string()))?,
                );
            }
            "--force" => force = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis init`"
                )));
            }
        }
        i += 1;
    }

    let out = scaffold_repo(&dir, lang, force).map_err(CliErr::Error)?;
    if as_json {
        let created: Vec<String> = out
            .created
            .iter()
            .map(|p| format!("\"{}\"", escape_str(&p.display().to_string())))
            .collect();
        let skipped: Vec<String> = out
            .skipped
            .iter()
            .map(|p| format!("\"{}\"", escape_str(&p.display().to_string())))
            .collect();
        Ok(format!(
            "{{\"lang\":\"{}\",\"created\":[{}],\"skipped\":[{}]}}",
            lang.as_str(),
            created.join(","),
            skipped.join(",")
        ))
    } else {
        let mut lines = vec![format!(
            "PRAXIS INIT (lang={}, dir={}):",
            lang.as_str(),
            dir.display()
        )];
        for p in &out.created {
            lines.push(format!("  [CREATED] {}", p.display()));
        }
        for p in &out.skipped {
            lines.push(format!("  [SKIPPED] {} (already exists; use --force to overwrite)", p.display()));
        }
        lines.push("Next steps: review praxis.px in domain language, run `praxis doctor praxis.px`, then have human owner run `praxis pin praxis.px` and protect *.px/*.pins via CODEOWNERS.".to_string());
        Ok(lines.join("\n"))
    }
}

fn run_doctor_cli(args: &[String]) -> Result<String, CliErr> {
    let mut px_file: Option<PathBuf> = None;
    let mut root_opt: Option<PathBuf> = None;
    let mut git_base: Option<String> = None;
    let mut slot_opt: Option<String> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--root requires a directory".to_string()))?,
                ));
            }
            "--git-base" => {
                i += 1;
                git_base = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--git-base requires a revision".to_string()))?
                        .clone(),
                );
            }
            "--slot" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--slot requires a slot name".to_string()))?;
                slot_opt = Some(validate_slot_name(s)?);
            }
            "--json" => as_json = true,
            other if other.starts_with("--") => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis doctor`"
                )));
            }
            other => {
                if px_file.is_none() {
                    px_file = Some(PathBuf::from(other));
                } else {
                    return Err(CliErr::Error(format!(
                        "unexpected positional argument '{other}' for `praxis doctor`"
                    )));
                }
            }
        }
        i += 1;
    }

    let px_path = px_file.unwrap_or_else(|| PathBuf::from("praxis.px"));
    let report = run_doctor(
        &px_path,
        root_opt.as_deref(),
        git_base.as_deref(),
        slot_opt.as_deref(),
    );
    let rendered = if as_json {
        report.to_json()
    } else {
        report.to_text()
    };
    if report.has_failures() {
        Err(CliErr::OutputWithCode {
            stdout: rendered,
            code: 1,
        })
    } else {
        Ok(rendered)
    }
}

fn run_draft(args: &[String]) -> Result<String, CliErr> {
    let mut tobe_id = "g_main".to_string();
    let mut tobe_text: Option<String> = None;
    let mut relation_id = "r_main".to_string();
    let mut promise_statement: Option<String> = None;
    let mut cancel_condition: Option<String> = None;
    let mut subject_id = "s_main".to_string();
    let mut kind = SubjectKind::Cases;
    let mut run_cmd: Option<String> = None;
    let mut scope: Vec<String> = Vec::new();
    let mut device: Option<DeviceTarget> = None;
    let mut max_abs_err: Option<String> = None;
    let mut max_rel_err: Option<String> = None;
    let mut forbid_nan = false;
    let mut forbid_oom = false;
    let mut deterministic_runs: Option<usize> = None;
    let mut source = "drafted via praxis draft".to_string();
    let mut out_px: Option<PathBuf> = None;
    let mut explain_html: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tobe-id" => {
                i += 1;
                tobe_id = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--tobe-id requires an identifier".to_string()))?
                    .clone();
            }
            "--tobe" => {
                i += 1;
                tobe_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--tobe requires plain-language goal text".to_string()))?
                        .clone(),
                );
            }
            "--relation-id" => {
                i += 1;
                relation_id = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--relation-id requires an identifier".to_string()))?
                    .clone();
            }
            "--promise" => {
                i += 1;
                promise_statement = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--promise requires plain-language statement".to_string()))?
                        .clone(),
                );
            }
            "--cancel" => {
                i += 1;
                cancel_condition = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--cancel requires consequence text".to_string()))?
                        .clone(),
                );
            }
            "--subject-id" => {
                i += 1;
                subject_id = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--subject-id requires an identifier".to_string()))?
                    .clone();
            }
            "--kind" => {
                i += 1;
                let k = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--kind requires cases|property|measured|static|proof|model|replay".to_string()))?;
                kind = SubjectKind::parse(k).ok_or_else(|| {
                    CliErr::Error(format!(
                        "unknown --kind '{k}' (expected cases|property|measured|static|proof|model|replay)"
                    ))
                })?;
            }
            "--run" => {
                i += 1;
                run_cmd = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--run requires a shell command".to_string()))?
                        .clone(),
                );
            }
            "--scope" => {
                i += 1;
                scope.push(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--scope requires a glob pattern".to_string()))?
                        .clone(),
                );
            }
            "--device" => {
                i += 1;
                let d = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--device requires cpu|cuda|rocm|mps|gpu|any".to_string()))?;
                device = Some(DeviceTarget::parse(d).ok_or_else(|| {
                    CliErr::Error(format!(
                        "unknown --device '{d}' (expected cpu|cuda|rocm|mps|gpu|any)"
                    ))
                })?);
            }
            "--max-abs-err" => {
                i += 1;
                max_abs_err = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--max-abs-err requires a decimal/scientific bound".to_string()))?
                        .clone(),
                );
            }
            "--max-rel-err" => {
                i += 1;
                max_rel_err = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--max-rel-err requires a decimal/scientific bound".to_string()))?
                        .clone(),
                );
            }
            "--forbid-nan" => forbid_nan = true,
            "--forbid-oom" => forbid_oom = true,
            "--deterministic-runs" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--deterministic-runs requires an integer >= 1".to_string()))?;
                deterministic_runs = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --deterministic-runs '{v}'")))?,
                );
            }
            "--source" => {
                i += 1;
                source = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--source requires text".to_string()))?
                    .clone();
            }
            "--out" => {
                i += 1;
                out_px = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out requires a file path".to_string()))?,
                ));
            }
            "--explain-html" => {
                i += 1;
                explain_html = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--explain-html requires a file path".to_string()))?,
                ));
            }
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis draft`"
                )));
            }
        }
        i += 1;
    }

    let draft_input = DraftSpecInput {
        tobe_id,
        tobe_text: tobe_text.ok_or_else(|| CliErr::Error("draft requires --tobe <text>".to_string()))?,
        relation_id,
        promise_statement: promise_statement
            .ok_or_else(|| CliErr::Error("draft requires --promise <text>".to_string()))?,
        cancel_condition: cancel_condition
            .ok_or_else(|| CliErr::Error("draft requires --cancel <text>".to_string()))?,
        subject_id,
        kind,
        run_cmd: run_cmd.ok_or_else(|| CliErr::Error("draft requires --run <cmd>".to_string()))?,
        scope,
        device,
        max_abs_err,
        max_rel_err,
        forbid_nan,
        forbid_oom,
        deterministic_runs,
        source,
    };

    let px_text = render_draft_px(&draft_input);
    let mut raw_map = BTreeMap::new();
    let spec_label = out_px
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "draft.px".to_string());
    raw_map.insert(spec_label.clone(), px_text.clone());

    let opts = VerifyOptions {
        raw_px_sources: raw_map.clone(),
        ..Default::default()
    };
    let (prog, hist, report) = praxis::load_and_verify_pure(&px_text, &opts)?;
    if !report.is_valid() {
        let msgs: Vec<String> = report
            .hard_violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.message))
            .collect();
        return Err(CliErr::Error(format!(
            "drafted contract rejected by kernel anti-deception/soundness checks:\n{}",
            msgs.join("\n")
        )));
    }

    if let Some(ref p) = out_px {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliErr::Error(format!("cannot create dir '{}': {e}", parent.display()))
                })?;
            }
        }
        fs::write(p, &px_text)
            .map_err(|e| CliErr::Error(format!("cannot write '{}': {e}", p.display())))?;
    }

    let book = build_contract_book(
        &spec_label,
        &prog,
        &hist,
        &report,
        None,
        &BTreeMap::new(),
        &raw_map,
    );
    if let Some(ref hp) = explain_html {
        let html = render_contract_book_html(&book);
        if let Some(parent) = hp.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliErr::Error(format!("cannot create dir '{}': {e}", parent.display()))
                })?;
            }
        }
        fs::write(hp, &html)
            .map_err(|e| CliErr::Error(format!("cannot write '{}': {e}", hp.display())))?;
    }

    if out_px.is_some() {
        let mut out = format!(
            "DRAFTED {} ({} bytes)\n{}\n",
            spec_label,
            px_text.len(),
            render_contract_book_text(&book)
        );
        if let Some(ref hp) = explain_html {
            out.push_str(&format!("\nHTML Contract Book written to: {}\n", hp.display()));
        }
        out.push_str("Next step: review the Human Contract Book above, then run `praxis pin` explicitly (draft never auto-pins).\n");
        Ok(out)
    } else {
        Ok(px_text)
    }
}

fn run_apply_decision(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("apply-decision requires <file.px>".to_string()))?;
    let px_path = Path::new(file);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut ask_id: Option<String> = None;
    let mut by_actor: Option<String> = None;
    let mut decision_text: Option<String> = None;
    let mut why_text: Option<String> = None;
    let mut target_file: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--ask" => {
                i += 1;
                ask_id = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--ask requires an ask id".to_string()))?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                by_actor = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--by requires a decision maker name".to_string()))?
                        .clone(),
                );
            }
            "--decision" => {
                i += 1;
                decision_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--decision requires decision text".to_string()))?
                        .clone(),
                );
            }
            "--why" => {
                i += 1;
                why_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--why requires rationale text".to_string()))?
                        .clone(),
                );
            }
            "--target" => {
                i += 1;
                target_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--target requires a .px path".to_string()))?,
                ));
            }
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis apply-decision`"
                )));
            }
        }
        i += 1;
    }

    let ask_id = ask_id.ok_or_else(|| CliErr::Error("apply-decision requires --ask <id>".to_string()))?;
    let by_actor = by_actor.ok_or_else(|| CliErr::Error("apply-decision requires --by <actor>".to_string()))?;
    let decision_text =
        decision_text.ok_or_else(|| CliErr::Error("apply-decision requires --decision <text>".to_string()))?;

    let (old_prog, old_hist, _, old_raw) = praxis::load_from_path_with_sources(px_path)?;
    if !old_prog.asks.iter().any(|a| a.id == ask_id) {
        return Err(CliErr::Error(format!(
            "unknown ask '{ask_id}' in '{}'",
            px_path.display()
        )));
    }
    let mut old_opts = VerifyOptions {
        raw_px_sources: old_raw,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&old_prog, base_dir, &mut old_opts);
    let old_rep = praxis::praxis::verify_praxis_pure(&old_prog, &old_hist, &old_opts);

    let by_ident: String = by_actor
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let by_ident = if by_ident.is_empty()
        || !by_ident
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        format!("human_{by_ident}")
    } else {
        by_ident
    };

    let mut dec_num = old_prog.decisions.len() + 1;
    let mut decide_id = format!("d_{ask_id}_{dec_num}");
    while old_prog.decisions.iter().any(|d| d.id == decide_id) {
        dec_num += 1;
        decide_id = format!("d_{ask_id}_{dec_num}");
    }

    let full_decision = match why_text {
        Some(ref why) if !why.trim().is_empty() => {
            format!("{} (because: {})", decision_text.trim(), why.trim())
        }
        _ => decision_text.trim().to_string(),
    };
    let decide_line = format!(
        "decide {} on {} by {} \"{}\"",
        decide_id,
        ask_id,
        by_ident,
        escape_str(&full_decision)
    );

    let write_path = target_file.unwrap_or_else(|| px_path.to_path_buf());
    let orig_text = fs::read_to_string(&write_path)
        .map_err(|e| CliErr::Error(format!("cannot read '{}': {e}", write_path.display())))?;
    let mut updated_text = orig_text.clone();
    if !updated_text.ends_with('\n') {
        updated_text.push('\n');
    }
    updated_text.push_str(&decide_line);
    updated_text.push('\n');

    // Validate the resulting program before committing the write (fail-closed).
    let tmp_validate_dir = std::env::temp_dir().join(format!(
        "praxis_apply_dec_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_validate_dir);
    let _ = fs::create_dir_all(&tmp_validate_dir);
    let mut new_raw = BTreeMap::new();
    let (_, _, _, mut existing_raw) = praxis::load_from_path_with_sources(px_path)?;
    let write_canon = fs::canonicalize(&write_path).unwrap_or_else(|_| write_path.clone());
    let entry_canon = fs::canonicalize(px_path).unwrap_or_else(|_| px_path.to_path_buf());
    let entry_name = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "praxis.px".to_string());
    let entry_key = praxis::module::normalize_module_key(&entry_name)?;
    if write_canon == entry_canon {
        existing_raw.insert(entry_key.clone(), updated_text.clone());
    } else if let Ok(rel) = write_canon.strip_prefix(fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf())) {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if let Ok(k) = praxis::module::normalize_module_key(&rel_s) {
            existing_raw.insert(k, updated_text.clone());
        }
    }
    new_raw.extend(existing_raw);
    let _ = fs::remove_dir_all(&tmp_validate_dir);

    let (new_prog, new_hist, _) = praxis::module::load_linked_pure(&entry_key, &new_raw)?;
    let mut new_opts = VerifyOptions {
        raw_px_sources: new_raw,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&new_prog, base_dir, &mut new_opts);
    let new_rep = praxis::praxis::verify_praxis_pure(&new_prog, &new_hist, &new_opts);
    if !new_rep.is_valid() {
        let msgs: Vec<String> = new_rep
            .hard_violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.message))
            .collect();
        return Err(CliErr::Error(format!(
            "apply-decision aborted: resulting contract failed verification:\n{}",
            msgs.join("\n")
        )));
    }

    if !dry_run {
        // Atomic write of the .px file ONLY — NEVER touches or auto-repins .pins!
        let tmp_p = PathBuf::from(format!("{}.tmp.{}", write_path.display(), std::process::id()));
        fs::write(&tmp_p, &updated_text)
            .map_err(|e| CliErr::Error(format!("cannot write temp '{}': {e}", tmp_p.display())))?;
        fs::rename(&tmp_p, &write_path)
            .map_err(|e| CliErr::Error(format!("cannot rename temp to '{}': {e}", write_path.display())))?;
    }

    let diff_rep = diff_programs(&old_prog, &old_rep, &new_prog, &new_rep);
    if as_json {
        Ok(format!(
            "{{\"applied\":{},\"dry_run\":{},\"pins_modified\":false,\"target\":{},\"decide_id\":{},\"decide_line\":{},\"diff\":{}}}",
            !dry_run,
            dry_run,
            jstr(&write_path.display().to_string()),
            jstr(&decide_id),
            jstr(&decide_line),
            diff_to_json(&diff_rep)
        ))
    } else {
        Ok(format!(
            "DECISION {} ({})\n  appended: {}\n  pins_modified: false (human owner must review semantic diff and run `praxis pin {}` explicitly)\n\n{}",
            if dry_run { "PREVIEW (dry-run)" } else { "APPLIED" },
            write_path.display(),
            decide_line,
            px_path.display(),
            diff_to_text(&diff_rep)
        ))
    }
}

fn sanitize_px_ident(raw: &str, fallback_prefix: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty()
        || !cleaned
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        format!("{fallback_prefix}_{cleaned}")
    } else {
        cleaned
    }
}

fn append_px_statement_fail_closed(
    action_label: &str,
    record_id: &str,
    stmt_line: &str,
    px_path: &Path,
    target_file: Option<PathBuf>,
    dry_run: bool,
    as_json: bool,
) -> Result<String, CliErr> {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (old_prog, old_hist, _, old_raw) = praxis::load_from_path_with_sources(px_path)?;
    let mut old_opts = VerifyOptions {
        raw_px_sources: old_raw.clone(),
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&old_prog, base_dir, &mut old_opts);
    let old_rep = praxis::praxis::verify_praxis_pure(&old_prog, &old_hist, &old_opts);

    let write_path = target_file.unwrap_or_else(|| px_path.to_path_buf());
    let orig_text = fs::read_to_string(&write_path)
        .map_err(|e| CliErr::Error(format!("cannot read '{}': {e}", write_path.display())))?;
    let mut updated_text = orig_text;
    if !updated_text.ends_with('\n') {
        updated_text.push('\n');
    }
    updated_text.push_str(stmt_line);
    updated_text.push('\n');

    let mut new_raw = old_raw;
    let write_canon = fs::canonicalize(&write_path).unwrap_or_else(|_| write_path.clone());
    let entry_canon = fs::canonicalize(px_path).unwrap_or_else(|_| px_path.to_path_buf());
    let entry_name = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "praxis.px".to_string());
    let entry_key = praxis::module::normalize_module_key(&entry_name)?;
    if write_canon == entry_canon {
        new_raw.insert(entry_key.clone(), updated_text.clone());
    } else if let Ok(rel) = write_canon
        .strip_prefix(fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf()))
    {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if let Ok(k) = praxis::module::normalize_module_key(&rel_s) {
            new_raw.insert(k, updated_text.clone());
        }
    }

    let (new_prog, new_hist, _) = praxis::module::load_linked_pure(&entry_key, &new_raw)?;
    let mut new_opts = VerifyOptions {
        raw_px_sources: new_raw,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&new_prog, base_dir, &mut new_opts);
    let new_rep = praxis::praxis::verify_praxis_pure(&new_prog, &new_hist, &new_opts);
    if !new_rep.is_valid() {
        let msgs: Vec<String> = new_rep
            .hard_violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.message))
            .collect();
        return Err(CliErr::Error(format!(
            "{action_label} aborted: resulting contract failed verification:\n{}",
            msgs.join("\n")
        )));
    }

    if !dry_run {
        // Atomic write of the .px file ONLY — NEVER touches or auto-repins .pins!
        let tmp_p = PathBuf::from(format!("{}.tmp.{}", write_path.display(), std::process::id()));
        fs::write(&tmp_p, &updated_text)
            .map_err(|e| CliErr::Error(format!("cannot write temp '{}': {e}", tmp_p.display())))?;
        fs::rename(&tmp_p, &write_path).map_err(|e| {
            CliErr::Error(format!(
                "cannot rename temp to '{}': {e}",
                write_path.display()
            ))
        })?;
    }

    let diff_rep = diff_programs(&old_prog, &old_rep, &new_prog, &new_rep);
    if as_json {
        Ok(format!(
            "{{\"action\":{},\"applied\":{},\"dry_run\":{},\"pins_modified\":false,\"target\":{},\"record_id\":{},\"statement\":{},\"diff\":{}}}",
            jstr(action_label),
            !dry_run,
            dry_run,
            jstr(&write_path.display().to_string()),
            jstr(record_id),
            jstr(stmt_line),
            diff_to_json(&diff_rep)
        ))
    } else {
        Ok(format!(
            "{} {} ({})\n  appended: {}\n  pins_modified: false (human owner must review semantic diff and run `praxis pin {}` explicitly)\n\n{}",
            action_label.to_uppercase(),
            if dry_run { "PREVIEW (dry-run)" } else { "APPLIED" },
            write_path.display(),
            stmt_line,
            px_path.display(),
            diff_to_text(&diff_rep)
        ))
    }
}

fn run_record_broke(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("record-broke requires <file.px>".to_string()))?;
    let px_path = Path::new(file);

    let mut relation_id: Option<String> = None;
    let mut by_actor: Option<String> = None;
    let mut what_text: Option<String> = None;
    let mut at_text: Option<String> = None;
    let mut target_file: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--relation" => {
                i += 1;
                relation_id = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--relation requires a relation id".to_string()))?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                by_actor = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--by requires an actor name".to_string()))?
                        .clone(),
                );
            }
            "--what" => {
                i += 1;
                what_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--what requires breakdown description".to_string()))?
                        .clone(),
                );
            }
            "--at" => {
                i += 1;
                at_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--at requires timestamp or context text".to_string()))?
                        .clone(),
                );
            }
            "--target" => {
                i += 1;
                target_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--target requires a .px path".to_string()))?,
                ));
            }
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis record-broke`"
                )));
            }
        }
        i += 1;
    }

    let relation_id =
        relation_id.ok_or_else(|| CliErr::Error("record-broke requires --relation <id>".to_string()))?;
    let by_actor =
        by_actor.ok_or_else(|| CliErr::Error("record-broke requires --by <actor>".to_string()))?;
    let what_text =
        what_text.ok_or_else(|| CliErr::Error("record-broke requires --what <text>".to_string()))?;
    if what_text.trim().is_empty() {
        return Err(CliErr::Error("record-broke --what cannot be empty".to_string()));
    }

    let (old_prog, _, _, _) = praxis::load_from_path_with_sources(px_path)?;
    if !old_prog.relations.iter().any(|r| r.id == relation_id) {
        return Err(CliErr::Error(format!(
            "unknown relation '{relation_id}' in '{}'",
            px_path.display()
        )));
    }

    let by_ident = sanitize_px_ident(&by_actor, "human");
    let mut seq_n = old_prog.brokes.len() + 1;
    let mut broke_id = format!("b_{relation_id}_{seq_n}");
    while old_prog.brokes.iter().any(|b| b.id == broke_id) {
        seq_n += 1;
        broke_id = format!("b_{relation_id}_{seq_n}");
    }

    let mut stmt_line = format!(
        "broke {} on {} \"{}\" by={}",
        broke_id,
        relation_id,
        escape_str(what_text.trim()),
        by_ident
    );
    if let Some(ref at) = at_text {
        if !at.trim().is_empty() {
            stmt_line.push_str(&format!(" at=\"{}\"", escape_str(at.trim())));
        }
    }

    append_px_statement_fail_closed(
        "record-broke",
        &broke_id,
        &stmt_line,
        px_path,
        target_file,
        dry_run,
        as_json,
    )
}

fn run_change_tobe(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("change-tobe requires <file.px>".to_string()))?;
    let px_path = Path::new(file);

    let mut tobe_id: Option<String> = None;
    let mut by_actor: Option<String> = None;
    let mut new_text: Option<String> = None;
    let mut because_text: Option<String> = None;
    let mut target_file: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--tobe" => {
                i += 1;
                tobe_id = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--tobe requires a tobe id".to_string()))?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                by_actor = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--by requires an actor name".to_string()))?
                        .clone(),
                );
            }
            "--text" => {
                i += 1;
                new_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--text requires new to-be text".to_string()))?
                        .clone(),
                );
            }
            "--because" => {
                i += 1;
                because_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--because requires change rationale".to_string()))?
                        .clone(),
                );
            }
            "--target" => {
                i += 1;
                target_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--target requires a .px path".to_string()))?,
                ));
            }
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis change-tobe`"
                )));
            }
        }
        i += 1;
    }

    let tobe_id =
        tobe_id.ok_or_else(|| CliErr::Error("change-tobe requires --tobe <id>".to_string()))?;
    let by_actor =
        by_actor.ok_or_else(|| CliErr::Error("change-tobe requires --by <actor>".to_string()))?;
    let new_text =
        new_text.ok_or_else(|| CliErr::Error("change-tobe requires --text <new_text>".to_string()))?;
    let because_text = because_text
        .ok_or_else(|| CliErr::Error("change-tobe requires --because <reason>".to_string()))?;
    if new_text.trim().is_empty() || because_text.trim().is_empty() {
        return Err(CliErr::Error(
            "change-tobe --text and --because cannot be empty".to_string(),
        ));
    }

    let (old_prog, _, _, _) = praxis::load_from_path_with_sources(px_path)?;
    if !old_prog.tobes.iter().any(|t| t.id == tobe_id) {
        return Err(CliErr::Error(format!(
            "unknown tobe '{tobe_id}' in '{}'",
            px_path.display()
        )));
    }

    let by_ident = sanitize_px_ident(&by_actor, "human");
    let change_id = format!("{}_change_{}", tobe_id, old_prog.tobe_changes.len() + 1);
    let stmt_line = format!(
        "tobe {} changed \"{}\" because \"{}\" by={}",
        tobe_id,
        escape_str(new_text.trim()),
        escape_str(because_text.trim()),
        by_ident
    );

    append_px_statement_fail_closed(
        "change-tobe",
        &change_id,
        &stmt_line,
        px_path,
        target_file,
        dry_run,
        as_json,
    )
}

fn run_commit(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("commit requires <file.px>".to_string()))?;
    let px_path = Path::new(file);

    let mut on_target: Option<String> = None;
    let mut by_actor: Option<String> = None;
    let mut note_text: Option<String> = None;
    let mut target_file: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--on" => {
                i += 1;
                on_target = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--on requires a tobe or use id".to_string()))?
                        .clone(),
                );
            }
            "--by" => {
                i += 1;
                by_actor = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--by requires an actor name".to_string()))?
                        .clone(),
                );
            }
            "--note" => {
                i += 1;
                note_text = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--note requires note text".to_string()))?
                        .clone(),
                );
            }
            "--target" => {
                i += 1;
                target_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--target requires a .px path".to_string()))?,
                ));
            }
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis commit`"
                )));
            }
        }
        i += 1;
    }

    let on_target =
        on_target.ok_or_else(|| CliErr::Error("commit requires --on <tobe_or_use_id>".to_string()))?;
    let by_actor =
        by_actor.ok_or_else(|| CliErr::Error("commit requires --by <actor>".to_string()))?;

    let (old_prog, _, _, _) = praxis::load_from_path_with_sources(px_path)?;
    let valid_target = old_prog.tobes.iter().any(|t| t.id == on_target)
        || old_prog.uses.iter().any(|u| u.name == on_target);
    if !valid_target {
        return Err(CliErr::Error(format!(
            "unknown tobe or use '{on_target}' in '{}'",
            px_path.display()
        )));
    }

    let by_ident = sanitize_px_ident(&by_actor, "human");
    let mut seq_n = old_prog.events.len() + 1;
    let mut commit_id = format!("cm_{on_target}_{seq_n}");
    while old_prog.events.iter().any(|e| e.id == commit_id) {
        seq_n += 1;
        commit_id = format!("cm_{on_target}_{seq_n}");
    }

    let mut stmt_line = format!("commit {} by {} on {}", commit_id, by_ident, on_target);
    if let Some(ref note) = note_text {
        if !note.trim().is_empty() {
            stmt_line.push_str(&format!(" note=\"{}\"", escape_str(note.trim())));
        }
    }

    append_px_statement_fail_closed(
        "commit",
        &commit_id,
        &stmt_line,
        px_path,
        target_file,
        dry_run,
        as_json,
    )
}

fn run_survey(args: &[String]) -> Result<String, CliErr> {
    let mut root_dir = PathBuf::from(".");
    let mut base_rev = "HEAD".to_string();
    let mut top_n: usize = 5;
    let mut git_commits: usize = 200;
    let mut cochange_commits: usize = 200;
    let mut output_format = "text".to_string();
    let mut out_path: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut jobs: Option<usize> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" | "--root" => {
                i += 1;
                root_dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--dir/--root requires a path".to_string()))?,
                );
            }
            "--base" => {
                i += 1;
                base_rev = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--base requires a git revision".to_string()))?
                    .clone();
            }
            "--top" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--top requires a positive integer".to_string()))?;
                top_n = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| CliErr::Error(format!("invalid --top '{v}'")))?;
            }
            "--git-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--git-commits requires a non-negative integer".to_string())
                })?;
                git_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --git-commits '{v}'")))?;
            }
            "--cochange-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--cochange-commits requires a non-negative integer".to_string())
                })?;
                cochange_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --cochange-commits '{v}'")))?;
            }
            "--format" => {
                i += 1;
                output_format = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--format requires text|html|json".to_string()))?
                    .clone();
                if !matches!(output_format.as_str(), "text" | "html" | "json") {
                    return Err(CliErr::Error(format!(
                        "invalid --format '{}' for `praxis survey` (expected text|html|json)",
                        output_format
                    )));
                }
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out requires a file path".to_string()))?,
                ));
            }
            "--jobs" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--jobs requires a positive integer".to_string())
                })?;
                jobs = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --jobs '{v}'")))?,
                );
            }
            "--no-cache" => no_cache = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis survey`"
                )));
            }
        }
        i += 1;
    }

    let scan = scan_repo_index(&root_dir, !no_cache, jobs).map_err(CliErr::Error)?;
    let (churn, cochange_sets) =
        collect_git_history_metrics(&root_dir, git_commits, cochange_commits);
    let cochange_vecs: Vec<Vec<String>> = cochange_sets
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();
    let changed_files = collect_git_changed_files(&root_dir, &base_rev);
    let import_graph = scan.to_vet_import_graph();
    let inputs = scan.to_onboard_inputs();
    let proj_name = fs::canonicalize(&root_dir)
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());

    let rep = build_survey_pure(
        &proj_name,
        &inputs,
        &import_graph,
        &churn,
        &cochange_vecs,
        &changed_files,
        top_n,
    );

    let payload = if as_json || output_format == "json" {
        render_survey_json(&rep)
    } else if output_format == "html" {
        render_survey_html(&rep)
    } else {
        render_survey_text(&rep)
    };

    if let Some(out_p) = out_path {
        if let Some(parent) = out_p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliErr::Error(format!(
                        "cannot create output directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        fs::write(&out_p, &payload)
            .map_err(|e| CliErr::Error(format!("cannot write '{}': {e}", out_p.display())))?;
        Ok(format!(
            "wrote {} ({} bytes)",
            out_p.display(),
            payload.len()
        ))
    } else {
        Ok(payload)
    }
}

fn run_onboard(args: &[String]) -> Result<String, CliErr> {
    let mut root_dir = PathBuf::from(".");
    let mut top_n: usize = 10;
    let mut git_commits: usize = 200;
    let mut out_px: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut jobs: Option<usize> = None;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" | "--root" => {
                i += 1;
                root_dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--dir/--root requires a path".to_string()))?,
                );
            }
            "--top" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--top requires a positive integer".to_string()))?;
                top_n = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| CliErr::Error(format!("invalid --top '{v}'")))?;
            }
            "--git-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--git-commits requires a non-negative integer".to_string())
                })?;
                git_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --git-commits '{v}'")))?;
            }
            "--out" => {
                i += 1;
                out_px = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out requires a file path".to_string()))?,
                ));
            }
            "--jobs" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--jobs requires a positive integer".to_string())
                })?;
                jobs = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --jobs '{v}'")))?,
                );
            }
            "--no-cache" => no_cache = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis onboard`"
                )));
            }
        }
        i += 1;
    }

    let scan = scan_repo_index(&root_dir, !no_cache, jobs).map_err(CliErr::Error)?;
    let (churn, _) = collect_git_history_metrics(&root_dir, git_commits, 0);
    let proj_name = fs::canonicalize(&root_dir)
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());
    let inputs = scan.to_onboard_inputs();
    let rep = compute_onboard_from_inputs(&inputs, &churn, top_n, &proj_name);

    if let Some(ref out_p) = out_px {
        if let Some(parent) = out_p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliErr::Error(format!("cannot create dir '{}': {e}", parent.display()))
                })?;
            }
        }
        fs::write(out_p, &rep.generated_px)
            .map_err(|e| CliErr::Error(format!("cannot write '{}': {e}", out_p.display())))?;
    }

    if as_json {
        Ok(render_onboard_json(&rep))
    } else {
        let mut txt = render_onboard_text(&rep);
        if let Some(ref out_p) = out_px {
            txt.push_str(&format!(
                "\nStarter contract written to {} (never auto-pinned; review and run `praxis pin {}`).\n",
                out_p.display(),
                out_p.display()
            ));
        }
        Ok(txt)
    }
}

fn run_review(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("review requires <file.px>".to_string()))?;
    let px_path = Path::new(file);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut base_rev = "HEAD".to_string();
    let mut root_opt: Option<PathBuf> = None;
    let mut log_opt: Option<PathBuf> = None;
    let mut slot_opt: Option<String> = None;
    let mut format = "text".to_string();
    let mut out_path_opt: Option<PathBuf> = None;
    let mut no_cache = false;
    let mut jobs: Option<usize> = None;
    let mut fail_on_block = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base_rev = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--base requires a git revision".to_string()))?
                    .clone();
            }
            "--root" | "--dir" => {
                i += 1;
                root_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--root requires a directory".to_string()))?,
                ));
            }
            "--log" => {
                i += 1;
                log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--log requires a path".to_string()))?,
                ));
            }
            "--slot" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--slot requires a slot name".to_string()))?;
                slot_opt = Some(validate_slot_name(s)?);
            }
            "--format" => {
                i += 1;
                let f = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--format requires text|json|html".to_string()))?;
                match f.as_str() {
                    "text" | "json" | "html" => {
                        format = f.clone();
                        if f == "json" {
                            as_json = true;
                        }
                    }
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown --format '{other}' for `praxis review` (expected text|json|html)"
                        )));
                    }
                }
            }
            "--out" => {
                i += 1;
                out_path_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out requires a file path".to_string()))?,
                ));
            }
            "--jobs" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--jobs requires a positive integer".to_string())
                })?;
                jobs = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --jobs '{v}'")))?,
                );
            }
            "--no-cache" => no_cache = true,
            "--fail-on-block" => fail_on_block = true,
            "--json" => {
                as_json = true;
                format = "json".to_string();
            }
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis review`"
                )));
            }
        }
        i += 1;
    }

    let (prog, hist, _, raw_px_sources) = praxis::load_from_path_with_sources(px_path)?;
    let (obs_log, compacted_epochs, obs_log_status) =
        load_obs_log_if_present(px_path, log_opt.as_deref(), slot_opt.as_deref())?;
    let mut opts = VerifyOptions {
        obs_log: obs_log.clone(),
        compacted_epochs,
        obs_log_status,
        require_slot: slot_opt.clone(),
        raw_px_sources: raw_px_sources.clone(),
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&prog, base_dir, &mut opts);
    let report = praxis::praxis::verify_praxis_pure(&prog, &hist, &opts);

    let vet_root = root_opt.as_deref().unwrap_or(base_dir);
    let changed_files = collect_git_changed_files(vet_root, &base_rev);

    // Load baseline program from git `base_rev` if available; fall back to current program if newly introduced.
    let (old_prog, old_rep) = {
        let top_out = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(base_dir)
            .output()
            .ok()
            .filter(|o| o.status.success());
        if let Some(o) = top_out {
            let repo_root = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            match praxis::load_from_git(&repo_root, &base_rev, file) {
                Ok((op, oh, _)) => {
                    let mut oopts = VerifyOptions::default();
                    if op.subjects == prog.subjects {
                        oopts.artifacts = opts.artifacts.clone();
                        oopts.missing_artifacts = opts.missing_artifacts.clone();
                        oopts.scope_snapshots = opts.scope_snapshots.clone();
                        oopts.scope_errors = opts.scope_errors.clone();
                    } else {
                        praxis::praxis::populate_artifacts_from_dir(&op, base_dir, &mut oopts);
                    }
                    let or = praxis::praxis::verify_praxis_pure(&op, &oh, &oopts);
                    (op, or)
                }
                Err(_) => (prog.clone(), report.clone()),
            }
        } else {
            (prog.clone(), report.clone())
        }
    };

    let semantic_diff = diff_programs(&old_prog, &old_rep, &prog, &report);
    let anchor_diffs = compute_git_anchor_diffs(base_dir, &base_rev, &prog);

    let scope_files_by_subject: BTreeMap<String, BTreeSet<String>> = opts
        .scope_snapshots
        .iter()
        .map(|(sid, files)| (sid.clone(), files.keys().cloned().collect()))
        .collect();

    let scan = scan_repo_index(vet_root, !no_cache, jobs).ok();
    let vet_opt = scan.map(|sc| {
        let repo_sources = sc.file_set();
        let import_graph = sc.to_vet_import_graph();
        let (churn, cochange_history) = collect_git_history_metrics(vet_root, 200, 200);
        vet_program_deep_with_graph(
            &prog,
            &hist,
            &repo_sources,
            &scope_files_by_subject,
            &churn,
            obs_log.as_deref(),
            &import_graph,
            &cochange_history,
            &raw_px_sources,
            None,
        )
    });

    let review_rep = build_pr_review(
        &base_rev,
        file,
        &changed_files,
        &prog,
        &report,
        semantic_diff,
        anchor_diffs,
        vet_opt.as_ref(),
        &scope_files_by_subject,
    );

    let payload = if format == "html" {
        render_pr_review_html(&review_rep)
    } else if as_json || format == "json" {
        render_pr_review_json(&review_rep)
    } else {
        render_pr_review_text(&review_rep)
    };

    if let Some(out_p) = &out_path_opt {
        if let Some(parent) = out_p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    CliErr::Error(format!(
                        "cannot create output directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        fs::write(out_p, &payload)
            .map_err(|e| CliErr::Error(format!("cannot write '{}': {e}", out_p.display())))?;
        if fail_on_block
            && matches!(
                review_rep.verdict,
                ReviewVerdict::BlockedBreaking | ReviewVerdict::ChangesRequested
            )
        {
            return Err(CliErr::OutputWithCode {
                stdout: format!(
                    "wrote {} ({} bytes) [VERDICT={}]",
                    out_p.display(),
                    payload.len(),
                    review_rep.verdict.as_str()
                ),
                code: 1,
            });
        }
        return Ok(format!(
            "wrote {} ({} bytes) [VERDICT={}]",
            out_p.display(),
            payload.len(),
            review_rep.verdict.as_str()
        ));
    }

    if fail_on_block
        && matches!(
            review_rep.verdict,
            ReviewVerdict::BlockedBreaking | ReviewVerdict::ChangesRequested
        )
    {
        return Err(CliErr::OutputWithCode {
            stdout: payload,
            code: 1,
        });
    }
    Ok(payload)
}

fn run_hook(args: &[String]) -> Result<String, CliErr> {
    let sub = args.get(1).map(String::as_str).unwrap_or("verify");
    let mut root_dir = PathBuf::from(".");
    let mut spec_rel = "praxis.px".to_string();
    let mut target = HookTarget::All;
    let mut dry_run = false;
    let mut force = false;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" | "--root" => {
                i += 1;
                root_dir = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--dir/--root requires a path".to_string()))?,
                );
            }
            "--spec" => {
                i += 1;
                spec_rel = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--spec requires a .px path".to_string()))?
                    .clone();
            }
            "--target" => {
                i += 1;
                let t = args.get(i).ok_or_else(|| {
                    CliErr::Error("--target requires git|claude|all".to_string())
                })?;
                target = HookTarget::parse(t).map_err(CliErr::Error)?;
            }
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis hook`"
                )));
            }
        }
        i += 1;
    }

    let rep = match sub {
        "install" => install_hooks(&root_dir, &spec_rel, target, dry_run, force),
        "verify" => verify_hooks(&root_dir, &spec_rel, target),
        "uninstall" => uninstall_hooks(&root_dir, target, dry_run, force),
        other => {
            return Err(CliErr::Error(format!(
                "unknown `praxis hook` subcommand '{other}' (expected install|verify|uninstall)"
            )));
        }
    };

    let rendered = if as_json {
        rep.to_json()
    } else {
        rep.to_text()
    };
    if rep.all_ok() {
        Ok(rendered)
    } else {
        Err(CliErr::OutputWithCode {
            stdout: rendered,
            code: 1,
        })
    }
}

fn run_obs(args: &[String]) -> Result<String, CliErr> {
    let sub = args.get(1).map(String::as_str).ok_or_else(|| {
        CliErr::Error(
            "obs requires a subcommand: `praxis obs migrate <file.px>` or `praxis obs compact <file.px>`"
                .to_string(),
        )
    })?;
    let file = args.get(2).ok_or_else(|| {
        CliErr::Error(format!("obs {sub} requires <file.px>"))
    })?;
    let px_path = Path::new(file);

    let mut log_opt: Option<PathBuf> = None;
    let mut out_dir_opt: Option<PathBuf> = None;
    let mut slot_opt: Option<String> = None;
    let mut keep_tail: usize = 5;
    let mut sync_claims = false;
    let mut as_json = false;

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--log" | "--obs-dir" => {
                i += 1;
                log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--log/--obs-dir requires a path".to_string()))?,
                ));
            }
            "--out-dir" => {
                i += 1;
                out_dir_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out-dir requires a directory".to_string()))?,
                ));
            }
            "--slot" => {
                i += 1;
                let s = args.get(i).ok_or_else(|| {
                    CliErr::Error("--slot requires 'without-holes' or 'with-holes'".to_string())
                })?;
                slot_opt = Some(validate_slot_name(s)?);
            }
            "--keep-tail" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--keep-tail requires a positive integer".to_string())
                })?;
                keep_tail = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| {
                        CliErr::Error(format!("invalid --keep-tail '{v}' (must be >= 1)"))
                    })?;
            }
            "--sync-claims" => sync_claims = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis obs {sub}`"
                )));
            }
        }
        i += 1;
    }

    match sub {
        "migrate" => {
            let src = log_opt.unwrap_or_else(|| match slot_opt.as_deref() {
                Some(slot) => default_slot_log_path(px_path, slot),
                None => default_log_path(px_path),
            });
            let out_dir = out_dir_opt
                .unwrap_or_else(|| default_sharded_obs_dir(px_path, slot_opt.as_deref()));
            let summary = migrate_obs_log_to_shards(&src, &out_dir).map_err(|e| match e {
                RunnerError::Tamper(s) => CliErr::Tamper(s),
                RunnerError::Error(s) => CliErr::Error(s),
            })?;
            let sync_rep = if sync_claims {
                Some(
                    sync_claims_from_log(px_path, &out_dir, &[]).map_err(|e| match e {
                        RunnerError::Tamper(s) => CliErr::Tamper(s),
                        RunnerError::Error(s) => CliErr::Error(s),
                    })?,
                )
            } else {
                None
            };
            if as_json {
                let mut j = summary.to_json();
                if let Some(sr) = &sync_rep {
                    if j.ends_with('}') {
                        j.pop();
                        j.push_str(&format!(",\"sync_claims\":{}}}", sr.to_json()));
                    }
                }
                Ok(j)
            } else {
                let mut out = summary.to_text();
                if let Some(sr) = &sync_rep {
                    out.push('\n');
                    out.push_str(&sr.to_text());
                }
                Ok(out)
            }
        }
        "compact" => {
            let target = log_opt.unwrap_or_else(|| {
                let sharded = default_sharded_obs_dir(px_path, slot_opt.as_deref());
                if sharded.is_dir() {
                    sharded
                } else {
                    match slot_opt.as_deref() {
                        Some(slot) => default_slot_log_path(px_path, slot),
                        None => default_log_path(px_path),
                    }
                }
            });
            let summary = compact_obs_log_or_dir(&target, keep_tail).map_err(|e| match e {
                RunnerError::Tamper(s) => CliErr::Tamper(s),
                RunnerError::Error(s) => CliErr::Error(s),
            })?;
            if as_json {
                Ok(summary.to_json())
            } else {
                Ok(summary.to_text())
            }
        }
        other => Err(CliErr::Error(format!(
            "unknown `praxis obs` subcommand '{other}' (expected migrate|compact)"
        ))),
    }
}

fn run_advise(args: &[String]) -> Result<String, CliErr> {
    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error("advise requires <file.px>".to_string()))?;
    let px_path = Path::new(file);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut root_opt: Option<PathBuf> = None;
    let mut top_n: usize = 15;
    let mut git_commits: usize = 200;
    let mut cochange_commits: usize = 200;
    let mut log_opt: Option<PathBuf> = None;
    let mut slot_opt: Option<String> = None;
    let mut step_limit: Option<usize> = None;
    let mut no_cache = false;
    let mut jobs_opt: Option<usize> = None;
    let mut as_json = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                root_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--root requires a directory".to_string()))?,
                ));
            }
            "--top" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--top requires a non-negative integer (0 = all)".to_string())
                })?;
                top_n = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --top '{v}'")))?;
            }
            "--git-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--git-commits requires a non-negative integer".to_string())
                })?;
                git_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --git-commits '{v}'")))?;
            }
            "--cochange-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--cochange-commits requires a non-negative integer".to_string())
                })?;
                cochange_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --cochange-commits '{v}'")))?;
            }
            "--log" | "--obs-dir" => {
                i += 1;
                log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--log/--obs-dir requires a path".to_string()))?,
                ));
            }
            "--slot" => {
                i += 1;
                let s = args.get(i).ok_or_else(|| {
                    CliErr::Error("--slot requires 'without-holes' or 'with-holes'".to_string())
                })?;
                slot_opt = Some(validate_slot_name(s)?);
            }
            "--step-limit" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--step-limit requires a non-negative integer".to_string())
                })?;
                step_limit = Some(
                    v.parse::<usize>()
                        .map_err(|_| CliErr::Error(format!("invalid --step-limit '{v}'")))?,
                );
            }
            "--jobs" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--jobs requires a positive integer".to_string())
                })?;
                jobs_opt = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --jobs '{v}' (must be >= 1)")))?,
                );
            }
            "--no-cache" => no_cache = true,
            "--json" => as_json = true,
            other => {
                return Err(CliErr::Error(format!(
                    "unknown flag '{other}' for `praxis advise`"
                )));
            }
        }
        i += 1;
    }

    let (prog, hist, _, raw_px_sources) = praxis::load_from_path_with_sources(px_path)?;
    let (obs_log, compacted_epochs, obs_log_status) =
        load_obs_log_if_present(px_path, log_opt.as_deref(), slot_opt.as_deref())?;
    let mut opts = VerifyOptions {
        obs_log: obs_log.clone(),
        compacted_epochs,
        obs_log_status,
        require_slot: slot_opt.clone(),
        raw_px_sources: raw_px_sources.clone(),
        step_limit,
        ..Default::default()
    };
    praxis::praxis::populate_artifacts_from_dir(&prog, base_dir, &mut opts);
    let praxis_report = praxis::praxis::verify_praxis_pure(&prog, &hist, &opts);

    let advise_root = root_opt.as_deref().unwrap_or(base_dir);
    let scan = scan_repo_index(advise_root, !no_cache, jobs_opt).map_err(CliErr::Error)?;
    let repo_sources = scan.file_set();
    let import_graph = scan.to_vet_import_graph();
    let file_line_counts: BTreeMap<String, usize> = scan
        .files
        .iter()
        .map(|(k, m)| (k.clone(), m.line_count))
        .collect();
    let (churn, cochange_history) =
        collect_git_history_metrics(advise_root, git_commits, cochange_commits);
    let scope_files_by_subject = expand_scope_paths_for_program(&prog, advise_root);

    let vrep = vet_program_deep_with_graph(
        &prog,
        &hist,
        &repo_sources,
        &scope_files_by_subject,
        &churn,
        obs_log.as_deref(),
        &import_graph,
        &cochange_history,
        &raw_px_sources,
        step_limit,
    );
    if vrep.step_budget_exceeded {
        return Err(CliErr::Error(
            "E_STEP_LIMIT_EXCEEDED: advise exceeded --step-limit budget".to_string(),
        ));
    }

    let scope_files_vec: BTreeMap<String, Vec<String>> = scope_files_by_subject
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
        .collect();
    let arep = advise_architecture_pure(
        &prog,
        &praxis_report,
        &vrep,
        &file_line_counts,
        &import_graph,
        &scope_files_vec,
        &churn,
        &cochange_history,
        file,
    );
    if as_json {
        Ok(advise_to_json(&arep, top_n))
    } else {
        Ok(advise_to_text(&arep, top_n))
    }
}

fn run(args: &[String]) -> Result<String, CliErr> {
    let cmd = args[0].as_str();
    if cmd == "diff" {
        return run_diff(args);
    }
    if cmd == "skill" {
        return run_skill(args);
    }
    if cmd == "hook" {
        return run_hook(args);
    }
    if cmd == "init" {
        return run_init(args);
    }
    if cmd == "survey" {
        return run_survey(args);
    }
    if cmd == "onboard" {
        return run_onboard(args);
    }
    if cmd == "advise" {
        return run_advise(args);
    }
    if cmd == "obs" {
        return run_obs(args);
    }
    if cmd == "review" {
        return run_review(args);
    }
    if cmd == "impact" {
        return run_impact(args);
    }
    if cmd == "doctor" {
        return run_doctor_cli(args);
    }
    if cmd == "draft" {
        return run_draft(args);
    }
    if cmd == "apply-decision" {
        return run_apply_decision(args);
    }
    if cmd == "record-broke" {
        return run_record_broke(args);
    }
    if cmd == "change-tobe" {
        return run_change_tobe(args);
    }
    if cmd == "commit" {
        return run_commit(args);
    }
    if cmd == "scale" {
        return run_scale(args);
    }

    let file = args
        .get(1)
        .ok_or_else(|| CliErr::Error(format!("missing input .px file\n\n{}", usage_text())))?;
    let px_path = Path::new(file);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut use_filter: Option<String> = None;
    let mut mode = "adaptive".to_string();
    let mut strategy = Strategy::Auto;
    let mut as_json = false;
    let mut output_format = "text".to_string();
    let mut full = false;
    let mut allow_spec_edit = false;
    let mut strict_jargon = false;
    let mut require_obs_log = false;
    let mut require_seen_red = false;
    let mut require_mutation_witness = false;
    let mut slot_opt: Option<String> = None;
    let mut min_kill_ratio_pct: Option<u8> = None;
    let mut require_clean_env = false;
    let mut clean_env = false;
    let mut allow_env: Vec<String> = Vec::new();
    let mut root_opt: Option<PathBuf> = None;
    let mut git_commits: usize = 200;
    let mut cochange_commits: usize = 200;
    let mut max_uncovered: usize = 20;
    let mut fail_on_blindspots = false;
    let mut fail_on_violations = false;
    let mut witness_fail = false;
    let mut witness_mutate = false;
    let mut observe_all = false;
    let mut observe_stale = false;
    let mut observe_sharded = false;
    let mut in_part = false;
    let mut mut_opts = MutateWitnessOptions::default();
    let mut jobs_opt: Option<usize> = None;
    let mut fail_cmd_opt: Option<String> = None;
    let mut git_base_opt: Option<String> = None;
    let mut target_file_opt: Option<String> = None;
    let mut exec_verify = false;
    let mut pins_override: Option<PathBuf> = None;
    let mut verdict_axioms_out: Option<PathBuf> = None;
    let mut subject_opt: Option<String> = None;
    let mut situation_opt: Option<String> = None;
    let mut rev_opt: Option<String> = None;
    let mut cwd_opt: Option<PathBuf> = None;
    let mut log_opt: Option<PathBuf> = None;
    let mut out_path_opt: Option<PathBuf> = None;
    let mut step_limit: Option<usize> = None;
    let mut accel_mode = AccelMode::Off;
    let mut device_opt: Option<String> = None;
    let mut metrics_file_opt: Option<PathBuf> = None;
    let mut repeat_opt: Option<usize> = None;
    let mut sync_claims = false;
    let mut no_cache = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--use" => {
                i += 1;
                use_filter = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--use requires a value".to_string()))?
                        .clone(),
                );
            }
            "--mode" => {
                i += 1;
                mode = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--mode requires 'adaptive' or 'batch'".to_string()))?
                    .clone();
            }
            "--strategy" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--strategy requires auto|exact|ec2".to_string()))?;
                strategy = match s.as_str() {
                    "auto" => Strategy::Auto,
                    "exact" => Strategy::Exact,
                    "ec2" => Strategy::Ec2,
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown strategy '{other}' (expected auto|exact|ec2)"
                        )))
                    }
                };
            }
            "--pins" => {
                i += 1;
                pins_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--pins requires a path".to_string()))?,
                ));
            }
            "--git-base" => {
                i += 1;
                git_base_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--git-base requires a git revision".to_string()))?
                        .clone(),
                );
            }
            "--slot" => {
                i += 1;
                let s = args.get(i).ok_or_else(|| {
                    CliErr::Error("--slot requires 'without-holes' or 'with-holes'".to_string())
                })?;
                slot_opt = Some(validate_slot_name(s)?);
            }
            "--min-kill-ratio" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--min-kill-ratio requires an integer in 0..=100".to_string())
                })?;
                let pct = v
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| p <= 100)
                    .ok_or_else(|| {
                        CliErr::Error(format!(
                            "invalid --min-kill-ratio '{v}' (expected integer 0..=100)"
                        ))
                    })?;
                min_kill_ratio_pct = Some(pct);
            }
            "--allow-env" => {
                i += 1;
                allow_env.push(
                    args.get(i)
                        .ok_or_else(|| {
                            CliErr::Error("--allow-env requires an environment variable name".to_string())
                        })?
                        .clone(),
                );
            }
            "--diff-base" => {
                i += 1;
                mut_opts.diff_base = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--diff-base requires a git revision".to_string()))?
                        .clone(),
                );
            }
            "--survivor-report" => {
                i += 1;
                mut_opts.survivor_report = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--survivor-report requires a path".to_string()))?,
                ));
            }
            "--root" => {
                i += 1;
                root_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--root requires a directory".to_string()))?,
                ));
            }
            "--git-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--git-commits requires a non-negative integer".to_string())
                })?;
                git_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --git-commits '{v}'")))?;
            }
            "--cochange-commits" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--cochange-commits requires a non-negative integer".to_string())
                })?;
                cochange_commits = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --cochange-commits '{v}'")))?;
            }
            "--max-uncovered" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CliErr::Error("--max-uncovered requires a non-negative integer".to_string())
                })?;
                max_uncovered = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --max-uncovered '{v}'")))?;
            }
            "--file" => {
                i += 1;
                target_file_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--file requires a relative file path".to_string()))?
                        .clone(),
                );
            }
            "--fail-cmd" => {
                i += 1;
                fail_cmd_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--fail-cmd requires a shell command".to_string()))?
                        .clone(),
                );
            }
            "--max-mutants" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--max-mutants requires a positive integer".to_string()))?;
                mut_opts.max_mutants = v
                    .parse::<usize>()
                    .map_err(|_| CliErr::Error(format!("invalid --max-mutants '{v}'")))?;
            }
            "--seed" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--seed requires an unsigned integer".to_string()))?;
                mut_opts.seed = v
                    .parse::<u64>()
                    .map_err(|_| CliErr::Error(format!("invalid --seed '{v}'")))?;
            }
            "--jobs" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--jobs requires a positive integer".to_string()))?;
                let parsed_jobs = v
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| CliErr::Error(format!("invalid --jobs '{v}' (must be >= 1)")))?;
                mut_opts.jobs = parsed_jobs;
                jobs_opt = Some(parsed_jobs);
            }
            "--mutant-timeout" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--mutant-timeout requires seconds (>= 1)".to_string()))?;
                mut_opts.timeout_s = v
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| CliErr::Error(format!("invalid --mutant-timeout '{v}'")))?;
            }
            "--build-cmd" => {
                i += 1;
                mut_opts.build_cmd = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--build-cmd requires a shell command".to_string()))?
                        .clone(),
                );
            }
            "--ops" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--ops requires comma-separated ROR,LCR,AOR,BCR,CBR".to_string()))?;
                let mut ops = Vec::new();
                for part in raw.split(',') {
                    if part.trim().is_empty() {
                        continue;
                    }
                    let op = MutOperator::parse(part).ok_or_else(|| {
                        CliErr::Error(format!(
                            "unknown mutation operator '{}' (expected ROR,LCR,AOR,BCR,CBR)",
                            part.trim()
                        ))
                    })?;
                    ops.push(op);
                }
                if ops.is_empty() {
                    return Err(CliErr::Error("--ops must list at least one operator".to_string()));
                }
                mut_opts.operators = ops;
            }
            "--verdict-axioms" => {
                i += 1;
                verdict_axioms_out = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--verdict-axioms requires a path".to_string()))?,
                ));
            }
            "--subject" => {
                i += 1;
                subject_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--subject requires a subject id".to_string()))?
                        .clone(),
                );
            }
            "--situation" => {
                i += 1;
                situation_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--situation requires a situation id".to_string()))?
                        .clone(),
                );
            }
            "--rev" => {
                i += 1;
                rev_opt = Some(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--rev requires a revision string".to_string()))?
                        .clone(),
                );
            }
            "--cwd" => {
                i += 1;
                cwd_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--cwd requires a directory".to_string()))?,
                ));
            }
            "--log" | "--obs-dir" => {
                i += 1;
                log_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--log/--obs-dir requires a path".to_string()))?,
                ));
            }
            "--format" => {
                i += 1;
                let f = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--format requires text|json|sarif|html".to_string()))?;
                match f.as_str() {
                    "text" | "json" | "sarif" | "html" => {
                        output_format = f.clone();
                        if f == "json" {
                            as_json = true;
                        }
                    }
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown --format '{other}' (expected text|json|sarif|html)"
                        )));
                    }
                }
            }
            "--out" => {
                i += 1;
                out_path_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--out requires a file path".to_string()))?,
                ));
            }
            "--step-limit" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--step-limit requires a non-negative integer".to_string()))?;
                step_limit = Some(
                    v.parse::<usize>()
                        .map_err(|_| CliErr::Error(format!("invalid --step-limit '{v}'")))?,
                );
            }
            "--accel" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--accel requires off|native|<path>".to_string()))?;
                accel_mode = AccelMode::parse(raw).map_err(CliErr::Error)?;
            }
            "--device" => {
                i += 1;
                let d = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--device requires cpu|cuda|rocm|mps|gpu|any".to_string()))?;
                if DeviceTarget::parse(d).is_none() {
                    return Err(CliErr::Error(format!(
                        "unknown --device '{d}' (expected cpu|cuda|rocm|mps|gpu|any)"
                    )));
                }
                device_opt = Some(d.clone());
            }
            "--metrics-file" => {
                i += 1;
                metrics_file_opt = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CliErr::Error("--metrics-file requires a file path".to_string()))?,
                ));
            }
            "--repeat" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| CliErr::Error("--repeat requires a positive integer".to_string()))?;
                repeat_opt = Some(
                    v.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| CliErr::Error(format!("invalid --repeat '{v}' (must be >= 1)")))?,
                );
            }
            "--json" => {
                as_json = true;
                output_format = "json".to_string();
            }
            "--full" => full = true,
            "--allow-spec-edit" => allow_spec_edit = true,
            "--strict-jargon" => strict_jargon = true,
            "--require-obs-log" => require_obs_log = true,
            "--require-seen-red" => require_seen_red = true,
            "--require-mutation-witness" => require_mutation_witness = true,
            "--require-clean-env" => require_clean_env = true,
            "--clean-env" => clean_env = true,
            "--fail-on-blindspots" => fail_on_blindspots = true,
            "--fail-on-violations" => fail_on_violations = true,
            "--witness-fail" => witness_fail = true,
            "--witness-mutate" => witness_mutate = true,
            "--in-place-restore" => mut_opts.in_place_restore = true,
            "--no-arid" => mut_opts.arid_filter = false,
            "--no-compile-gate" => mut_opts.no_compile_gate = true,
            "--all" => observe_all = true,
            "--stale" => observe_stale = true,
            "--sharded" => observe_sharded = true,
            "--in-part" => in_part = true,
            "--exec" => exec_verify = true,
            "--sync-claims" => sync_claims = true,
            "--no-cache" => no_cache = true,
            other => return Err(CliErr::Error(format!("unknown flag '{other}'"))),
        }
        i += 1;
    }

    let (prog, hist, _, raw_px_sources) = praxis::load_from_path_with_sources(px_path)?;

    // For commands that verify practice claims (`check`, `handback`, `axioms`, `explain`), verify pins/git-base/obs_log upfront.
    let build_report = |pin_status: String,
                        git_anchor_bypass: bool,
                        git_base_status: String|
     -> Result<PraxisReport, CliErr> {
        let (obs_log, compacted_epochs, obs_log_status) =
            load_obs_log_if_present(px_path, log_opt.as_deref(), slot_opt.as_deref())?;
        let mut opts = VerifyOptions {
            obs_log,
            compacted_epochs,
            require_obs_log,
            require_seen_red,
            require_mutation_witness,
            require_slot: slot_opt.clone(),
            min_kill_ratio_pct,
            require_clean_env,
            allow_spec_edit,
            git_anchor_bypass,
            pin_status,
            obs_log_status,
            git_base_status,
            raw_px_sources: raw_px_sources.clone(),
            step_limit,
            ..Default::default()
        };
        praxis::praxis::populate_artifacts_from_dir(&prog, base_dir, &mut opts);
        let report = praxis::praxis::verify_praxis_pure(&prog, &hist, &opts);
        if let Some(out_path) = verdict_axioms_out.as_deref() {
            let va_text = format_verdict_axioms(&report.to_verdict_axioms());
            write_verdict_axioms_atomic(out_path, &va_text)?;
        }
        Ok(report)
    };

    match cmd {
        "explain" => {
            let pin_status = if allow_spec_edit {
                "bypassed(--allow-spec-edit)".to_string()
            } else {
                "not_checked".to_string()
            };
            let report = build_report(pin_status, false, "not_checked".to_string())?;
            let vet_root = root_opt.as_deref().unwrap_or(base_dir);
            let scope_files_by_subject = expand_scope_paths_for_program(&prog, vet_root);
            let vet_opt = scan_repo_index(vet_root, !no_cache, jobs_opt)
                .ok()
                .filter(|sc| !sc.files.is_empty())
                .map(|sc| {
                    let repo_sources = sc.file_set();
                    let import_graph = sc.to_vet_import_graph();
                    let (churn, cochange_history) =
                        collect_git_history_metrics(vet_root, git_commits, cochange_commits);
                    let obs_for_vet = load_obs_log_if_present(
                        px_path,
                        log_opt.as_deref(),
                        slot_opt.as_deref(),
                    )
                    .ok()
                    .and_then(|(log, _, _)| log);
                    vet_program_deep_with_graph(
                        &prog,
                        &hist,
                        &repo_sources,
                        &scope_files_by_subject,
                        &churn,
                        obs_for_vet.as_deref(),
                        &import_graph,
                        &cochange_history,
                        &raw_px_sources,
                        step_limit,
                    )
                });
            if let Some(ref v) = vet_opt {
                if v.step_budget_exceeded {
                    return Err(CliErr::Error(
                        "E_STEP_LIMIT_EXCEEDED: explain/vet exceeded --step-limit budget".to_string(),
                    ));
                }
            }
            let book = build_contract_book(
                file,
                &prog,
                &hist,
                &report,
                vet_opt.as_ref(),
                &scope_files_by_subject,
                &raw_px_sources,
            );
            let payload = if output_format == "html" {
                render_contract_book_html(&book)
            } else {
                render_contract_book_text(&book)
            };
            if let Some(out_p) = &out_path_opt {
                if let Some(parent) = out_p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            CliErr::Error(format!(
                                "cannot create output directory '{}': {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                fs::write(out_p, &payload).map_err(|e| {
                    CliErr::Error(format!("cannot write '{}': {e}", out_p.display()))
                })?;
                Ok(format!(
                    "wrote {} ({} bytes)",
                    out_p.display(),
                    payload.len()
                ))
            } else {
                Ok(payload)
            }
        }
        "check" => {
            let pin_status = check_pins_if_present(
                &prog,
                px_path,
                base_dir,
                pins_override.as_deref(),
                allow_spec_edit,
            )?;
            let (git_anchor_bypass, git_base_status) = match git_base_opt.as_deref() {
                Some(rev) => check_git_base_anchor(&prog, px_path, base_dir, rev, allow_spec_edit)?,
                None => (false, "not_checked".to_string()),
            };
            let report = build_report(pin_status, git_anchor_bypass, git_base_status)?;
            if accel_mode != AccelMode::Off {
                for u in &prog.uses {
                    run_accelerated_eval(&accel_mode, &prog, &hist, u).map_err(CliErr::Error)?;
                }
            }
            let has_violation = !report.is_valid();
            let has_strict_jargon = strict_jargon && !report.jargon_leaks.is_empty();
            if output_format == "sarif" {
                let sarif = check_report_to_sarif(file, &report, strict_jargon);
                if has_violation || has_strict_jargon {
                    return Err(CliErr::OutputWithCode {
                        stdout: sarif,
                        code: 1,
                    });
                }
                return Ok(sarif);
            }
            if has_violation {
                let msgs: Vec<String> = report
                    .hard_violations
                    .iter()
                    .map(|v| format!("[{}] line {} ({}): {}", v.code, v.line, v.entity, v.message))
                    .collect();
                return Err(CliErr::Error(format!(
                    "PX 0.5 verification failed ({} violation(s)):\n{}",
                    msgs.len(),
                    msgs.join("\n")
                )));
            }
            if has_strict_jargon {
                let msgs: Vec<String> = report
                    .jargon_leaks
                    .iter()
                    .map(|j| format!("line {} ({}): leaked jargon '{}'", j.line, j.entity, j.term))
                    .collect();
                return Err(CliErr::Error(format!(
                    "strict jargon check failed ({} leak(s)):\n{}",
                    msgs.len(),
                    msgs.join("\n")
                )));
            }
            if as_json {
                return Ok(check_to_json(&prog, &hist, &report));
            }
            if prog.has_practice_layer() {
                let held = report.relations.iter().filter(|r| r.status.is_held()).count();
                Ok(format!(
                    "OK: {} tobes, {}/{} relations held, {} subjects, {} claims, {} open asks, {} axioms, {} jargon warnings, clean={}, kernel_checked={} | {} worlds, {} uses, {} events",
                    report.tobes.len(),
                    held,
                    report.relations.len(),
                    prog.subjects.len(),
                    prog.claims.len(),
                    report.open_asks().len(),
                    report.axioms.len(),
                    report.jargon_leaks.len(),
                    report.clean,
                    report.kernel_checked,
                    prog.worlds.len(),
                    prog.uses.len(),
                    hist.nodes.len()
                ))
            } else {
                Ok(format!(
                    "OK: {} worlds, {} uses, {} events ({} active independent, {} circular-blocked, {} commits)",
                    prog.worlds.len(),
                    prog.uses.len(),
                    hist.nodes.len(),
                    hist.active_evidence.len(),
                    hist.blocked_circular.len(),
                    hist.commits.len()
                ))
            }
        }
        "handback" => {
            let pin_status = check_pins_if_present(
                &prog,
                px_path,
                base_dir,
                pins_override.as_deref(),
                allow_spec_edit,
            )?;
            let (git_anchor_bypass, git_base_status) = match git_base_opt.as_deref() {
                Some(rev) => check_git_base_anchor(&prog, px_path, base_dir, rev, allow_spec_edit)?,
                None => (false, "not_checked".to_string()),
            };
            let report = build_report(pin_status, git_anchor_bypass, git_base_status)?;
            if !report.is_valid() {
                let rendered = render_handback(&prog, &hist, &report, full);
                return Err(CliErr::Error(rendered));
            }
            if strict_jargon && !report.jargon_leaks.is_empty() {
                let msgs: Vec<String> = report
                    .jargon_leaks
                    .iter()
                    .map(|j| format!("line {} ({}): leaked jargon '{}'", j.line, j.entity, j.term))
                    .collect();
                return Err(CliErr::Error(format!(
                    "strict jargon check failed ({} leak(s)):\n{}",
                    msgs.len(),
                    msgs.join("\n")
                )));
            }
            let (rendered, net) = render_handback_verified(&prog, &hist, &report, full);
            if net.incomplete {
                return Err(CliErr::Error(format!(
                    "handback Net verification failed (incomplete=true):\n{}",
                    net.mismatches.join("\n")
                )));
            }
            let payload = if output_format == "html" {
                let obs_for_html = load_obs_log_if_present(
                    px_path,
                    log_opt.as_deref(),
                    slot_opt.as_deref(),
                )
                .ok()
                .and_then(|(log, _, _)| log);
                let (vet_opt, advise_opt) = {
                    let vet_root = root_opt.as_deref().unwrap_or(base_dir);
                    match scan_repo_index(vet_root, !no_cache, jobs_opt) {
                        Ok(sc) => {
                            let repo_sources = sc.file_set();
                            let import_graph = sc.to_vet_import_graph();
                            let file_line_counts: BTreeMap<String, usize> = sc
                                .files
                                .iter()
                                .map(|(k, m)| (k.clone(), m.line_count))
                                .collect();
                            let (churn, cochange_history) = collect_git_history_metrics(
                                vet_root,
                                git_commits,
                                cochange_commits,
                            );
                            let scope_files_by_subject =
                                expand_scope_paths_for_program(&prog, vet_root);
                            let vrep = vet_program_deep_with_graph(
                                &prog,
                                &hist,
                                &repo_sources,
                                &scope_files_by_subject,
                                &churn,
                                obs_for_html.as_deref(),
                                &import_graph,
                                &cochange_history,
                                &raw_px_sources,
                                step_limit,
                            );
                            let scope_files_vec: BTreeMap<String, Vec<String>> =
                                scope_files_by_subject
                                    .iter()
                                    .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
                                    .collect();
                            let arep = advise_architecture_pure(
                                &prog,
                                &report,
                                &vrep,
                                &file_line_counts,
                                &import_graph,
                                &scope_files_vec,
                                &churn,
                                &cochange_history,
                                file,
                            );
                            (Some(vrep), Some(arep))
                        }
                        Err(_) => (None, None),
                    }
                };
                let evidence = HandbackEvidence {
                    vet: vet_opt.as_ref(),
                    obs_log: obs_for_html.as_deref(),
                    advise: advise_opt.as_ref(),
                    spec_path: Some(file),
                };
                render_handback_html_with_evidence(&prog, &hist, &report, &evidence)
            } else if as_json {
                handback_to_json(&report)
            } else {
                rendered
            };
            if let Some(out_p) = &out_path_opt {
                if let Some(parent) = out_p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            CliErr::Error(format!(
                                "cannot create output directory '{}': {e}",
                                parent.display()
                            ))
                        })?;
                    }
                }
                fs::write(out_p, &payload).map_err(|e| {
                    CliErr::Error(format!("cannot write '{}': {e}", out_p.display()))
                })?;
                Ok(format!(
                    "wrote {} ({} bytes)",
                    out_p.display(),
                    payload.len()
                ))
            } else {
                Ok(payload)
            }
        }
        "axioms" => {
            let pin_status = if allow_spec_edit {
                "bypassed(--allow-spec-edit)".to_string()
            } else {
                "not_checked".to_string()
            };
            let (git_anchor_bypass, git_base_status) = match git_base_opt.as_deref() {
                Some(rev) => check_git_base_anchor(&prog, px_path, base_dir, rev, allow_spec_edit)?,
                None => (false, "not_checked".to_string()),
            };
            let report = build_report(pin_status, git_anchor_bypass, git_base_status)?;
            let va = report.to_verdict_axioms();
            if as_json {
                Ok(verdict_axioms_to_json(&va))
            } else {
                Ok(format_verdict_axioms(&va).trim_end().to_string())
            }
        }
        "contract" => {
            let target_file = target_file_opt.as_deref().ok_or_else(|| {
                CliErr::Error("contract requires --file <relative-path>".to_string())
            })?;
            let (obs_log, compacted_epochs, obs_log_status) =
                load_obs_log_if_present(px_path, log_opt.as_deref(), slot_opt.as_deref())?;
            let mut opts = VerifyOptions {
                obs_log,
                compacted_epochs,
                obs_log_status,
                require_slot: slot_opt.clone(),
                raw_px_sources: raw_px_sources.clone(),
                step_limit,
                ..Default::default()
            };
            praxis::praxis::populate_artifacts_from_dir(&prog, base_dir, &mut opts);
            let subject_files: BTreeMap<String, Vec<String>> = opts
                .scope_snapshots
                .iter()
                .map(|(sid, files)| (sid.clone(), files.keys().cloned().collect()))
                .collect();
            let report = praxis::praxis::verify_praxis_pure(&prog, &hist, &opts);
            let contract = contract_for_file(&prog, &report, target_file, &subject_files);
            if as_json {
                Ok(contract_to_json(&contract))
            } else {
                Ok(contract_to_text(&contract))
            }
        }
        "vet" => {
            let vet_root = root_opt.as_deref().unwrap_or(base_dir);
            let scan = scan_repo_index(vet_root, !no_cache, jobs_opt).map_err(CliErr::Error)?;
            let repo_sources = scan.file_set();
            let import_graph = scan.to_vet_import_graph();
            let (churn, cochange_history) =
                collect_git_history_metrics(vet_root, git_commits, cochange_commits);
            let (obs_log, _, _) =
                load_obs_log_if_present(px_path, log_opt.as_deref(), slot_opt.as_deref())?;
            let scope_files_by_subject = expand_scope_paths_for_program(&prog, vet_root);
            let vrep = vet_program_deep_with_graph(
                &prog,
                &hist,
                &repo_sources,
                &scope_files_by_subject,
                &churn,
                obs_log.as_deref(),
                &import_graph,
                &cochange_history,
                &raw_px_sources,
                step_limit,
            );
            let rendered = if output_format == "sarif" {
                vet_report_to_sarif(file, &vrep)
            } else if as_json {
                vet_to_json(&vrep)
            } else {
                vet_to_text(&vrep, max_uncovered)
            };
            if vrep.step_budget_exceeded {
                return Err(CliErr::Error(format!(
                    "E_STEP_LIMIT_EXCEEDED: vet exceeded --step-limit budget\n{rendered}"
                )));
            }
            if fail_on_violations && vrep.has_hard_violations() {
                if output_format == "sarif" {
                    return Err(CliErr::OutputWithCode {
                        stdout: rendered,
                        code: 1,
                    });
                }
                println!("{rendered}");
                return Err(CliErr::Error(format!(
                    "vet gate failed (--fail-on-violations: {} forbid violation(s), {} deception finding(s))",
                    vrep.forbid_violations.len(),
                    vrep.deception_findings.len()
                )));
            }
            if fail_on_blindspots && vrep.has_blindspots() {
                if output_format == "sarif" {
                    return Err(CliErr::OutputWithCode {
                        stdout: rendered,
                        code: 1,
                    });
                }
                println!("{rendered}");
                return Err(CliErr::Error(format!(
                    "vet gate failed (--fail-on-blindspots: {} uncovered source file(s), {} unscoped import(s), {} forbid violation(s), {} empty scope(s))",
                    vrep.uncovered_files.len(),
                    vrep.unscoped_imports.len(),
                    vrep.forbid_violations.len(),
                    vrep.empty_scope_subjects.len()
                )));
            }
            Ok(rendered)
        }
        "pin" => {
            let pins_path = pins_override.unwrap_or_else(|| default_pins_path(px_path));
            let pins = compute_pins(&prog, Some(base_dir));
            write_pins_file(&pins_path, &pins)?;
            Ok(format!(
                "PINNED: {} protected entries written to {}",
                pins.len(),
                pins_path.display()
            ))
        }
        "observe" => {
            check_pins_if_present(
                &prog,
                px_path,
                base_dir,
                pins_override.as_deref(),
                allow_spec_edit,
            )?;
            if witness_fail && witness_mutate {
                return Err(CliErr::Error(
                    "--witness-fail and --witness-mutate are mutually exclusive".to_string(),
                ));
            }
            if observe_all && observe_stale {
                return Err(CliErr::Error(
                    "--all and --stale are mutually exclusive".to_string(),
                ));
            }
            let cwd = cwd_opt.as_deref().unwrap_or(base_dir);
            let log_path = if let Some(explicit) = log_opt {
                if observe_sharded && !explicit.exists() {
                    fs::create_dir_all(&explicit).map_err(|e| {
                        CliErr::Error(format!(
                            "cannot create sharded obs dir '{}': {e}",
                            explicit.display()
                        ))
                    })?;
                }
                explicit
            } else {
                let sharded = default_sharded_obs_dir(px_path, slot_opt.as_deref());
                if observe_sharded || sharded.is_dir() {
                    if !sharded.exists() {
                        fs::create_dir_all(&sharded).map_err(|e| {
                            CliErr::Error(format!(
                                "cannot create sharded obs dir '{}': {e}",
                                sharded.display()
                            ))
                        })?;
                    }
                    sharded
                } else {
                    match slot_opt.as_deref() {
                        Some(slot) => default_slot_log_path(px_path, slot),
                        None => default_log_path(px_path),
                    }
                }
            };
            let run_opts = ObserveRunOptions {
                slot: slot_opt.clone(),
                clean_env,
                allow_env: allow_env.clone(),
                device: device_opt.clone(),
                metrics_file: metrics_file_opt.clone(),
                repeat: repeat_opt,
            };
            mut_opts.slot = slot_opt.clone();
            mut_opts.clean_env = clean_env;
            mut_opts.allow_env = allow_env.clone();

            if observe_stale {
                let summary: StaleBatchSummary = observe_stale_subjects(
                    &prog,
                    rev_opt.as_deref(),
                    base_dir,
                    cwd,
                    &log_path,
                    &run_opts,
                    witness_fail,
                )
                .map_err(|e| match e {
                    RunnerError::Tamper(s) => CliErr::Tamper(s),
                    RunnerError::Error(s) => CliErr::Error(s),
                })?;
                let sync_rep = if sync_claims && !summary.entries.is_empty() {
                    let sids: Vec<String> = summary
                        .entries
                        .iter()
                        .map(|e| e.subject_id.clone())
                        .collect();
                    Some(
                        sync_claims_from_log(px_path, &log_path, &sids).map_err(|e| match e {
                            RunnerError::Tamper(s) => CliErr::Tamper(s),
                            RunnerError::Error(s) => CliErr::Error(s),
                        })?,
                    )
                } else {
                    None
                };
                if as_json {
                    let skipped_j: Vec<String> = summary
                        .skipped_subjects
                        .iter()
                        .map(|s| format!("\"{}\"", escape_str(s)))
                        .collect();
                    let items_j: Vec<String> = summary
                        .entries
                        .iter()
                        .map(|e| {
                            format!(
                                "{{\"subject_id\":\"{}\",\"ok\":{},\"outcome\":{},\"record_hash\":{},\"error\":{}}}",
                                escape_str(&e.subject_id),
                                e.ok,
                                match e.outcome {
                                    Some(o) => format!("\"{}\"", o.as_str()),
                                    None => "null".to_string(),
                                },
                                match &e.record_hash {
                                    Some(h) => format!("\"{}\"", escape_str(h)),
                                    None => "null".to_string(),
                                },
                                match &e.error {
                                    Some(err) => format!("\"{}\"", escape_str(err)),
                                    None => "null".to_string(),
                                }
                            )
                        })
                        .collect();
                    let sync_field = match &sync_rep {
                        Some(sr) => format!(",\"sync_claims\":{}", sr.to_json()),
                        None => String::new(),
                    };
                    let out_json = format!(
                        "{{\"mode\":\"stale\",\"total_executable\":{},\"skipped_fresh\":{},\"skipped_retired\":{},\"observed\":{},\"green\":{},\"red\":{},\"unreadable_or_error\":{},\"skipped_subjects\":[{}],\"entries\":[{}]{}}}",
                        summary.total_executable,
                        summary.skipped_fresh,
                        summary.skipped_retired,
                        summary.observed,
                        summary.green,
                        summary.red,
                        summary.unreadable_or_error,
                        skipped_j.join(","),
                        items_j.join(","),
                        sync_field
                    );
                    if !in_part && (summary.red > 0 || summary.unreadable_or_error > 0) {
                        return Err(CliErr::Error(out_json));
                    }
                    return Ok(out_json);
                }
                let mut lines = vec![format!(
                    "OBSERVE_STALE ({}): total_executable={} skipped_fresh={} skipped_retired={} observed={} green={} red={} unreadable_or_error={} log={}",
                    if in_part { "in-part" } else { "strict" },
                    summary.total_executable,
                    summary.skipped_fresh,
                    summary.skipped_retired,
                    summary.observed,
                    summary.green,
                    summary.red,
                    summary.unreadable_or_error,
                    log_path.display()
                )];
                for s in &summary.skipped_subjects {
                    lines.push(format!("  - {s}: SKIPPED"));
                }
                for e in &summary.entries {
                    let status = match (e.outcome, &e.error) {
                        (Some(o), _) => format!(
                            "{} hash={}..",
                            o.as_str(),
                            e.record_hash
                                .as_deref()
                                .map(|h| &h[..h.len().min(12)])
                                .unwrap_or("")
                        ),
                        (None, Some(err)) => format!("ERROR ({err})"),
                        (None, None) => "ERROR".to_string(),
                    };
                    lines.push(format!("  - {}: {}", e.subject_id, status));
                }
                if let Some(sr) = &sync_rep {
                    lines.push(sr.to_text());
                }
                let out_txt = lines.join("\n");
                if !in_part && (summary.red > 0 || summary.unreadable_or_error > 0) {
                    return Err(CliErr::Error(out_txt));
                }
                return Ok(out_txt);
            }

            if observe_all {
                let summary: InPartSummary = observe_all_in_part_with_options(
                    &prog,
                    rev_opt.as_deref(),
                    base_dir,
                    cwd,
                    &log_path,
                    &run_opts,
                )
                .map_err(|e| match e {
                    RunnerError::Tamper(s) => CliErr::Tamper(s),
                    RunnerError::Error(s) => CliErr::Error(s),
                })?;
                let sync_rep = if sync_claims {
                    let sids: Vec<String> = summary
                        .entries
                        .iter()
                        .map(|e| e.subject_id.clone())
                        .collect();
                    Some(
                        sync_claims_from_log(px_path, &log_path, &sids).map_err(|e| match e {
                            RunnerError::Tamper(s) => CliErr::Tamper(s),
                            RunnerError::Error(s) => CliErr::Error(s),
                        })?,
                    )
                } else {
                    None
                };
                if as_json {
                    let items_j: Vec<String> = summary
                        .entries
                        .iter()
                        .map(|e| {
                            format!(
                                "{{\"subject_id\":\"{}\",\"ok\":{},\"outcome\":{},\"record_hash\":{},\"error\":{}}}",
                                escape_str(&e.subject_id),
                                e.ok,
                                match e.outcome {
                                    Some(o) => format!("\"{}\"", o.as_str()),
                                    None => "null".to_string(),
                                },
                                match &e.record_hash {
                                    Some(h) => format!("\"{}\"", escape_str(h)),
                                    None => "null".to_string(),
                                },
                                match &e.error {
                                    Some(err) => format!("\"{}\"", escape_str(err)),
                                    None => "null".to_string(),
                                }
                            )
                        })
                        .collect();
                    let sync_field = match &sync_rep {
                        Some(sr) => format!(",\"sync_claims\":{}", sr.to_json()),
                        None => String::new(),
                    };
                    let out_json = format!(
                        "{{\"mode\":\"{}\",\"total\":{},\"green\":{},\"red\":{},\"unreadable_or_error\":{},\"entries\":[{}]{}}}",
                        if in_part { "in-part" } else { "all" },
                        summary.total,
                        summary.green,
                        summary.red,
                        summary.unreadable_or_error,
                        items_j.join(","),
                        sync_field
                    );
                    if !in_part && (summary.red > 0 || summary.unreadable_or_error > 0) {
                        return Err(CliErr::Error(out_json));
                    }
                    return Ok(out_json);
                }
                let mut lines = vec![format!(
                    "OBSERVE_ALL ({}): total={} green={} red={} unreadable_or_error={} log={}",
                    if in_part { "in-part" } else { "strict" },
                    summary.total,
                    summary.green,
                    summary.red,
                    summary.unreadable_or_error,
                    log_path.display()
                )];
                for e in &summary.entries {
                    let status = match (e.outcome, &e.error) {
                        (Some(o), _) => format!(
                            "{} hash={}..",
                            o.as_str(),
                            e.record_hash
                                .as_deref()
                                .map(|h| &h[..h.len().min(12)])
                                .unwrap_or("")
                        ),
                        (None, Some(err)) => format!("ERROR ({err})"),
                        (None, None) => "ERROR".to_string(),
                    };
                    lines.push(format!("  - {}: {}", e.subject_id, status));
                }
                if let Some(sr) = &sync_rep {
                    lines.push(sr.to_text());
                }
                let out_txt = lines.join("\n");
                if !in_part && (summary.red > 0 || summary.unreadable_or_error > 0) {
                    return Err(CliErr::Error(out_txt));
                }
                return Ok(out_txt);
            }

            let subj_id = subject_opt.as_deref().ok_or_else(|| {
                CliErr::Error("observe requires --subject <id>, --all, or --stale".to_string())
            })?;

            if witness_mutate {
                let mrep = observe_subject_witness_mutate(
                    &prog,
                    subj_id,
                    situation_opt.as_deref(),
                    rev_opt.as_deref(),
                    base_dir,
                    cwd,
                    &log_path,
                    &mut_opts,
                )
                .map_err(|e| match e {
                    RunnerError::Tamper(s) => CliErr::Tamper(s),
                    RunnerError::Error(s) => CliErr::Error(s),
                })?;
                let sync_rep = if sync_claims {
                    Some(
                        sync_claims_from_log(px_path, &log_path, &[subj_id.to_string()]).map_err(
                            |e| match e {
                                RunnerError::Tamper(s) => CliErr::Tamper(s),
                                RunnerError::Error(s) => CliErr::Error(s),
                            },
                        )?,
                    )
                } else {
                    None
                };
                let mw = mrep.record.mutation_witness.as_ref();
                let kill_ratio_pct = mw.map(compute_kill_ratio_pct).unwrap_or(0);
                if output_format == "sarif" {
                    let locs: Vec<SarifSurvivorLoc> = mrep
                        .survivors
                        .iter()
                        .map(|s| SarifSurvivorLoc {
                            op: s.operator.as_str().to_string(),
                            file: s.rel_path.clone(),
                            line: s.line,
                            col: s.col,
                            original: s.original.clone(),
                            mutated: s.replacement.clone(),
                        })
                        .collect();
                    return Ok(mutation_survivors_to_sarif(&mrep.record.subject_id, &locs));
                }
                if as_json {
                    let mut base_json = record_to_json(&mrep.record);
                    let surv_j: Vec<String> = mrep
                        .survivors
                        .iter()
                        .map(|s| {
                            format!(
                                "{{\"id\":\"{}\",\"operator\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"original\":\"{}\",\"replacement\":\"{}\",\"snippet\":\"{}\"}}",
                                escape_str(&s.id),
                                s.operator.as_str(),
                                escape_str(&s.rel_path),
                                s.line,
                                s.col,
                                escape_str(&s.original),
                                escape_str(&s.replacement),
                                escape_str(&s.source_line)
                            )
                        })
                        .collect();
                    if base_json.ends_with('}') {
                        base_json.pop();
                        let sync_field = match &sync_rep {
                            Some(sr) => format!(",\"sync_claims\":{}", sr.to_json()),
                            None => String::new(),
                        };
                        base_json.push_str(&format!(
                            ",\"kill_ratio_pct\":{},\"survivors\":[{}]{}}}",
                            kill_ratio_pct,
                            surv_j.join(","),
                            sync_field
                        ));
                    }
                    return Ok(base_json);
                }
                let mut lines = vec![format!(
                    "WITNESS_MUTATE seq={} subject={} outcome={} exit_code={} rev={} hash={}.. op={} target={}:{} killed={}/{} kill_ratio={}% survived={} compile_err={} timeout={} log={}",
                    mrep.record.seq,
                    mrep.record.subject_id,
                    mrep.record.outcome.as_str(),
                    mrep.record.exit_code,
                    mrep.record.rev,
                    &mrep.record.record_hash[..12],
                    mw.map(|m| m.operator.as_str()).unwrap_or(""),
                    mw.map(|m| m.target_file.as_str()).unwrap_or(""),
                    mw.map(|m| m.line).unwrap_or(0),
                    mw.map(|m| m.killed).unwrap_or(0),
                    mw.map(|m| m.tested).unwrap_or(0),
                    kill_ratio_pct,
                    mw.map(|m| m.survived).unwrap_or(0),
                    mw.map(|m| m.compile_errors).unwrap_or(0),
                    mw.map(|m| m.timeouts).unwrap_or(0),
                    log_path.display()
                )];
                for s in mrep.survivors.iter().take(20) {
                    lines.push(format!(
                        "  SURVIVED {}:{}:{} [{}] {} -> {} | {}",
                        s.rel_path,
                        s.line,
                        s.col,
                        s.operator.as_str(),
                        s.original,
                        s.replacement,
                        s.source_line
                    ));
                }
                if let Some(sr) = &sync_rep {
                    lines.push(sr.to_text());
                }
                return Ok(lines.join("\n"));
            }

            let rec = if witness_fail {
                observe_subject_witness_fail_with_options(
                    &prog,
                    subj_id,
                    fail_cmd_opt.as_deref(),
                    situation_opt.as_deref(),
                    rev_opt.as_deref(),
                    base_dir,
                    cwd,
                    &log_path,
                    &run_opts,
                )
            } else {
                observe_subject_with_options(
                    &prog,
                    subj_id,
                    situation_opt.as_deref(),
                    rev_opt.as_deref(),
                    base_dir,
                    cwd,
                    &log_path,
                    &run_opts,
                )
            }
            .map_err(|e| match e {
                RunnerError::Tamper(s) => CliErr::Tamper(s),
                RunnerError::Error(s) => CliErr::Error(s),
            })?;
            let sync_rep = if sync_claims {
                Some(
                    sync_claims_from_log(px_path, &log_path, &[subj_id.to_string()]).map_err(
                        |e| match e {
                            RunnerError::Tamper(s) => CliErr::Tamper(s),
                            RunnerError::Error(s) => CliErr::Error(s),
                        },
                    )?,
                )
            } else {
                None
            };
            if as_json {
                let mut j = record_to_json(&rec);
                if let Some(sr) = &sync_rep {
                    if j.ends_with('}') {
                        j.pop();
                        j.push_str(&format!(",\"sync_claims\":{}}}", sr.to_json()));
                    }
                }
                Ok(j)
            } else {
                let tag = if witness_fail {
                    "WITNESS_FAIL"
                } else {
                    "OBSERVED"
                };
                let mut out = format!(
                    "{tag} seq={} subject={} outcome={} exit_code={} rev={} hash={}.. log={}",
                    rec.seq,
                    rec.subject_id,
                    rec.outcome.as_str(),
                    rec.exit_code,
                    rec.rev,
                    &rec.record_hash[..12],
                    log_path.display()
                );
                if let Some(sr) = &sync_rep {
                    out.push('\n');
                    out.push_str(&sr.to_text());
                }
                Ok(out)
            }
        }
        "replay" => {
            let log_path = log_opt.unwrap_or_else(|| {
                let sharded = default_sharded_obs_dir(px_path, slot_opt.as_deref());
                if sharded.is_dir() {
                    sharded
                } else {
                    match slot_opt.as_deref() {
                        Some(slot) => default_slot_log_path(px_path, slot),
                        None => default_log_path(px_path),
                    }
                }
            });
            let cwd = cwd_opt.as_deref().unwrap_or(base_dir);
            let rep = replay_log(&prog, &log_path, base_dir, cwd, exec_verify).map_err(|e| {
                match e {
                    RunnerError::Tamper(s) => CliErr::Tamper(s),
                    RunnerError::Error(s) => CliErr::Error(s),
                }
            })?;
            let mut drift_msgs = Vec::new();
            for item in &rep.items {
                if !item.command_matches_spec {
                    drift_msgs.push(format!(
                        "seq {} ({}): command_sha256 drifted from current .px spec",
                        item.seq, item.subject_id
                    ));
                }
                if !item.artifact_matches_spec {
                    drift_msgs.push(format!(
                        "seq {} ({}): artifact_sha256 drifted from current file on disk",
                        item.seq, item.subject_id
                    ));
                }
                if !item.scope_matches_spec {
                    drift_msgs.push(format!(
                        "seq {} ({}): scope_sha256 drifted from current scoped source files",
                        item.seq, item.subject_id
                    ));
                }
            }
            if !drift_msgs.is_empty() && !allow_spec_edit {
                return Err(CliErr::Tamper(format!(
                    "replay detected spec/artifact/scope drift:\n  - {}",
                    drift_msgs.join("\n  - ")
                )));
            }
            if as_json {
                Ok(replay_to_json(&rep))
            } else {
                let mut lines = vec![format!(
                    "REPLAY OK: {} record(s), hash chain intact",
                    rep.total_records
                )];
                for item in &rep.items {
                    let exec_s = match (item.replayed_outcome, item.outcome_matches) {
                        (Some(o), Some(true)) => format!(" replayed={} (MATCH)", o.as_str()),
                        (Some(o), Some(false)) => format!(" replayed={} (DIFF)", o.as_str()),
                        _ => String::new(),
                    };
                    lines.push(format!(
                        "  #{} subject={} recorded={} cmd_match={} art_match={} scope_match={}{}",
                        item.seq,
                        item.subject_id,
                        item.recorded_outcome.as_str(),
                        item.command_matches_spec,
                        item.artifact_matches_spec,
                        item.scope_matches_spec,
                        exec_s
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        "eval" => {
            let targets: Vec<&praxis::ir::UseSpec> = match &use_filter {
                Some(name) => {
                    let u = prog
                        .use_spec(name)
                        .ok_or_else(|| CliErr::Error(format!("unknown use '{name}'")))?;
                    vec![u]
                }
                None => prog.uses.iter().collect(),
            };
            let mut accel_notes: Vec<String> = Vec::new();
            if accel_mode != AccelMode::Off {
                for u in &targets {
                    if let Some(v) = run_accelerated_eval(&accel_mode, &prog, &hist, u).map_err(CliErr::Error)? {
                        accel_notes.push(format!(
                            "ACCEL_VERIFIED use={} backend={} status={} worlds={}",
                            v.proposal.use_name,
                            v.proposal.backend,
                            v.proposal.status,
                            v.proposal.surviving_worlds.len()
                        ));
                    }
                }
            }
            let results: Vec<UseEval> = if let Some(limit) = step_limit {
                let mut budget = StepBudget::new(limit);
                let mut out = Vec::with_capacity(targets.len());
                for u in targets {
                    out.push(eval_use_budgeted(&prog, &hist, u, &mut budget).map_err(CliErr::Error)?);
                }
                out
            } else if use_filter.is_some() {
                vec![eval_use(&prog, &hist, targets[0])]
            } else {
                eval_all(&prog, &hist)
            };
            if as_json {
                Ok(eval_to_json(&hist, &results))
            } else {
                let mut body = eval_to_text(&hist, &results);
                if !accel_notes.is_empty() {
                    if !body.ends_with('\n') {
                        body.push('\n');
                    }
                    body.push_str(&accel_notes.join("\n"));
                }
                Ok(body)
            }
        }
        "inquire" => {
            let name = use_filter
                .as_deref()
                .ok_or_else(|| CliErr::Error("inquire requires --use <name>".to_string()))?;
            let u = prog
                .use_spec(name)
                .ok_or_else(|| CliErr::Error(format!("unknown use '{name}'")))?;
            let mut accel_note: Option<String> = None;
            if accel_mode == AccelMode::Native {
                let prop = native_parallel_probe_proposal(&prog, &hist, u);
                accel_note = Some(format!(
                    "ACCEL_PROBE_HINT use={} backend={} best_probe={}",
                    prop.use_name,
                    prop.backend,
                    prop.best_probe.as_deref().unwrap_or("none")
                ));
            } else if let AccelMode::External(_) = accel_mode {
                if let Some(v) = run_accelerated_eval(&accel_mode, &prog, &hist, u).map_err(CliErr::Error)? {
                    accel_note = Some(format!(
                        "ACCEL_VERIFIED use={} backend={} status={} worlds={}",
                        v.proposal.use_name,
                        v.proposal.backend,
                        v.proposal.status,
                        v.proposal.surviving_worlds.len()
                    ));
                }
            }
            match mode.as_str() {
                "adaptive" => {
                    let plan = if let Some(limit) = step_limit {
                        let mut budget = StepBudget::new(limit);
                        inquire_adaptive_budgeted(&prog, &hist, u, strategy, &mut budget)?
                    } else {
                        inquire_adaptive(&prog, &hist, u, strategy)?
                    };
                    if as_json {
                        Ok(adaptive_to_json(&plan))
                    } else {
                        let mut body = adaptive_to_text(&plan);
                        if let Some(note) = accel_note {
                            if !body.ends_with('\n') {
                                body.push('\n');
                            }
                            body.push_str(&note);
                        }
                        Ok(body)
                    }
                }
                "batch" => {
                    let plan = inquire_batch(&prog, &hist, u)?;
                    if as_json {
                        Ok(batch_to_json(&plan))
                    } else {
                        let mut body = batch_to_text(&plan);
                        if let Some(note) = accel_note {
                            if !body.ends_with('\n') {
                                body.push('\n');
                            }
                            body.push_str(&note);
                        }
                        Ok(body)
                    }
                }
                other => Err(CliErr::Error(format!(
                    "unknown mode '{other}' (expected adaptive|batch)"
                ))),
            }
        }
        "sensitivity" => {
            let targets: Vec<&praxis::ir::UseSpec> = match &use_filter {
                Some(name) => vec![prog
                    .use_spec(name)
                    .ok_or_else(|| CliErr::Error(format!("unknown use '{name}'")))?],
                None => prog.uses.iter().collect(),
            };
            let pairs: Vec<(String, Vec<praxis::eval::SensitivityEntry>)> = targets
                .into_iter()
                .map(|u| (u.name.clone(), sensitivity(&prog, &hist, u)))
                .collect();
            if as_json {
                Ok(sensitivity_to_json(&pairs))
            } else {
                Ok(sensitivity_to_text(&pairs))
            }
        }
        "trace" => {
            if as_json {
                Ok(trace_to_json(&hist))
            } else {
                Ok(trace_to_text(&hist))
            }
        }
        other => Err(CliErr::Error(format!(
            "unknown subcommand '{other}'\n\n{}",
            usage_text()
        ))),
    }
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", escape_str(s))
}

fn kv_text(kvs: &[(String, Value)]) -> String {
    kvs.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn kv_json(kvs: &[(String, Value)]) -> String {
    let body: Vec<String> = kvs
        .iter()
        .map(|(k, v)| format!("{}:{}", jstr(k), jstr(&v.to_string())))
        .collect();
    format!("{{{}}}", body.join(","))
}

fn list_json(items: &[String]) -> String {
    format!("[{}]", items.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","))
}

fn eval_to_text(hist: &ResolvedHistory, results: &[UseEval]) -> String {
    let mut lines = Vec::new();
    if !hist.blocked_circular.is_empty() {
        lines.push("blocked_circular:".to_string());
        for b in &hist.blocked_circular {
            let assump: Vec<&str> = b.transitive_assumptions.iter().map(|s| s.as_str()).collect();
            lines.push(format!(
                "  - {} ({}={}) blocked: depends on candidate assumption [{}]",
                b.id,
                b.attr.as_deref().unwrap_or("?"),
                b.value.as_ref().map(|v| v.to_string()).unwrap_or_default(),
                assump.join(", ")
            ));
        }
    }
    for r in results {
        match &r.status {
            EvalStatus::Unsupported { missing } => {
                lines.push(format!(
                    "{}: UNSUPPORTED missing=[{}]",
                    r.use_name,
                    missing.join(", ")
                ));
            }
            EvalStatus::Conflict(c) => {
                let mus_str: Vec<String> = c
                    .muses
                    .iter()
                    .map(|m| format!("{{{}}}", m.join(", ")))
                    .collect();
                let robust = match &c.robust_value {
                    Some(v) => format!(" robust_under_mcs=({})", kv_text(v)),
                    None => String::new(),
                };
                lines.push(format!(
                    "{}: CONFLICT mus=[{}]{}",
                    r.use_name,
                    mus_str.join(", "),
                    robust
                ));
            }
            EvalStatus::Ready {
                value,
                surviving_worlds,
                ..
            } => {
                lines.push(format!(
                    "{}: READY value=({}) worlds=[{}]",
                    r.use_name,
                    kv_text(value),
                    surviving_worlds.join(", ")
                ));
            }
            EvalStatus::Breakdown {
                classes,
                witness_pair,
                ..
            } => {
                let cls: Vec<String> = classes
                    .iter()
                    .map(|c| format!("({}) <- [{}]", kv_text(&c.ask_values), c.world_ids.join(",")))
                    .collect();
                lines.push(format!(
                    "{}: BREAKDOWN witness=({}, {}) classes=[{}]",
                    r.use_name,
                    witness_pair.0,
                    witness_pair.1,
                    cls.join(" | ")
                ));
            }
        }
        match &r.commit_status {
            CommitStatus::None => {}
            CommitStatus::Current { commit_id, actor } => {
                lines.push(format!("  commit: CURRENT ({commit_id} by {actor})"));
            }
            CommitStatus::Stale {
                commit_id,
                actor,
                reason,
            } => {
                lines.push(format!("  commit: STALE ({commit_id} by {actor}: {reason})"));
            }
        }
    }
    lines.join("\n")
}

fn eval_to_json(hist: &ResolvedHistory, results: &[UseEval]) -> String {
    let blocked: Vec<String> = hist
        .blocked_circular
        .iter()
        .map(|b| {
            let assump: Vec<String> = b.transitive_assumptions.iter().cloned().collect();
            format!(
                "{{\"id\":{},\"hash\":{},\"assumptions\":{}}}",
                jstr(&b.id),
                jstr(&b.hash),
                list_json(&assump)
            )
        })
        .collect();
    let uses: Vec<String> = results
        .iter()
        .map(|r| {
            let status_json = match &r.status {
                EvalStatus::Unsupported { missing } => {
                    format!("\"status\":\"UNSUPPORTED\",\"missing\":{}", list_json(missing))
                }
                EvalStatus::Conflict(c) => {
                    let muses: Vec<String> = c.muses.iter().map(|m| list_json(m)).collect();
                    let mcses: Vec<String> = c.mcses.iter().map(|m| list_json(m)).collect();
                    let robust = match &c.robust_value {
                        Some(v) => kv_json(v),
                        None => "null".to_string(),
                    };
                    format!(
                        "\"status\":\"CONFLICT\",\"muses\":[{}],\"mcses\":[{}],\"truncated\":{},\"robust_value\":{}",
                        muses.join(","),
                        mcses.join(","),
                        c.mus_truncated,
                        robust
                    )
                }
                EvalStatus::Ready {
                    value,
                    surviving_worlds,
                    supporting_evidence,
                } => format!(
                    "\"status\":\"READY\",\"value\":{},\"surviving_worlds\":{},\"supporting_evidence\":{}",
                    kv_json(value),
                    list_json(surviving_worlds),
                    list_json(supporting_evidence)
                ),
                EvalStatus::Breakdown {
                    classes,
                    witness_pair,
                    surviving_worlds,
                } => {
                    let cls: Vec<String> = classes
                        .iter()
                        .map(|c| {
                            format!(
                                "{{\"ask\":{},\"worlds\":{},\"weight\":{}}}",
                                kv_json(&c.ask_values),
                                list_json(&c.world_ids),
                                c.total_weight
                            )
                        })
                        .collect();
                    format!(
                        "\"status\":\"BREAKDOWN\",\"witness_pair\":[{},{}],\"surviving_worlds\":{},\"classes\":[{}]",
                        jstr(&witness_pair.0),
                        jstr(&witness_pair.1),
                        list_json(surviving_worlds),
                        cls.join(",")
                    )
                }
            };
            let commit_json = match &r.commit_status {
                CommitStatus::None => "\"commit\":null".to_string(),
                CommitStatus::Current { commit_id, actor } => format!(
                    "\"commit\":{{\"state\":\"CURRENT\",\"id\":{},\"actor\":{}}}",
                    jstr(commit_id),
                    jstr(actor)
                ),
                CommitStatus::Stale {
                    commit_id,
                    actor,
                    reason,
                } => format!(
                    "\"commit\":{{\"state\":\"STALE\",\"id\":{},\"actor\":{},\"reason\":{}}}",
                    jstr(commit_id),
                    jstr(actor),
                    jstr(reason)
                ),
            };
            format!("{{\"use\":{},{status_json},{commit_json}}}", jstr(&r.use_name))
        })
        .collect();
    format!(
        "{{\"evidence_fingerprint\":{},\"blocked_circular\":[{}],\"uses\":[{}]}}",
        jstr(&hist.current_evidence_fingerprint),
        blocked.join(","),
        uses.join(",")
    )
}

fn adaptive_to_text(plan: &praxis::inquire::AdaptivePlan) -> String {
    let mut lines = vec![format!(
        "inquire {} [adaptive/{}] worst_cost={:.3} expected_cost={:.3} indistinguishable={}",
        plan.use_name,
        plan.strategy_used,
        plan.worst_cost,
        plan.expected_cost,
        plan.has_indistinguishable_leaf
    )];
    render_node(&plan.root, 1, &mut lines);
    lines.join("\n")
}

fn render_node(node: &PlanNode, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match node {
        PlanNode::Resolved { value, worlds } => {
            out.push(format!(
                "{indent}READY ({}) <- [{}]",
                kv_text(value),
                worlds.join(", ")
            ));
        }
        PlanNode::Indistinguishable { worlds, classes } => {
            let cls: Vec<String> = classes
                .iter()
                .map(|c| format!("({})", kv_text(&c.ask_values)))
                .collect();
            out.push(format!(
                "{indent}INDISTINGUISHABLE worlds=[{}] residual=[{}]",
                worlds.join(", "),
                cls.join(" | ")
            ));
        }
        PlanNode::Ask {
            probe,
            cost,
            branches,
            ..
        } => {
            out.push(format!("{indent}ASK {probe} (cost={cost})"));
            for (val, child) in branches {
                out.push(format!("{indent}  if {probe}={val}:"));
                render_node(child, depth + 2, out);
            }
        }
    }
}

fn node_to_json(node: &PlanNode) -> String {
    match node {
        PlanNode::Resolved { value, worlds } => format!(
            "{{\"kind\":\"READY\",\"value\":{},\"worlds\":{}}}",
            kv_json(value),
            list_json(worlds)
        ),
        PlanNode::Indistinguishable { worlds, classes } => {
            let cls: Vec<String> = classes
                .iter()
                .map(|c| {
                    format!(
                        "{{\"ask\":{},\"worlds\":{}}}",
                        kv_json(&c.ask_values),
                        list_json(&c.world_ids)
                    )
                })
                .collect();
            format!(
                "{{\"kind\":\"INDISTINGUISHABLE\",\"worlds\":{},\"classes\":[{}]}}",
                list_json(worlds),
                cls.join(",")
            )
        }
        PlanNode::Ask {
            probe,
            cost,
            worst_cost,
            expected_cost,
            branches,
        } => {
            let br: Vec<String> = branches
                .iter()
                .map(|(v, c)| format!("{}:{}", jstr(&v.to_string()), node_to_json(c)))
                .collect();
            format!(
                "{{\"kind\":\"ASK\",\"probe\":{},\"cost\":{cost},\"worst_cost\":{worst_cost},\"expected_cost\":{expected_cost},\"branches\":{{{}}}}}",
                jstr(probe),
                br.join(",")
            )
        }
    }
}

fn adaptive_to_json(plan: &praxis::inquire::AdaptivePlan) -> String {
    format!(
        "{{\"use\":{},\"mode\":\"adaptive\",\"strategy\":{},\"worst_cost\":{},\"expected_cost\":{},\"has_indistinguishable_leaf\":{},\"tree\":{}}}",
        jstr(&plan.use_name),
        jstr(&plan.strategy_used),
        plan.worst_cost,
        plan.expected_cost,
        plan.has_indistinguishable_leaf,
        node_to_json(&plan.root)
    )
}

fn batch_to_text(plan: &praxis::inquire::BatchPlan) -> String {
    let mut lines = vec![format!(
        "inquire {} [batch] optimal={} probes=[{}] total_cost={:.3} indistinguishable_pairs={}",
        plan.use_name,
        plan.optimal,
        plan.probes.join(", "),
        plan.total_cost,
        plan.indistinguishable_pairs.len()
    )];
    for row in &plan.table {
        let lhs = if row.probe_values.is_empty() {
            "(no probes)".to_string()
        } else {
            kv_text(&row.probe_values)
        };
        let rhs = match &row.outcome {
            BatchOutcome::Ready { value, worlds } => {
                format!("READY ({}) <- [{}]", kv_text(value), worlds.join(", "))
            }
            BatchOutcome::Indistinguishable { worlds, classes } => {
                let cls: Vec<String> = classes
                    .iter()
                    .map(|c| format!("({})", kv_text(&c.ask_values)))
                    .collect();
                format!(
                    "INDISTINGUISHABLE worlds=[{}] residual=[{}]",
                    worlds.join(", "),
                    cls.join(" | ")
                )
            }
        };
        lines.push(format!("  {lhs} => {rhs}"));
    }
    lines.join("\n")
}

fn batch_to_json(plan: &praxis::inquire::BatchPlan) -> String {
    let indist: Vec<String> = plan
        .indistinguishable_pairs
        .iter()
        .map(|(a, b)| format!("[{},{}]", jstr(a), jstr(b)))
        .collect();
    let rows: Vec<String> = plan
        .table
        .iter()
        .map(|r| {
            let outcome = match &r.outcome {
                BatchOutcome::Ready { value, worlds } => format!(
                    "{{\"kind\":\"READY\",\"value\":{},\"worlds\":{}}}",
                    kv_json(value),
                    list_json(worlds)
                ),
                BatchOutcome::Indistinguishable { worlds, classes } => {
                    let cls: Vec<String> = classes
                        .iter()
                        .map(|c| {
                            format!(
                                "{{\"ask\":{},\"worlds\":{}}}",
                                kv_json(&c.ask_values),
                                list_json(&c.world_ids)
                            )
                        })
                        .collect();
                    format!(
                        "{{\"kind\":\"INDISTINGUISHABLE\",\"worlds\":{},\"classes\":[{}]}}",
                        list_json(worlds),
                        cls.join(",")
                    )
                }
            };
            format!(
                "{{\"probe_values\":{},\"outcome\":{outcome}}}",
                kv_json(&r.probe_values)
            )
        })
        .collect();
    format!(
        "{{\"use\":{},\"mode\":\"batch\",\"optimal\":{},\"probes\":{},\"total_cost\":{},\"indistinguishable_pairs\":[{}],\"table\":[{}]}}",
        jstr(&plan.use_name),
        plan.optimal,
        list_json(&plan.probes),
        plan.total_cost,
        indist.join(","),
        rows.join(",")
    )
}

fn sensitivity_to_text(pairs: &[(String, Vec<praxis::eval::SensitivityEntry>)]) -> String {
    let mut lines = Vec::new();
    for (u, entries) in pairs {
        if entries.is_empty() {
            lines.push(format!("{u}: no single-premise withdrawal breaks READY"));
        } else {
            lines.push(format!("{u}: load-bearing premises ({}):", entries.len()));
            for e in entries {
                lines.push(format!(
                    "  - drop {} ({}={}) admits [{}]",
                    e.evidence_id,
                    e.attr,
                    e.value,
                    e.newly_admitted_worlds.join(", ")
                ));
            }
        }
    }
    lines.join("\n")
}

fn sensitivity_to_json(pairs: &[(String, Vec<praxis::eval::SensitivityEntry>)]) -> String {
    let body: Vec<String> = pairs
        .iter()
        .map(|(u, entries)| {
            let es: Vec<String> = entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"evidence_id\":{},\"attr\":{},\"value\":{},\"newly_admitted_worlds\":{}}}",
                        jstr(&e.evidence_id),
                        jstr(&e.attr),
                        jstr(&e.value.to_string()),
                        list_json(&e.newly_admitted_worlds)
                    )
                })
                .collect();
            format!("{{\"use\":{},\"load_bearing\":[{}]}}", jstr(u), es.join(","))
        })
        .collect();
    format!("[{}]", body.join(","))
}

fn trace_to_text(hist: &ResolvedHistory) -> String {
    let mut lines = vec![format!(
        "evidence_fingerprint: {}",
        hist.current_evidence_fingerprint
    )];
    for n in &hist.nodes {
        let status = match &n.status {
            NodeStatus::ActiveIndependent => "ACTIVE".to_string(),
            NodeStatus::BlockedCircular { assumptions } => {
                let a: Vec<&str> = assumptions.iter().map(|s| s.as_str()).collect();
                format!("BLOCKED_CIRCULAR(assuming=[{}])", a.join(","))
            }
            NodeStatus::Retracted { by } => format!("RETRACTED(by={by})"),
            NodeStatus::InvalidatedByAncestor {
                retracted_ancestors,
            } => {
                format!(
                    "INVALIDATED_BY_ANCESTOR([{}])",
                    retracted_ancestors.join(",")
                )
            }
            NodeStatus::RetractRecord { target } => format!("RETRACT_RECORD(target={target})"),
            NodeStatus::CommitActive { actor, use_name } => {
                format!("COMMIT_ACTIVE(by={actor}, on={use_name})")
            }
            NodeStatus::CommitRetracted {
                actor,
                use_name,
                by,
            } => {
                format!("COMMIT_RETRACTED(by={actor}, on={use_name}, retracted_by={by})")
            }
        };
        let payload = match (&n.attr, &n.value) {
            (Some(a), Some(v)) => format!(" {a}={v}"),
            _ => String::new(),
        };
        lines.push(format!(
            "#{} {} [{}] sha256:{} parents=[{}]{} -> {}",
            n.seq,
            n.id,
            n.kind_label,
            &n.hash[..12],
            n.parents.join(","),
            payload,
            status
        ));
    }
    lines.join("\n")
}

fn trace_to_json(hist: &ResolvedHistory) -> String {
    let nodes: Vec<String> = hist
        .nodes
        .iter()
        .map(|n| {
            let assump: Vec<String> = n.transitive_assumptions.iter().cloned().collect();
            format!(
                "{{\"seq\":{},\"id\":{},\"kind\":{},\"hash\":{},\"parents\":{},\"assumptions\":{},\"status\":{}}}",
                n.seq,
                jstr(&n.id),
                jstr(&n.kind_label),
                jstr(&n.hash),
                list_json(&n.parents),
                list_json(&assump),
                jstr(&format!("{:?}", n.status))
            )
        })
        .collect();
    format!(
        "{{\"evidence_fingerprint\":{},\"nodes\":[{}]}}",
        jstr(&hist.current_evidence_fingerprint),
        nodes.join(",")
    )
}

fn relation_status_label(st: &RelationStatus) -> &'static str {
    match st {
        RelationStatus::Held { .. } => "HELD",
        RelationStatus::Broken { .. } => "BROKEN",
        RelationStatus::Violated { .. } => "VIOLATED",
        RelationStatus::Conflict { .. } => "CONFLICT",
        RelationStatus::Blocked { .. } => "BLOCKED",
        RelationStatus::NeedsReread { .. } => "NEEDS_REREAD",
        RelationStatus::VagueUndecided { .. } => "VAGUE_UNDECIDED",
        RelationStatus::SorryOrHole { .. } => "SORRY_OR_HOLE",
        RelationStatus::Retired => "RETIRED",
        RelationStatus::Unheld => "UNHELD",
    }
}

fn check_to_json(
    prog: &praxis::ir::Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
) -> String {
    let held = report.relations.iter().filter(|r| r.status.is_held()).count();
    format!(
        "{{\"ok\":true,\"kernel_checked\":{},\"clean\":{},\"trusted_admissions\":{},\"tobes\":{},\"relations_total\":{},\"relations_held\":{},\"subjects\":{},\"claims\":{},\"open_asks\":{},\"axioms\":{},\"numbered_assumptions\":{},\"jargon_leaks\":{},\"worlds\":{},\"uses\":{},\"events\":{},\"active_evidence\":{},\"blocked_circular\":{}}}",
        report.kernel_checked,
        report.clean,
        report.trusted_admissions.len(),
        report.tobes.len(),
        report.relations.len(),
        held,
        prog.subjects.len(),
        prog.claims.len(),
        report.open_asks().len(),
        report.axioms.len(),
        report.numbered_assumptions.len(),
        report.jargon_leaks.len(),
        prog.worlds.len(),
        prog.uses.len(),
        hist.nodes.len(),
        hist.active_evidence.len(),
        hist.blocked_circular.len()
    )
}

fn handback_to_json(report: &PraxisReport) -> String {
    let rels: Vec<String> = report
        .relations
        .iter()
        .map(|r| {
            let modality = match &r.status {
                RelationStatus::Held {
                    strongest_modality, ..
                } => jstr(strongest_modality.as_str()),
                _ => "null".to_string(),
            };
            format!(
                "{{\"id\":{},\"under\":{},\"statement\":{},\"status\":{},\"honest_tier\":{},\"determinacy\":{},\"log_verified\":{},\"strongest_modality\":{},\"verifier_proposed\":{},\"broke_count\":{}}}",
                jstr(&r.relation.id),
                jstr(&r.relation.under),
                jstr(&r.relation.statement),
                jstr(relation_status_label(&r.status)),
                jstr(r.honest_tier.as_str()),
                jstr(r.relation.determinacy.as_str()),
                r.log_verified,
                modality,
                r.verifier_proposed,
                r.broke_history.len()
            )
        })
        .collect();
    let asks: Vec<String> = report
        .open_asks()
        .into_iter()
        .map(|a| {
            format!(
                "{{\"id\":{},\"question\":{},\"options\":{},\"why\":{}}}",
                jstr(&a.id),
                jstr(&a.question),
                a.options
                    .as_deref()
                    .map(jstr)
                    .unwrap_or_else(|| "null".to_string()),
                a.why
                    .as_deref()
                    .map(jstr)
                    .unwrap_or_else(|| "null".to_string())
            )
        })
        .collect();
    format!(
        "{{\"kernel_checked\":{},\"clean\":{},\"relations\":[{}],\"open_asks\":[{}],\"axioms_count\":{},\"trusted_admissions_count\":{},\"jargon_leaks_count\":{}}}",
        report.kernel_checked,
        report.clean,
        rels.join(","),
        asks.join(","),
        report.axioms.len(),
        report.trusted_admissions.len(),
        report.jargon_leaks.len()
    )
}

fn replay_to_json(rep: &praxis::runner::ReplayReport) -> String {
    let items: Vec<String> = rep
        .items
        .iter()
        .map(|it| {
            format!(
                "{{\"seq\":{},\"subject_id\":{},\"recorded_outcome\":{},\"replayed_outcome\":{},\"command_matches_spec\":{},\"artifact_matches_spec\":{},\"scope_matches_spec\":{},\"outcome_matches\":{}}}",
                it.seq,
                jstr(&it.subject_id),
                jstr(it.recorded_outcome.as_str()),
                it.replayed_outcome
                    .map(|o| jstr(o.as_str()))
                    .unwrap_or_else(|| "null".to_string()),
                it.command_matches_spec,
                it.artifact_matches_spec,
                it.scope_matches_spec,
                it.outcome_matches
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "null".to_string())
            )
        })
        .collect();
    format!(
        "{{\"total_records\":{},\"chain_intact\":{},\"items\":[{}]}}",
        rep.total_records,
        rep.chain_intact,
        items.join(",")
    )
}

fn run_scale(args: &[String]) -> Result<String, CliErr> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "weigh" => {
            let pxs_file = args
                .get(2)
                .ok_or_else(|| CliErr::Error("usage: praxis scale weigh <file.pxs> [--pins <file.pins>] [--json]".to_string()))?;
            let pxs_path = Path::new(pxs_file);
            let mut pins_override: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--pins" => {
                        i += 1;
                        pins_override = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| CliErr::Error("--pins requires a path".to_string()))?,
                        ));
                    }
                    "--json" => as_json = true,
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown flag '{other}' for 'praxis scale weigh'"
                        )));
                    }
                }
                i += 1;
            }
            let raw = fs::read_to_string(pxs_path)
                .map_err(|e| CliErr::Error(format!("cannot read '{}': {e}", pxs_path.display())))?;
            let doc = praxis::scale::parse_scale_document(&raw)?;
            let pins_path = pins_override.unwrap_or_else(|| default_pins_path(pxs_path));
            let locked_pins = if pins_path.exists() {
                Some(read_pins_file(&pins_path).map_err(CliErr::Tamper)?)
            } else {
                None
            };
            let report = praxis::scale::weigh_scale_document(&doc, locked_pins.as_ref());
            let rendered = if as_json {
                praxis::scale::scale_report_to_json(&report)
            } else {
                praxis::scale::format_scale_report_text(&report)
            };
            if report.tamper_detected {
                return Err(CliErr::OutputWithCode {
                    stdout: rendered,
                    code: EXIT_SPEC_TAMPER,
                });
            }
            if !report.kernel_checked {
                return Err(CliErr::OutputWithCode {
                    stdout: rendered,
                    code: 1,
                });
            }
            Ok(rendered)
        }
        "pin" => {
            let pxs_file = args
                .get(2)
                .ok_or_else(|| CliErr::Error("usage: praxis scale pin <file.pxs> [--pins <file.pins>]".to_string()))?;
            let pxs_path = Path::new(pxs_file);
            let mut pins_override: Option<PathBuf> = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--pins" => {
                        i += 1;
                        pins_override = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| CliErr::Error("--pins requires a path".to_string()))?,
                        ));
                    }
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown flag '{other}' for 'praxis scale pin'"
                        )));
                    }
                }
                i += 1;
            }
            let raw = fs::read_to_string(pxs_path)
                .map_err(|e| CliErr::Error(format!("cannot read '{}': {e}", pxs_path.display())))?;
            let doc = praxis::scale::parse_scale_document(&raw)?;
            let pins = praxis::scale::compute_scale_pins_pure(&doc);
            let pins_path = pins_override.unwrap_or_else(|| default_pins_path(pxs_path));
            write_pins_file(&pins_path, &pins)?;
            Ok(format!(
                "Pinned {} scale proposition(s) to {}",
                pins.len(),
                pins_path.display()
            ))
        }
        "unfold" => {
            let px_file = args
                .get(2)
                .ok_or_else(|| CliErr::Error("usage: praxis scale unfold <file.px> [--use <name>] [--json]".to_string()))?;
            let px_path = Path::new(px_file);
            let mut use_filter: Option<String> = None;
            let mut as_json = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--use" => {
                        i += 1;
                        use_filter = Some(
                            args.get(i)
                                .ok_or_else(|| CliErr::Error("--use requires a use name".to_string()))?
                                .clone(),
                        );
                    }
                    "--json" => as_json = true,
                    other => {
                        return Err(CliErr::Error(format!(
                            "unknown flag '{other}' for 'praxis scale unfold'"
                        )));
                    }
                }
                i += 1;
            }
            let (prog, hist, _) = praxis::load_from_path(px_path)?;
            let mut entries = Vec::new();
            for u in &prog.uses {
                if let Some(ref filter) = use_filter {
                    if u.name != *filter {
                        continue;
                    }
                }
                entries.extend(praxis::scale::unfold_use_into_scale_entries(&prog, &hist, u));
            }
            let doc = praxis::scale::ScaleDocument { entries };
            let report = praxis::scale::weigh_scale_document(&doc, None);
            if as_json {
                Ok(praxis::scale::scale_report_to_json(&report))
            } else {
                Ok(praxis::scale::format_scale_report_text(&report))
            }
        }
        _ => Err(CliErr::Error(
            "usage: praxis scale <weigh <file.pxs> [--pins <file.pins>] [--json] | pin <file.pxs> [--pins <file.pins>] | unfold <file.px> [--use <name>] [--json]>".to_string(),
        )),
    }
}

