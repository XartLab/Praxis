//! Module 8 (`runner`): Thin Declarative Observation, Automated Mutation Witnessing & Replay Bridge.
//!
//! Uses `praxis_kernel::obs` for cryptographic SHA-256 hash chaining, `praxis_tools::mutate`
//! for pure deterministic 5-operator mutant generation, and performs AnTT-style:
//! - `write_temp -> read_back(parse_and_verify_obs_jsonl) -> atomic rename` on every log mutation
//! - Share-nothing isolated per-worker worktree copies + `BTreeMap` deterministic reduction (`--jobs N`)
//! - Strict 5-state anti-inflation classification (`Killed`, `Survived`, `CompileError`, `Timeout`, `Unreadable`)
//! - Non-avalanche `--all --in-part` batch observation

pub use praxis_kernel::obs::{
    compute_kill_ratio_pct, compute_record_hash, compute_scope_sha256, detect_oom_in_output,
    detect_zero_tests_output, epoch_checkpoint_to_json, parse_and_verify_obs_jsonl,
    parse_and_verify_obs_jsonl_with_meta, parse_and_verify_obs_shard_jsonl,
    parse_and_verify_obs_shards, parse_record_json, record_to_json, EpochCheckpointMeta,
    HardwareMetrics, MutationWitnessMeta, ObsChainError, ObservationRecord, GENESIS_HASH,
};

use crate::anchor::compute_anchored_scope_sha256;
use crate::history::sha256_hex;
use crate::ir::{
    escape_str, ContractStatus, ContractTier, DeviceTarget, Outcome, Program, Subject, SubjectKind,
};
use crate::mutate::{
    generate_mutants_pure, parse_unified_diff_changed_lines, AridStats, MutOperator,
    MutantCandidate, MutantOutcome, MutateConfig,
};
use crate::praxis::{expand_subject_scope_and_anchors, lean_source_contains_sorry};
use crate::sync::{sync_claim_observations_in_source, verify_sync_pin_invariance, SyncClaimUpdate};
use crate::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerError {
    /// Hash-chain or spec tamper detected during replay (maps to CLI exit code 3).
    Tamper(String),
    /// Standard operational or validation error (maps to CLI exit code 1).
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayItem {
    pub seq: usize,
    pub subject_id: String,
    pub recorded_outcome: Outcome,
    pub replayed_outcome: Option<Outcome>,
    pub command_matches_spec: bool,
    pub artifact_matches_spec: bool,
    pub scope_matches_spec: bool,
    pub outcome_matches: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub total_records: usize,
    pub chain_intact: bool,
    pub items: Vec<ReplayItem>,
}

/// Execution hygiene, dual-slot & Layer 1 hardware/numerical telemetry options for `praxis observe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObserveRunOptions {
    /// Optional AnTT-style slot stamp (`"without-holes"` or `"with-holes"`).
    pub slot: Option<String>,
    /// Strip ambient host environment variables (`Command::env_clear()` + minimal deterministic baseline).
    pub clean_env: bool,
    /// Additional host environment variables explicitly forwarded under `--clean-env`.
    pub allow_env: Vec<String>,
    /// Optional requested hardware device target (`--device cpu|cuda|rocm|mps|gpu`).
    pub device: Option<String>,
    /// Optional JSON metrics file emitted by the observed workload (`--metrics-file <path>`).
    pub metrics_file: Option<PathBuf>,
    /// Optional repeat run count for multi-run determinism checking (`--repeat <N>`).
    pub repeat: Option<usize>,
}

impl ObserveRunOptions {
    pub fn env_mode_string(&self) -> String {
        format_env_mode(self.clean_env, &self.allow_env)
    }
}

pub fn format_env_mode(clean_env: bool, allow_env: &[String]) -> String {
    if !clean_env {
        return String::new();
    }
    let mut allowed: Vec<String> = allow_env
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    allowed.sort();
    allowed.dedup();
    if allowed.is_empty() {
        "clean".to_string()
    } else {
        format!("clean:{}", allowed.join(","))
    }
}

/// Configuration for automated clean-compiling source-mutation witnessing (`--witness-mutate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutateWitnessOptions {
    pub max_mutants: usize,
    pub seed: u64,
    pub jobs: usize,
    pub timeout_s: u64,
    pub build_cmd: Option<String>,
    pub in_place_restore: bool,
    pub arid_filter: bool,
    pub operators: Vec<MutOperator>,
    /// Internal ablation knob (`M3`): disables compile/timeout gating when true.
    pub no_compile_gate: bool,
    /// Optional AnTT-style slot stamp (`"without-holes"` or `"with-holes"`).
    pub slot: Option<String>,
    /// Strip ambient environment variables when running build/test commands.
    pub clean_env: bool,
    /// Explicit `--allow-env` passthrough variables under `--clean-env`.
    pub allow_env: Vec<String>,
    /// Optional Git revision for incremental diff-focused mutation (`--diff-base <rev>`).
    pub diff_base: Option<String>,
    /// Optional JSON output path for survived-mutant diagnostics (`--survivor-report <path>`).
    pub survivor_report: Option<PathBuf>,
}

impl Default for MutateWitnessOptions {
    fn default() -> Self {
        Self {
            max_mutants: 8,
            seed: 0,
            jobs: 1,
            timeout_s: 30,
            build_cmd: None,
            in_place_restore: false,
            arid_filter: true,
            operators: MutOperator::all(),
            no_compile_gate: false,
            slot: None,
            clean_env: false,
            allow_env: Vec::new(),
            diff_base: None,
            survivor_report: None,
        }
    }
}

/// Diagnostic localization record for one surviving clean-compiling mutant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurvivedMutantInfo {
    pub id: String,
    pub operator: MutOperator,
    pub rel_path: String,
    pub line: usize,
    pub col: usize,
    pub original: String,
    pub replacement: String,
    pub source_line: String,
}

/// Per-mutant execution outcome (collected in worker threads and reduced deterministically via `BTreeMap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantEvalEntry {
    pub index: usize,
    pub id: String,
    pub operator: MutOperator,
    pub rel_path: String,
    pub line: usize,
    pub col: usize,
    pub original: String,
    pub replacement: String,
    pub mutated_scope_sha256: String,
    pub outcome: MutantOutcome,
    pub exit_code: i32,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub snippet: String,
}

/// Full report returned by `observe_subject_witness_mutate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationWitnessReport {
    pub record: ObservationRecord,
    pub arid_stats: AridStats,
    pub evaluations: Vec<MutantEvalEntry>,
    pub survivors: Vec<SurvivedMutantInfo>,
}

/// Serialize survived-mutant diagnostics to deterministic JSON.
pub fn survivors_to_json(
    subject_id: &str,
    tested: usize,
    killed: usize,
    survived: usize,
    compile_errors: usize,
    timeouts: usize,
    diff_base: &str,
    survivors: &[SurvivedMutantInfo],
) -> String {
    let evaluable = killed.saturating_add(survived);
    let kill_ratio_pct = if evaluable == 0 {
        0
    } else {
        killed.saturating_mul(100) / evaluable
    };
    let items: Vec<String> = survivors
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
    format!(
        "{{\"subject_id\":\"{}\",\"tested\":{},\"killed\":{},\"survived\":{},\"compile_errors\":{},\"timeouts\":{},\"kill_ratio_pct\":{},\"diff_base\":\"{}\",\"survivors\":[{}]}}",
        escape_str(subject_id),
        tested,
        killed,
        survived,
        compile_errors,
        timeouts,
        kill_ratio_pct,
        escape_str(diff_base),
        items.join(",")
    )
}

/// One subject's result inside a non-avalanche `--all --in-part` batch run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InPartEntry {
    pub subject_id: String,
    pub ok: bool,
    pub outcome: Option<Outcome>,
    pub record_hash: Option<String>,
    pub error: Option<String>,
}

/// Summary of `observe_all_in_part` (AnTT `in-part` non-avalanche execution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InPartSummary {
    pub total: usize,
    pub green: usize,
    pub red: usize,
    pub unreadable_or_error: usize,
    pub entries: Vec<InPartEntry>,
}

fn next_temp_dir(prefix: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("{prefix}_{}_{}_{}", std::process::id(), ts, n))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// RAII guard for `--in-place-restore`: guarantees exact original file bytes are restored even on panic/early return.
struct InPlaceRestoreGuard {
    path: PathBuf,
    original_bytes: Vec<u8>,
}

impl Drop for InPlaceRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original_bytes);
    }
}

fn detect_git_rev(cwd: &Path) -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(cwd)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "working-tree".to_string())
}

fn apply_env_hygiene(cmd: &mut Command, clean_env: bool, allow_env: &[String]) {
    if !clean_env {
        return;
    }
    cmd.env_clear();
    let baseline = [
        "PATH",
        "HOME",
        "TMPDIR",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
    ];
    for key in baseline {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        } else if key == "PATH" {
            cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");
        }
    }
    cmd.env("LANG", "C");
    cmd.env("LC_ALL", "C");
    cmd.env("TZ", "UTC");
    cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    for key in allow_env {
        let k = key.trim();
        if !k.is_empty() {
            if let Ok(val) = std::env::var(k) {
                cmd.env(k, val);
            }
        }
    }
}

/// Native host hardware probe (zero external crates, zero fake GPU greens).
/// Returns `(observed_device, driver_version, runtime_version)`.
pub fn probe_native_hardware() -> (String, String, String) {
    if let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,driver_version",
            "--format=csv,noheader",
        ])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = txt.lines().map(str::trim).find(|l| !l.is_empty()) {
                let mut parts = first.splitn(2, ',');
                let gpu_name = parts.next().unwrap_or("nvidia").trim();
                let drv = parts.next().unwrap_or("").trim().to_string();
                let dev = if gpu_name.is_empty() {
                    "cuda".to_string()
                } else {
                    format!("cuda:{gpu_name}")
                };
                return (dev, drv, "nvidia-smi".to_string());
            }
        }
    }
    if let Ok(out) = Command::new("rocm-smi")
        .args(["--showproductname"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if !txt.trim().is_empty() {
                return ("rocm".to_string(), String::new(), "rocm-smi".to_string());
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("system_profiler")
            .args(["SPDisplaysDataType"])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                if txt.contains("Metal") {
                    return ("mps".to_string(), String::new(), "metal".to_string());
                }
            }
        }
    }
    ("cpu".to_string(), String::new(), "native-cpu".to_string())
}

#[derive(Debug, Clone, Default)]
struct ParsedWorkloadMetrics {
    max_abs_err: String,
    max_rel_err: String,
    nan_count: usize,
    inf_count: usize,
    oom_detected: bool,
    throughput_ms: String,
    driver_version: String,
    runtime_version: String,
    output_digest: String,
}

fn find_json_field_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = json[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
        search_from = pos;
    }
    None
}

fn extract_metrics_scalar_string(json: &str, key: &str) -> Option<String> {
    let rest = find_json_field_raw(json, key)?;
    if let Some(after_q) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut esc = false;
        for c in after_q.chars() {
            if esc {
                match c {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    } else if rest.starts_with("null") {
        None
    } else {
        let tok: String = rest
            .chars()
            .take_while(|c| !matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\n' | '\r'))
            .collect();
        if tok.is_empty() {
            None
        } else {
            Some(tok)
        }
    }
}

fn parse_metrics_json_text(json: &str) -> Result<ParsedWorkloadMetrics, String> {
    let trimmed = json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("metrics JSON must be a JSON object '{...}'".to_string());
    }
    let mut out = ParsedWorkloadMetrics::default();
    if let Some(v) = extract_metrics_scalar_string(trimmed, "max_abs_err") {
        out.max_abs_err = v;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "max_rel_err") {
        out.max_rel_err = v;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "nan_count") {
        out.nan_count = v
            .parse::<usize>()
            .map_err(|_| format!("invalid metrics nan_count '{v}'"))?;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "inf_count") {
        out.inf_count = v
            .parse::<usize>()
            .map_err(|_| format!("invalid metrics inf_count '{v}'"))?;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "oom_detected") {
        out.oom_detected = v == "true";
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "throughput_ms") {
        out.throughput_ms = v;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "driver_version") {
        out.driver_version = v;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "runtime_version") {
        out.runtime_version = v;
    }
    if let Some(v) = extract_metrics_scalar_string(trimmed, "output_digest")
        .or_else(|| extract_metrics_scalar_string(trimmed, "result_hash"))
    {
        out.output_digest = v;
    }
    Ok(out)
}

struct ShellExecDetailed {
    exit_code: i32,
    outcome: Outcome,
    stdout_sha256: String,
    stderr_sha256: String,
    snippet: String,
    vacuous_reason: String,
    oom_detected: bool,
    inline_metrics_json: Option<String>,
}

fn execute_shell_cmd_detailed(
    cmd: &str,
    cwd: &Path,
    clean_env: bool,
    allow_env: &[String],
) -> ShellExecDetailed {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    };
    command.current_dir(cwd);
    apply_env_hygiene(&mut command, clean_env, allow_env);
    let output = command.output();
    match output {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let out_hash = sha256_hex(&out.stdout);
            let err_hash = sha256_hex(&out.stderr);
            let stderr_s = String::from_utf8_lossy(&out.stderr);
            let stdout_s = String::from_utf8_lossy(&out.stdout);
            let oom_detected = detect_oom_in_output(code, &stdout_s, &stderr_s);
            let inline_metrics_json = stdout_s
                .lines()
                .rev()
                .find_map(|l| l.trim().strip_prefix("PRAXIS_METRICS_JSON:"))
                .map(|s| s.trim().to_string());
            let mut vacuous_reason = String::new();
            let outcome = match out.status.code() {
                Some(0) => {
                    if oom_detected {
                        Outcome::Red
                    } else if let Some(reason) = detect_zero_tests_output(&stdout_s, &stderr_s) {
                        vacuous_reason = reason.to_string();
                        Outcome::Unreadable
                    } else {
                        Outcome::Green
                    }
                }
                Some(126) | Some(127) | Some(9009) | None => {
                    if oom_detected {
                        Outcome::Red
                    } else {
                        Outcome::Unreadable
                    }
                }
                Some(_) => Outcome::Red,
            };
            let snippet = if oom_detected {
                format!("E_RESOURCE_OOM_ABORT: OOM or stack overflow detected (exit_code={code})")
            } else if !vacuous_reason.is_empty() {
                format!(
                    "E_ZERO_TESTS_EXECUTED: {vacuous_reason} (exit_code=0 downgraded to unreadable)"
                )
            } else {
                stderr_s
                    .lines()
                    .next()
                    .or_else(|| stdout_s.lines().next())
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect()
            };
            ShellExecDetailed {
                exit_code: code,
                outcome,
                stdout_sha256: out_hash,
                stderr_sha256: err_hash,
                snippet,
                vacuous_reason,
                oom_detected,
                inline_metrics_json,
            }
        }
        Err(e) => ShellExecDetailed {
            exit_code: -1,
            outcome: Outcome::Unreadable,
            stdout_sha256: sha256_hex(b""),
            stderr_sha256: sha256_hex(e.to_string().as_bytes()),
            snippet: format!("spawn failed: {e}"),
            vacuous_reason: String::new(),
            oom_detected: false,
            inline_metrics_json: None,
        },
    }
}

fn execute_shell_cmd(
    cmd: &str,
    cwd: &Path,
    clean_env: bool,
    allow_env: &[String],
) -> (i32, Outcome, String, String, String, String) {
    let d = execute_shell_cmd_detailed(cmd, cwd, clean_env, allow_env);
    (
        d.exit_code,
        d.outcome,
        d.stdout_sha256,
        d.stderr_sha256,
        d.snippet,
        d.vacuous_reason,
    )
}

struct TimedExecResult {
    exit_code: i32,
    timed_out: bool,
    spawn_failed: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Execute a shell command with a strict wall-clock timeout and deadlock-free file-backed stdio.
#[allow(clippy::too_many_arguments)]
fn execute_shell_cmd_timed(
    cmd: &str,
    cwd: &Path,
    timeout_s: u64,
    stdio_dir: &Path,
    tag: &str,
    clean_env: bool,
    allow_env: &[String],
) -> TimedExecResult {
    let _ = fs::create_dir_all(stdio_dir);
    let out_path = stdio_dir.join(format!("{tag}.stdout"));
    let err_path = stdio_dir.join(format!("{tag}.stderr"));

    let out_file = match fs::File::create(&out_path) {
        Ok(f) => f,
        Err(e) => {
            return TimedExecResult {
                exit_code: -1,
                timed_out: false,
                spawn_failed: true,
                stdout: Vec::new(),
                stderr: format!("cannot create stdout capture: {e}").into_bytes(),
            };
        }
    };
    let err_file = match fs::File::create(&err_path) {
        Ok(f) => f,
        Err(e) => {
            return TimedExecResult {
                exit_code: -1,
                timed_out: false,
                spawn_failed: true,
                stdout: Vec::new(),
                stderr: format!("cannot create stderr capture: {e}").into_bytes(),
            };
        }
    };

    let effective_timeout = timeout_s.max(1);
    #[cfg(not(windows))]
    let mut used_pg_timeout = false;
    #[cfg(windows)]
    let used_pg_timeout = false;

    let mut child = {
        #[cfg(windows)]
        {
            let mut c = Command::new("cmd");
            c.args(["/C", cmd]);
            c.current_dir(cwd);
            apply_env_hygiene(&mut c, clean_env, allow_env);
            match c
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::from(out_file))
                .stderr(Stdio::from(err_file))
                .spawn()
            {
                Ok(ch) => ch,
                Err(e) => {
                    return TimedExecResult {
                        exit_code: -1,
                        timed_out: false,
                        spawn_failed: true,
                        stdout: Vec::new(),
                        stderr: format!("spawn failed: {e}").into_bytes(),
                    };
                }
            }
        }
        #[cfg(not(windows))]
        {
            // Prefer `timeout -k 1 <N>s sh -c <cmd>` so the command runs in its own process group
            // and infinite-loop grandchild processes are terminated cleanly on timeout without unsafe code.
            let mut pg = Command::new("timeout");
            pg.arg("-k")
                .arg("1")
                .arg(format!("{effective_timeout}s"))
                .arg("sh")
                .arg("-c")
                .arg(cmd);
            pg.current_dir(cwd);
            apply_env_hygiene(&mut pg, clean_env, allow_env);
            match pg
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::from(out_file.try_clone().unwrap_or_else(|_| fs::File::create(&out_path).unwrap())))
                .stderr(Stdio::from(err_file.try_clone().unwrap_or_else(|_| fs::File::create(&err_path).unwrap())))
                .spawn()
            {
                Ok(ch) => {
                    used_pg_timeout = true;
                    ch
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut c = Command::new("sh");
                    c.arg("-c").arg(cmd);
                    c.current_dir(cwd);
                    apply_env_hygiene(&mut c, clean_env, allow_env);
                    match c
                        .env("PYTHONDONTWRITEBYTECODE", "1")
                        .stdin(Stdio::null())
                        .stdout(Stdio::from(out_file))
                        .stderr(Stdio::from(err_file))
                        .spawn()
                    {
                        Ok(ch) => ch,
                        Err(e2) => {
                            return TimedExecResult {
                                exit_code: -1,
                                timed_out: false,
                                spawn_failed: true,
                                stdout: Vec::new(),
                                stderr: format!("spawn failed: {e2}").into_bytes(),
                            };
                        }
                    }
                }
                Err(e) => {
                    return TimedExecResult {
                        exit_code: -1,
                        timed_out: false,
                        spawn_failed: true,
                        stdout: Vec::new(),
                        stderr: format!("spawn failed: {e}").into_bytes(),
                    };
                }
            }
        }
    };

    let start_t = Instant::now();
    let deadline = start_t + Duration::from_secs(effective_timeout + if used_pg_timeout { 2 } else { 0 });
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(-1);
                if used_pg_timeout
                    && (code == 124 || (code == 137 && start_t.elapsed() >= Duration::from_millis(effective_timeout * 1000 / 2)))
                {
                    timed_out = true;
                    break 124;
                }
                break code;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break 124;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
        }
    };

    let stdout = fs::read(&out_path).unwrap_or_default();
    let stderr = fs::read(&err_path).unwrap_or_default();
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);

    TimedExecResult {
        exit_code,
        timed_out,
        spawn_failed: false,
        stdout,
        stderr,
    }
}

/// Strictly iterative worktree copy (zero recursion) excluding `.git`, `target`, `node_modules`, `.scratch`.
fn copy_worktree_iterative(src_root: &Path, dst_root: &Path) -> Result<(), String> {
    fs::create_dir_all(dst_root)
        .map_err(|e| format!("cannot create isolated worktree '{}': {e}", dst_root.display()))?;
    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];
    while let Some((src_dir, dst_dir)) = stack.pop() {
        let entries = fs::read_dir(&src_dir)
            .map_err(|e| format!("cannot read dir '{}': {e}", src_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let fname = entry.file_name();
            let fname_s = fname.to_string_lossy();
            if matches!(
                fname_s.as_ref(),
                ".git" | "target" | "node_modules" | ".scratch" | "praxis.bundle" | "__pycache__"
            ) || fname_s.contains(".tmp.")
            {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst_dir.join(&fname);
            let ftype = entry
                .file_type()
                .map_err(|e| format!("file_type error for '{}': {e}", src_path.display()))?;
            if ftype.is_dir() {
                fs::create_dir_all(&dst_path).map_err(|e| {
                    format!("cannot create dir '{}': {e}", dst_path.display())
                })?;
                stack.push((src_path, dst_path));
            } else if ftype.is_file() {
                fs::copy(&src_path, &dst_path).map_err(|e| {
                    format!(
                        "cannot copy '{}' -> '{}': {e}",
                        src_path.display(),
                        dst_path.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

/// Heuristic compile/syntax-error detection when no explicit `--build-cmd` is supplied.
fn stderr_looks_like_compile_error(stderr: &str, stdout: &str) -> bool {
    let combined = format!("{stderr}\n{stdout}");
    combined.contains("error[E")
        || combined.contains("could not compile `")
        || combined.contains("error: aborting due to")
        || combined.contains("error: expected ")
        || combined.contains("SyntaxError:")
        || combined.contains("IndentationError:")
        || combined.contains("TabError:")
        || combined.contains("ParseError:")
}

/// Default per-subject sharded observation log directory for a `.px` spec (`.praxis/obs` or `.praxis/slots/<slot>/obs`).
pub fn default_sharded_obs_dir(px_path: &Path, slot: Option<&str>) -> PathBuf {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match slot {
        Some(s) => base_dir.join(".praxis").join("slots").join(s).join("obs"),
        None => base_dir.join(".praxis").join("obs"),
    }
}

fn is_sharded_target(path: &Path) -> bool {
    if path.is_dir() {
        return true;
    }
    if !path.exists() {
        return path.extension().and_then(|s| s.to_str()) != Some("jsonl");
    }
    false
}

fn shard_file_path(dir: &Path, subject_id: &str) -> PathBuf {
    dir.join(format!("{subject_id}.jsonl"))
}

fn resolve_append_target<'a>(
    log_path: &Path,
    subject_id: &'a str,
) -> (PathBuf, Option<&'a str>) {
    if is_sharded_target(log_path) {
        (shard_file_path(log_path, subject_id), Some(subject_id))
    } else {
        (log_path.to_path_buf(), None)
    }
}

fn read_single_file_for_append(
    file_path: &Path,
    expected_shard_subject: Option<&str>,
) -> Result<(Option<EpochCheckpointMeta>, Vec<ObservationRecord>), RunnerError> {
    if !file_path.exists() {
        return Ok((None, Vec::new()));
    }
    let content = fs::read_to_string(file_path).map_err(|e| {
        RunnerError::Error(format!("cannot read log '{}': {e}", file_path.display()))
    })?;
    let (recs, epoch) = match expected_shard_subject {
        Some(sid) => parse_and_verify_obs_shard_jsonl(sid, &content),
        None => parse_and_verify_obs_jsonl_with_meta(&content),
    }
    .map_err(|e| RunnerError::Tamper(e.to_string()))?;
    Ok((epoch, recs))
}

fn next_seq_and_prev_hash(
    epoch: Option<&EpochCheckpointMeta>,
    records: &[ObservationRecord],
) -> (usize, String) {
    if let Some(last) = records.last() {
        (last.seq.saturating_add(1), last.record_hash.clone())
    } else if let Some(ec) = epoch {
        (
            ec.archived_seq_end.saturating_add(1),
            ec.archived_head_hash.clone(),
        )
    } else {
        (0, GENESIS_HASH.to_string())
    }
}

/// Write an `.obs.jsonl` or per-subject shard file via `write_temp -> read_back -> atomic rename`,
/// preserving an optional leading `EpochCheckpointMeta` header.
fn write_obs_log_atomic_with_epoch(
    log_path: &Path,
    epoch: Option<&EpochCheckpointMeta>,
    records: &[ObservationRecord],
    expected_shard_subject: Option<&str>,
) -> Result<(), RunnerError> {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                RunnerError::Error(format!(
                    "cannot create log directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut buf = String::new();
    if let Some(ec) = epoch {
        buf.push_str(&epoch_checkpoint_to_json(ec));
        buf.push('\n');
    }
    for r in records {
        buf.push_str(&record_to_json(r));
        buf.push('\n');
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", log_path.display(), std::process::id()));
    fs::write(&tmp, &buf).map_err(|e| {
        RunnerError::Error(format!("cannot write temp log '{}': {e}", tmp.display()))
    })?;
    let back = fs::read_to_string(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!("read_back failed for '{}': {e}", tmp.display()))
    })?;
    let (verified_recs, verified_epoch) = match expected_shard_subject {
        Some(sid) => parse_and_verify_obs_shard_jsonl(sid, &back),
        None => parse_and_verify_obs_jsonl_with_meta(&back),
    }
    .map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!("read_back chain verification failed: {e}"))
    })?;
    if verified_recs != records || verified_epoch.as_ref() != epoch {
        let _ = fs::remove_file(&tmp);
        return Err(RunnerError::Error(format!(
            "read_back integrity mismatch for '{}'",
            log_path.display()
        )));
    }
    fs::rename(&tmp, log_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!(
            "atomic rename to log '{}' failed: {e}",
            log_path.display()
        ))
    })?;
    Ok(())
}

/// Write a UTF-8 diagnostic report via `write_temp -> read_back -> atomic rename`.
fn write_text_atomic(path: &Path, content: &str) -> Result<(), RunnerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                RunnerError::Error(format!(
                    "cannot create output directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    fs::write(&tmp, content).map_err(|e| {
        RunnerError::Error(format!("cannot write temp file '{}': {e}", tmp.display()))
    })?;
    let back = fs::read_to_string(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!("read_back failed for '{}': {e}", tmp.display()))
    })?;
    if back != content {
        let _ = fs::remove_file(&tmp);
        return Err(RunnerError::Error(format!(
            "read_back integrity mismatch for '{}'",
            path.display()
        )));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!(
            "atomic rename to '{}' failed: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Compute a subject's live scope digest, hashing anchored spans when `subject.anchors` is non-empty
/// or whole `subject.scope` files otherwise.
fn compute_subject_live_scope_sha256(
    base_dir: &Path,
    subj: &Subject,
) -> Result<(BTreeMap<String, Vec<u8>>, String), RunnerError> {
    if subj.scope.is_empty() && subj.anchors.is_empty() {
        return Ok((BTreeMap::new(), String::new()));
    }
    let files = expand_subject_scope_and_anchors(base_dir, subj).map_err(RunnerError::Error)?;
    let hash = compute_anchored_scope_sha256(&subj.anchors, &files)
        .map_err(|e| RunnerError::Error(e.to_string()))?;
    Ok((files, hash))
}

/// Pre/post `scope_sha256` self-modification guard (`I27`, `E_OBSERVER_MUTATED_SCOPE`).
/// Refuses to emit an observation record if `subject.run` mutated its own scoped/anchored source files during execution.
fn verify_scope_unmodified(
    base_dir: &Path,
    subj: &Subject,
    pre_scope_sha256: &str,
) -> Result<(), RunnerError> {
    if (subj.scope.is_empty() && subj.anchors.is_empty()) || pre_scope_sha256.is_empty() {
        return Ok(());
    }
    let (_, post_scope_sha256) = compute_subject_live_scope_sha256(base_dir, subj).map_err(|e| {
        let msg = match e {
            RunnerError::Error(s) | RunnerError::Tamper(s) => s,
        };
        RunnerError::Tamper(format!(
            "E_OBSERVER_MUTATED_SCOPE: subject '{}' broke or removed its own scoped/anchored source files during execution: {msg}",
            subj.id
        ))
    })?;
    if post_scope_sha256 != pre_scope_sha256 {
        return Err(RunnerError::Tamper(format!(
            "E_OBSERVER_MUTATED_SCOPE: subject '{}' mutated its own scoped source files during execution (pre={}.. != post={}..)",
            subj.id,
            &pre_scope_sha256[..pre_scope_sha256.len().min(12)],
            &post_scope_sha256[..post_scope_sha256.len().min(12)]
        )));
    }
    Ok(())
}

/// Collect added/modified 1-based line numbers relative to `base_dir` from `git diff --unified=0 <diff_base>`.
fn collect_git_diff_changed_lines(
    base_dir: &Path,
    cwd: &Path,
    diff_base: &str,
) -> Result<BTreeMap<String, BTreeSet<usize>>, RunnerError> {
    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .output()
        .map_err(|e| RunnerError::Error(format!("cannot run git rev-parse for --diff-base: {e}")))?;
    if !top_out.status.success() {
        return Err(RunnerError::Error(format!(
            "--diff-base '{}' requires a git repository: {}",
            diff_base,
            String::from_utf8_lossy(&top_out.stderr).trim()
        )));
    }
    let repo_root_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    let repo_root = fs::canonicalize(&repo_root_raw).unwrap_or_else(|_| PathBuf::from(&repo_root_raw));
    let canon_base = fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    let base_prefix = canon_base
        .strip_prefix(&repo_root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    let diff_out = Command::new("git")
        .args(["diff", "--unified=0", "--no-color", diff_base, "--"])
        .current_dir(&repo_root)
        .output()
        .map_err(|e| RunnerError::Error(format!("cannot run git diff '{diff_base}': {e}")))?;
    if !diff_out.status.success() {
        return Err(RunnerError::Error(format!(
            "git diff '{diff_base}' failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        )));
    }
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    let raw_map = parse_unified_diff_changed_lines(&diff_text);

    if base_prefix.is_empty() {
        return Ok(raw_map);
    }
    let pref_slash = format!("{}/", base_prefix.trim_end_matches('/'));
    let mut adjusted = BTreeMap::new();
    for (k, v) in raw_map {
        if let Some(stripped) = k.strip_prefix(&pref_slash) {
            adjusted.insert(stripped.to_string(), v);
        } else {
            adjusted.insert(k, v);
        }
    }
    Ok(adjusted)
}

/// Execute one declared `subject` observation and atomically write a `read_back`-verified SHA-256 JSONL record.
pub fn observe_subject(
    prog: &Program,
    subject_id: &str,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
) -> Result<ObservationRecord, RunnerError> {
    observe_subject_with_options(
        prog,
        subject_id,
        situation_id,
        rev_override,
        base_dir,
        cwd,
        log_path,
        &ObserveRunOptions::default(),
    )
}

/// Execute one declared `subject` observation with Phase 4 dual-slot, `--clean-env`, and pre/post scope self-modification guard.
#[allow(clippy::too_many_arguments)]
pub fn observe_subject_with_options(
    prog: &Program,
    subject_id: &str,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
    run_opts: &ObserveRunOptions,
) -> Result<ObservationRecord, RunnerError> {
    if prog.relations.is_empty() {
        return Err(RunnerError::Error(
            "proposition must precede tool: refuse to run 'observe' on a file with 0 declared relations".to_string(),
        ));
    }

    let subj = prog
        .subject(subject_id)
        .ok_or_else(|| RunnerError::Error(format!("unknown subject '{subject_id}'")))?;

    if let Some(sid) = situation_id {
        if prog.situation(sid).is_none() {
            return Err(RunnerError::Error(format!("unknown situation '{sid}'")));
        }
    }

    let (target_log_file, shard_sid) = resolve_append_target(log_path, &subj.id);
    let (existing_epoch, mut existing) = read_single_file_for_append(&target_log_file, shard_sid)?;
    let (seq, prev_hash) = next_seq_and_prev_hash(existing_epoch.as_ref(), &existing);

    let mut artifact_sha256 = String::new();
    let mut artifact_unreadable_reason: Option<String> = None;
    if let Some(art) = &subj.artifact {
        let art_path = base_dir.join(art);
        match fs::read(&art_path) {
            Ok(bytes) => {
                artifact_sha256 = sha256_hex(&bytes);
                if subj.kind == SubjectKind::Proof
                    && (subj.instrument.as_deref() == Some("lean") || art.ends_with(".lean"))
                {
                    let text = String::from_utf8_lossy(&bytes);
                    if lean_source_contains_sorry(&text) {
                        artifact_unreadable_reason = Some(
                            "Lean proof artifact contains uncommented 'sorry' (downgraded to unreadable)".to_string(),
                        );
                    }
                }
            }
            Err(e) => {
                artifact_unreadable_reason =
                    Some(format!("artifact '{art}' missing/unreadable: {e}"));
            }
        }
    }

    let (_, scope_sha256) = compute_subject_live_scope_sha256(base_dir, subj)?;

    let rev = rev_override
        .map(|s| s.to_string())
        .or_else(|| {
            situation_id
                .and_then(|sid| prog.situation(sid))
                .and_then(|s| s.rev.clone())
        })
        .unwrap_or_else(|| detect_git_rev(cwd));

    let cmd = subj.run.as_deref().unwrap_or("");
    let command_sha256 = sha256_hex(cmd.as_bytes());

    let subject_has_hw_constraints = matches!(
        subj.device,
        Some(
            DeviceTarget::Cpu
                | DeviceTarget::Gpu
                | DeviceTarget::Cuda
                | DeviceTarget::Rocm
                | DeviceTarget::Mps
        )
    ) || subj.max_abs_err.is_some()
        || subj.max_rel_err.is_some()
        || subj.forbid_nan
        || subj.forbid_oom
        || subj.deterministic_runs.unwrap_or(0) > 1;
    let flag_has_hw_opts = run_opts.device.is_some()
        || run_opts.metrics_file.is_some()
        || run_opts.repeat.unwrap_or(0) > 1;
    let needs_hw = subject_has_hw_constraints || flag_has_hw_opts;
    let repeat_count = run_opts
        .repeat
        .or(subj.deterministic_runs)
        .unwrap_or(1)
        .max(1);

    let (exit_code, outcome, stdout_sha256, stderr_sha256, note, vacuous_reason, hw_metrics) =
        if let Some(reason) = artifact_unreadable_reason {
            (
                -1,
                Outcome::Unreadable,
                sha256_hex(b""),
                sha256_hex(reason.as_bytes()),
                reason,
                String::new(),
                None,
            )
        } else if cmd.trim().is_empty() {
            (
                -1,
                Outcome::Unreadable,
                sha256_hex(b""),
                sha256_hex(b"no run command"),
                "subject has no executable 'run' command".to_string(),
                String::new(),
                None,
            )
        } else {
            let mut first_det: Option<ShellExecDetailed> = None;
            let mut first_metrics: Option<ParsedWorkloadMetrics> = None;
            let mut any_oom = false;
            let mut determinism_ok: Option<bool> = if repeat_count > 1 { Some(true) } else { None };
            let mut first_sig: Option<(i32, String)> = None;

            for _run_idx in 0..repeat_count {
                let det = execute_shell_cmd_detailed(cmd, cwd, run_opts.clean_env, &run_opts.allow_env);
                verify_scope_unmodified(base_dir, subj, &scope_sha256)?;
                if det.oom_detected {
                    any_oom = true;
                }

                let mut parsed_m: Option<ParsedWorkloadMetrics> = None;
                if let Some(mf) = run_opts.metrics_file.as_deref() {
                    let resolved = if mf.is_absolute() {
                        mf.to_path_buf()
                    } else {
                        cwd.join(mf)
                    };
                    if resolved.exists() {
                        let raw = fs::read_to_string(&resolved).map_err(|e| {
                            RunnerError::Error(format!(
                                "cannot read --metrics-file '{}': {e}",
                                resolved.display()
                            ))
                        })?;
                        let pm = parse_metrics_json_text(&raw).map_err(|e| {
                            RunnerError::Error(format!(
                                "invalid --metrics-file '{}': {e}",
                                resolved.display()
                            ))
                        })?;
                        if pm.oom_detected {
                            any_oom = true;
                        }
                        parsed_m = Some(pm);
                    }
                } else if let Some(ref inline_json) = det.inline_metrics_json {
                    if let Ok(pm) = parse_metrics_json_text(inline_json) {
                        if pm.oom_detected {
                            any_oom = true;
                        }
                        parsed_m = Some(pm);
                    }
                }

                let cur_sig = if let Some(ref pm) = parsed_m {
                    if !pm.output_digest.is_empty() {
                        (
                            det.exit_code,
                            format!(
                                "digest:{}|abs:{}|rel:{}|nan:{}|inf:{}",
                                pm.output_digest,
                                pm.max_abs_err,
                                pm.max_rel_err,
                                pm.nan_count,
                                pm.inf_count
                            ),
                        )
                    } else {
                        (det.exit_code, det.stdout_sha256.clone())
                    }
                } else {
                    (det.exit_code, det.stdout_sha256.clone())
                };

                if let Some(ref base_sig) = first_sig {
                    if &cur_sig != base_sig {
                        determinism_ok = Some(false);
                    }
                } else {
                    first_sig = Some(cur_sig);
                }

                if first_det.is_none() {
                    first_det = Some(det);
                    first_metrics = parsed_m;
                }
            }

            let det = first_det.unwrap();
            let should_record_hw = needs_hw || any_oom || first_metrics.is_some();
            let hw_opt = if should_record_hw {
                let (native_dev, native_drv, native_rt) = probe_native_hardware();
                let mut hw = HardwareMetrics {
                    observed_device: native_dev,
                    driver_version: native_drv,
                    runtime_version: native_rt,
                    oom_detected: any_oom,
                    determinism_ok,
                    ..Default::default()
                };
                if let Some(pm) = first_metrics {
                    hw.max_abs_err = pm.max_abs_err;
                    hw.max_rel_err = pm.max_rel_err;
                    hw.nan_count = pm.nan_count;
                    hw.inf_count = pm.inf_count;
                    if pm.oom_detected {
                        hw.oom_detected = true;
                    }
                    hw.throughput_ms = pm.throughput_ms;
                    if hw.driver_version.is_empty() && !pm.driver_version.is_empty() {
                        hw.driver_version = pm.driver_version;
                    }
                    if !pm.runtime_version.is_empty() {
                        hw.runtime_version = pm.runtime_version;
                    }
                }
                if hw.is_empty() { None } else { Some(hw) }
            } else {
                None
            };
            let final_outcome = if any_oom && det.outcome == Outcome::Green {
                Outcome::Red
            } else {
                det.outcome
            };
            (
                det.exit_code,
                final_outcome,
                det.stdout_sha256,
                det.stderr_sha256,
                det.snippet,
                det.vacuous_reason,
                hw_opt,
            )
        };

    let timestamp_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut rec = ObservationRecord {
        seq,
        timestamp_s,
        subject_id: subj.id.clone(),
        subject_kind: subj.kind.as_str().to_string(),
        instrument: subj
            .instrument
            .clone()
            .unwrap_or_else(|| "shell".to_string()),
        situation_id: situation_id.unwrap_or("").to_string(),
        rev,
        command_sha256,
        artifact_sha256,
        scope_sha256,
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        slot: run_opts.slot.clone().unwrap_or_default(),
        env_mode: run_opts.env_mode_string(),
        vacuous_reason,
        mutation_witness: None,
        exit_code,
        outcome,
        stdout_sha256,
        stderr_sha256,
        prev_hash,
        record_hash: String::new(),
        hw_metrics,
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    existing.push(rec.clone());
    write_obs_log_atomic_with_epoch(&target_log_file, existing_epoch.as_ref(), &existing, shard_sid)?;

    Ok(rec)
}

/// Non-avalanche batch observation (`praxis observe --all --in-part`):
/// runs every executable subject independently without aborting remaining subjects on a single failure.
pub fn observe_all_in_part(
    prog: &Program,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
) -> Result<InPartSummary, RunnerError> {
    observe_all_in_part_with_options(
        prog,
        rev_override,
        base_dir,
        cwd,
        log_path,
        &ObserveRunOptions::default(),
    )
}

/// Non-avalanche batch observation with Phase 4 dual-slot and `--clean-env` options.
pub fn observe_all_in_part_with_options(
    prog: &Program,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
    run_opts: &ObserveRunOptions,
) -> Result<InPartSummary, RunnerError> {
    if prog.relations.is_empty() {
        return Err(RunnerError::Error(
            "proposition must precede tool: refuse to run 'observe --all --in-part' with 0 declared relations".to_string(),
        ));
    }

    let mut summary = InPartSummary {
        total: 0,
        green: 0,
        red: 0,
        unreadable_or_error: 0,
        entries: Vec::new(),
    };

    for subj in &prog.subjects {
        if subj
            .run
            .as_deref()
            .map(|r| r.trim().is_empty())
            .unwrap_or(true)
        {
            continue;
        }
        summary.total += 1;
        match observe_subject_with_options(
            prog,
            &subj.id,
            None,
            rev_override,
            base_dir,
            cwd,
            log_path,
            run_opts,
        ) {
            Ok(rec) => {
                match rec.outcome {
                    Outcome::Green => summary.green += 1,
                    Outcome::Red => summary.red += 1,
                    Outcome::Unreadable => summary.unreadable_or_error += 1,
                }
                summary.entries.push(InPartEntry {
                    subject_id: subj.id.clone(),
                    ok: rec.outcome == Outcome::Green,
                    outcome: Some(rec.outcome),
                    record_hash: Some(rec.record_hash),
                    error: None,
                });
            }
            Err(RunnerError::Tamper(msg)) => return Err(RunnerError::Tamper(msg)),
            Err(RunnerError::Error(msg)) => {
                summary.unreadable_or_error += 1;
                summary.entries.push(InPartEntry {
                    subject_id: subj.id.clone(),
                    ok: false,
                    outcome: None,
                    record_hash: None,
                    error: Some(msg),
                });
            }
        }
    }

    Ok(summary)
}

/// Execute a symmetric anti-vacuous failure witness (`praxis observe --witness-fail [--fail-cmd ...]`).
///
/// Refuses exit 0 (`Green`) and `Unreadable` (exit 126/127/spawn error) so only a genuine failing
/// probe (`Outcome::Red`) can be appended to `.obs.jsonl` as a `seen_red` witness.
#[allow(clippy::too_many_arguments)]
pub fn observe_subject_witness_fail(
    prog: &Program,
    subject_id: &str,
    fail_cmd_override: Option<&str>,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
) -> Result<ObservationRecord, RunnerError> {
    observe_subject_witness_fail_with_options(
        prog,
        subject_id,
        fail_cmd_override,
        situation_id,
        rev_override,
        base_dir,
        cwd,
        log_path,
        &ObserveRunOptions::default(),
    )
}

/// Execute a symmetric anti-vacuous failure witness with Phase 4 dual-slot, `--clean-env`, and pre/post scope guard.
#[allow(clippy::too_many_arguments)]
pub fn observe_subject_witness_fail_with_options(
    prog: &Program,
    subject_id: &str,
    fail_cmd_override: Option<&str>,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
    run_opts: &ObserveRunOptions,
) -> Result<ObservationRecord, RunnerError> {
    if prog.relations.is_empty() {
        return Err(RunnerError::Error(
            "proposition must precede tool: refuse to run 'observe --witness-fail' on a file with 0 declared relations".to_string(),
        ));
    }

    let subj = prog
        .subject(subject_id)
        .ok_or_else(|| RunnerError::Error(format!("unknown subject '{subject_id}'")))?;

    if let Some(sid) = situation_id {
        if prog.situation(sid).is_none() {
            return Err(RunnerError::Error(format!("unknown situation '{sid}'")));
        }
    }

    let fail_cmd = fail_cmd_override
        .or(subj.probe_fail.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RunnerError::Error(format!(
                "subject '{}' has no 'probe_fail' declared and no --fail-cmd was provided",
                subj.id
            ))
        })?;

    let (target_log_file, shard_sid) = resolve_append_target(log_path, &subj.id);
    let (existing_epoch, mut existing) = read_single_file_for_append(&target_log_file, shard_sid)?;
    let (seq, prev_hash) = next_seq_and_prev_hash(existing_epoch.as_ref(), &existing);

    let artifact_sha256 = match &subj.artifact {
        Some(art) => {
            let bytes = fs::read(base_dir.join(art)).map_err(|e| {
                RunnerError::Error(format!("artifact '{art}' missing/unreadable: {e}"))
            })?;
            sha256_hex(&bytes)
        }
        None => String::new(),
    };

    let (_, scope_sha256) = compute_subject_live_scope_sha256(base_dir, subj)?;

    let rev = rev_override
        .map(|s| s.to_string())
        .or_else(|| {
            situation_id
                .and_then(|sid| prog.situation(sid))
                .and_then(|s| s.rev.clone())
        })
        .unwrap_or_else(|| detect_git_rev(cwd));

    let (exit_code, outcome, stdout_sha256, stderr_sha256, snippet, _vacuous_reason) =
        execute_shell_cmd(fail_cmd, cwd, run_opts.clean_env, &run_opts.allow_env);
    verify_scope_unmodified(base_dir, subj, &scope_sha256)?;

    match outcome {
        Outcome::Red => {}
        Outcome::Green => {
            return Err(RunnerError::Error(format!(
                "witness-fail rejected for subject '{}': failure probe exited 0 (Green) — vacuous probe cannot witness seen_red",
                subj.id
            )));
        }
        Outcome::Unreadable => {
            return Err(RunnerError::Error(format!(
                "witness-fail rejected for subject '{}': failure probe was Unreadable (exit_code={exit_code}, '{snippet}') — broken command cannot witness seen_red",
                subj.id
            )));
        }
    }

    let timestamp_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let note = if snippet.is_empty() {
        "witness-fail: exited non-zero".to_string()
    } else {
        format!("witness-fail: {snippet}")
    };

    let mut rec = ObservationRecord {
        seq,
        timestamp_s,
        subject_id: subj.id.clone(),
        subject_kind: subj.kind.as_str().to_string(),
        instrument: subj
            .instrument
            .clone()
            .unwrap_or_else(|| "shell".to_string()),
        situation_id: situation_id.unwrap_or("").to_string(),
        rev,
        command_sha256: sha256_hex(fail_cmd.as_bytes()),
        artifact_sha256,
        scope_sha256,
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        slot: run_opts.slot.clone().unwrap_or_default(),
        env_mode: run_opts.env_mode_string(),
        vacuous_reason: String::new(),
        mutation_witness: None,
        exit_code,
        outcome,
        stdout_sha256,
        stderr_sha256,
        prev_hash,
        record_hash: String::new(),
        hw_metrics: None,
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    existing.push(rec.clone());
    write_obs_log_atomic_with_epoch(&target_log_file, existing_epoch.as_ref(), &existing, shard_sid)?;

    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_mutant_in_dir(
    idx: usize,
    cand: &MutantCandidate,
    mutated_scope_sha256: String,
    work_base: &Path,
    work_cwd: &Path,
    run_cmd: &str,
    opts: &MutateWitnessOptions,
    stdio_dir: &Path,
) -> MutantEvalEntry {
    let target_path = work_base.join(&cand.rel_path);
    let orig_bytes = fs::read(&target_path).unwrap_or_default();

    // Ensure target file is always restored even on early return or panic.
    let _restore = InPlaceRestoreGuard {
        path: target_path.clone(),
        original_bytes: orig_bytes,
    };

    if let Err(e) = fs::write(&target_path, &cand.mutated_bytes) {
        return MutantEvalEntry {
            index: idx,
            id: cand.id.clone(),
            operator: cand.operator,
            rel_path: cand.rel_path.clone(),
            line: cand.line,
            col: cand.col,
            original: cand.original.clone(),
            replacement: cand.replacement.clone(),
            mutated_scope_sha256,
            outcome: MutantOutcome::Unreadable,
            exit_code: -1,
            stdout_sha256: sha256_hex(b""),
            stderr_sha256: sha256_hex(e.to_string().as_bytes()),
            snippet: format!("write mutant failed: {e}"),
        };
    }

    // 1. Clean-compiling gate (skipped only when `--no-compile-gate` ablation flag is set).
    if !opts.no_compile_gate {
        if let Some(build_cmd) = opts.build_cmd.as_deref() {
            let bres = execute_shell_cmd_timed(
                build_cmd,
                work_cwd,
                opts.timeout_s,
                stdio_dir,
                &format!("m{idx}_build"),
                opts.clean_env,
                &opts.allow_env,
            );
            if bres.timed_out {
                return MutantEvalEntry {
                    index: idx,
                    id: cand.id.clone(),
                    operator: cand.operator,
                    rel_path: cand.rel_path.clone(),
                    line: cand.line,
                    col: cand.col,
                    original: cand.original.clone(),
                    replacement: cand.replacement.clone(),
                    mutated_scope_sha256,
                    outcome: MutantOutcome::Timeout,
                    exit_code: 124,
                    stdout_sha256: sha256_hex(&bres.stdout),
                    stderr_sha256: sha256_hex(&bres.stderr),
                    snippet: "build gate timed out".to_string(),
                };
            }
            if bres.spawn_failed || matches!(bres.exit_code, 126 | 127 | 9009) {
                return MutantEvalEntry {
                    index: idx,
                    id: cand.id.clone(),
                    operator: cand.operator,
                    rel_path: cand.rel_path.clone(),
                    line: cand.line,
                    col: cand.col,
                    original: cand.original.clone(),
                    replacement: cand.replacement.clone(),
                    mutated_scope_sha256,
                    outcome: MutantOutcome::Unreadable,
                    exit_code: bres.exit_code,
                    stdout_sha256: sha256_hex(&bres.stdout),
                    stderr_sha256: sha256_hex(&bres.stderr),
                    snippet: "build gate unreadable".to_string(),
                };
            }
            if bres.exit_code != 0 {
                let stderr_s = String::from_utf8_lossy(&bres.stderr);
                return MutantEvalEntry {
                    index: idx,
                    id: cand.id.clone(),
                    operator: cand.operator,
                    rel_path: cand.rel_path.clone(),
                    line: cand.line,
                    col: cand.col,
                    original: cand.original.clone(),
                    replacement: cand.replacement.clone(),
                    mutated_scope_sha256,
                    outcome: MutantOutcome::CompileError,
                    exit_code: bres.exit_code,
                    stdout_sha256: sha256_hex(&bres.stdout),
                    stderr_sha256: sha256_hex(&bres.stderr),
                    snippet: stderr_s.lines().next().unwrap_or("compile error").chars().take(160).collect(),
                };
            }
        } else if cand.rel_path.to_ascii_lowercase().ends_with(".py") {
            let py_gate_cmd = format!(
                "python3 -B -c \"import ast, sys; ast.parse(open(sys.argv[1], 'rb').read(), sys.argv[1])\" \"{}\"",
                target_path.display().to_string().replace('"', "\\\"")
            );
            let pres = execute_shell_cmd_timed(
                &py_gate_cmd,
                work_cwd,
                opts.timeout_s,
                stdio_dir,
                &format!("m{idx}_pycompile"),
                opts.clean_env,
                &opts.allow_env,
            );
            if !pres.spawn_failed && !matches!(pres.exit_code, 126 | 127) && pres.exit_code != 0 {
                let stderr_s = String::from_utf8_lossy(&pres.stderr);
                return MutantEvalEntry {
                    index: idx,
                    id: cand.id.clone(),
                    operator: cand.operator,
                    rel_path: cand.rel_path.clone(),
                    line: cand.line,
                    col: cand.col,
                    original: cand.original.clone(),
                    replacement: cand.replacement.clone(),
                    mutated_scope_sha256,
                    outcome: MutantOutcome::CompileError,
                    exit_code: pres.exit_code,
                    stdout_sha256: sha256_hex(&pres.stdout),
                    stderr_sha256: sha256_hex(&pres.stderr),
                    snippet: stderr_s.lines().next().unwrap_or("py_compile syntax error").chars().take(160).collect(),
                };
            }
        }
    }

    // 2. Execute the REAL `subject.run` command against the mutated file.
    let rres = execute_shell_cmd_timed(
        run_cmd,
        work_cwd,
        opts.timeout_s,
        stdio_dir,
        &format!("m{idx}_run"),
        opts.clean_env,
        &opts.allow_env,
    );
    let stdout_sha256 = sha256_hex(&rres.stdout);
    let stderr_sha256 = sha256_hex(&rres.stderr);
    let stderr_s = String::from_utf8_lossy(&rres.stderr);
    let stdout_s = String::from_utf8_lossy(&rres.stdout);
    let snippet: String = stderr_s
        .lines()
        .next()
        .or_else(|| stdout_s.lines().next())
        .unwrap_or("")
        .chars()
        .take(160)
        .collect();

    let outcome = if rres.spawn_failed || matches!(rres.exit_code, 126 | 127 | 9009) {
        MutantOutcome::Unreadable
    } else if rres.timed_out {
        if opts.no_compile_gate {
            MutantOutcome::Killed
        } else {
            MutantOutcome::Timeout
        }
    } else if rres.exit_code == 0 {
        if detect_zero_tests_output(&stdout_s, &stderr_s).is_some() {
            MutantOutcome::Unreadable
        } else {
            MutantOutcome::Survived
        }
    } else if !opts.no_compile_gate
        && opts.build_cmd.is_none()
        && stderr_looks_like_compile_error(&stderr_s, &stdout_s)
    {
        MutantOutcome::CompileError
    } else {
        MutantOutcome::Killed
    };

    MutantEvalEntry {
        index: idx,
        id: cand.id.clone(),
        operator: cand.operator,
        rel_path: cand.rel_path.clone(),
        line: cand.line,
        col: cand.col,
        original: cand.original.clone(),
        replacement: cand.replacement.clone(),
        mutated_scope_sha256,
        outcome,
        exit_code: rres.exit_code,
        stdout_sha256,
        stderr_sha256,
        snippet,
    }
}

/// Automated clean-compiling source-mutation witnessing (`praxis observe --witness-mutate`).
///
/// Mutates declared `subject.scope` files using `praxis_tools::mutate::generate_mutants_pure`,
/// evaluates candidates in isolated per-worker worktrees (`--jobs N`, share-nothing via
/// `std::thread::scope`) or `--in-place-restore` (`jobs = 1` with RAII `Drop`), reduces
/// deterministically via `BTreeMap<usize, MutantEvalEntry>` (guaranteeing byte-identical witness
/// selection between `--jobs 1` and `--jobs N`), and appends an `Outcome::Red` witness record
/// ONLY when >= 1 clean-compiling mutant is genuinely killed by `subject.run`.
#[allow(clippy::too_many_arguments)]
pub fn observe_subject_witness_mutate(
    prog: &Program,
    subject_id: &str,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
    opts: &MutateWitnessOptions,
) -> Result<MutationWitnessReport, RunnerError> {
    if prog.relations.is_empty() {
        return Err(RunnerError::Error(
            "proposition must precede tool: refuse to run 'observe --witness-mutate' with 0 declared relations".to_string(),
        ));
    }

    let subj = prog
        .subject(subject_id)
        .ok_or_else(|| RunnerError::Error(format!("unknown subject '{subject_id}'")))?;

    if let Some(sid) = situation_id {
        if prog.situation(sid).is_none() {
            return Err(RunnerError::Error(format!("unknown situation '{sid}'")));
        }
    }

    let run_cmd = subj
        .run
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RunnerError::Error(format!(
                "subject '{}' has no executable 'run' command for --witness-mutate",
                subj.id
            ))
        })?;

    if subj.scope.is_empty() {
        return Err(RunnerError::Error(format!(
            "subject '{}' declares no 'scope' files — --witness-mutate requires declared scoped source files",
            subj.id
        )));
    }

    let scope_files = expand_subject_scope_and_anchors(base_dir, subj).map_err(RunnerError::Error)?;
    let baseline_scope_sha256 = compute_anchored_scope_sha256(&subj.anchors, &scope_files)
        .map_err(|e| RunnerError::Error(e.to_string()))?;

    let artifact_sha256 = match &subj.artifact {
        Some(art) => {
            let bytes = fs::read(base_dir.join(art)).map_err(|e| {
                RunnerError::Error(format!("artifact '{art}' missing/unreadable: {e}"))
            })?;
            sha256_hex(&bytes)
        }
        None => String::new(),
    };

    // Baseline check: unmodified tree MUST pass `subject.run` (Green) before mutating!
    let base_stdio_guard = TempDirGuard(next_temp_dir("praxis_mut_base"));
    let base_res = execute_shell_cmd_timed(
        run_cmd,
        cwd,
        opts.timeout_s,
        &base_stdio_guard.0,
        "baseline",
        opts.clean_env,
        &opts.allow_env,
    );
    verify_scope_unmodified(base_dir, subj, &baseline_scope_sha256)?;
    if base_res.spawn_failed || base_res.timed_out || base_res.exit_code != 0 {
        return Err(RunnerError::Error(format!(
            "witness-mutate rejected for subject '{}': baseline unmodified run did not exit 0 (exit_code={}, timed_out={})",
            subj.id, base_res.exit_code, base_res.timed_out
        )));
    }

    // Optional I25 incremental diff-focused mutation (`--diff-base <git-rev>`).
    let changed_lines = match opts.diff_base.as_deref() {
        Some(rev) => Some(collect_git_diff_changed_lines(base_dir, cwd, rev)?),
        None => None,
    };

    // Pure zero-I/O deterministic mutant generation.
    let mcfg = MutateConfig {
        operators: if opts.operators.is_empty() {
            MutOperator::all()
        } else {
            opts.operators.clone()
        },
        arid_filter: opts.arid_filter,
        max_mutants: opts.max_mutants.max(1),
        max_per_line: 2,
        seed: opts.seed,
        changed_lines,
    };
    let (candidates, arid_stats) = generate_mutants_pure(&scope_files, &mcfg);
    if candidates.is_empty() {
        return Err(RunnerError::Error(format!(
            "witness-mutate rejected for subject '{}': 0 candidate mutants generated across {} scoped file(s){}",
            subj.id,
            scope_files.len(),
            opts.diff_base
                .as_deref()
                .map(|r| format!(" (diff-base='{r}')"))
                .unwrap_or_default()
        )));
    }

    // Precompute deterministic `mutated_scope_sha256` for every candidate in memory.
    let mut cand_scope_hashes: Vec<String> = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let mut modified = scope_files.clone();
        modified.insert(cand.rel_path.clone(), cand.mutated_bytes.clone());
        cand_scope_hashes.push(compute_scope_sha256(&modified));
    }

    let mut reduced: BTreeMap<usize, MutantEvalEntry> = BTreeMap::new();

    if opts.in_place_restore {
        // Explicit `--in-place-restore` mode: single-threaded with RAII Drop guard per candidate.
        let stdio_guard = TempDirGuard(next_temp_dir("praxis_mut_inplace"));
        for (idx, cand) in candidates.iter().enumerate() {
            let entry = evaluate_single_mutant_in_dir(
                idx,
                cand,
                cand_scope_hashes[idx].clone(),
                base_dir,
                cwd,
                run_cmd,
                opts,
                &stdio_guard.0,
            );
            reduced.insert(idx, entry);
        }
    } else {
        // Default: Share-nothing isolated per-worker worktree copies via `std::thread::scope`.
        let effective_jobs = opts.jobs.max(1).min(candidates.len());
        let canon_base = fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
        let canon_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let (copy_root, rel_base, rel_cwd) = if canon_cwd.starts_with(&canon_base) {
            let rc = canon_cwd
                .strip_prefix(&canon_base)
                .unwrap_or_else(|_| Path::new(""))
                .to_path_buf();
            (canon_base.clone(), PathBuf::new(), rc)
        } else if canon_base.starts_with(&canon_cwd) {
            let rb = canon_base
                .strip_prefix(&canon_cwd)
                .unwrap_or_else(|_| Path::new(""))
                .to_path_buf();
            (canon_cwd.clone(), rb, PathBuf::new())
        } else {
            (canon_base.clone(), PathBuf::new(), PathBuf::new())
        };

        let worker_results: Vec<Result<Vec<MutantEvalEntry>, String>> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(effective_jobs);
            for wid in 0..effective_jobs {
                let candidates_ref = &candidates;
                let hashes_ref = &cand_scope_hashes;
                let copy_root_ref = &copy_root;
                let rel_base_ref = &rel_base;
                let rel_cwd_ref = &rel_cwd;
                handles.push(scope.spawn(move || -> Result<Vec<MutantEvalEntry>, String> {
                    let wt_guard = TempDirGuard(next_temp_dir(&format!("praxis_mut_w{wid}")));
                    let wt_dir = wt_guard.0.join("worktree");
                    let stdio_dir = wt_guard.0.join("stdio");
                    copy_worktree_iterative(copy_root_ref, &wt_dir)?;
                    let w_base = if rel_base_ref.as_os_str().is_empty() {
                        wt_dir.clone()
                    } else {
                        wt_dir.join(rel_base_ref)
                    };
                    let w_cwd = if rel_cwd_ref.as_os_str().is_empty() {
                        wt_dir.clone()
                    } else {
                        wt_dir.join(rel_cwd_ref)
                    };
                    let mut local = Vec::new();
                    for idx in (wid..candidates_ref.len()).step_by(effective_jobs) {
                        let entry = evaluate_single_mutant_in_dir(
                            idx,
                            &candidates_ref[idx],
                            hashes_ref[idx].clone(),
                            &w_base,
                            &w_cwd,
                            run_cmd,
                            opts,
                            &stdio_dir,
                        );
                        local.push(entry);
                    }
                    Ok(local)
                }));
            }
            let mut all = Vec::with_capacity(handles.len());
            for h in handles {
                match h.join() {
                    Ok(res) => all.push(res),
                    Err(_) => all.push(Err("mutation worker thread panicked".to_string())),
                }
            }
            all
        });

        for wres in worker_results {
            let entries = wres.map_err(RunnerError::Error)?;
            for e in entries {
                reduced.insert(e.index, e);
            }
        }
    }

    // Deterministic `BTreeMap` reduction (guarantees `--jobs 1` == `--jobs N`).
    let evaluations: Vec<MutantEvalEntry> = reduced.into_values().collect();
    let tested = evaluations.len();
    let killed = evaluations
        .iter()
        .filter(|e| e.outcome == MutantOutcome::Killed)
        .count();
    let survived = evaluations
        .iter()
        .filter(|e| e.outcome == MutantOutcome::Survived)
        .count();
    let compile_errors = evaluations
        .iter()
        .filter(|e| e.outcome == MutantOutcome::CompileError)
        .count();
    let timeouts = evaluations
        .iter()
        .filter(|e| e.outcome == MutantOutcome::Timeout)
        .count();

    // Collect localized surviving clean-compiling mutant diagnostics (`I24`).
    let survivors: Vec<SurvivedMutantInfo> = evaluations
        .iter()
        .filter(|e| e.outcome == MutantOutcome::Survived)
        .map(|e| {
            let source_line = scope_files
                .get(&e.rel_path)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .and_then(|txt| txt.lines().nth(e.line.saturating_sub(1)))
                .map(|l| l.trim().chars().take(120).collect())
                .unwrap_or_default();
            SurvivedMutantInfo {
                id: e.id.clone(),
                operator: e.operator,
                rel_path: e.rel_path.clone(),
                line: e.line,
                col: e.col,
                original: e.original.clone(),
                replacement: e.replacement.clone(),
                source_line,
            }
        })
        .collect();

    if let Some(report_path) = opts.survivor_report.as_deref() {
        let json = survivors_to_json(
            &subj.id,
            tested,
            killed,
            survived,
            compile_errors,
            timeouts,
            opts.diff_base.as_deref().unwrap_or(""),
            &survivors,
        );
        write_text_atomic(report_path, &json)?;
    }

    let Some(first_kill) = evaluations
        .iter()
        .find(|e| e.outcome == MutantOutcome::Killed)
    else {
        return Err(RunnerError::Error(format!(
            "witness-mutate rejected for subject '{}': 0/{} clean-compiling mutants killed (survived={}, compile_err={}, timeout={}) — vacuous or insensitive test suite cannot witness seen_red",
            subj.id, tested, survived, compile_errors, timeouts
        )));
    };

    let (target_log_file, shard_sid) = resolve_append_target(log_path, &subj.id);
    let (existing_epoch, mut existing) = read_single_file_for_append(&target_log_file, shard_sid)?;
    let (seq, prev_hash) = next_seq_and_prev_hash(existing_epoch.as_ref(), &existing);

    let rev = rev_override
        .map(|s| s.to_string())
        .or_else(|| {
            situation_id
                .and_then(|sid| prog.situation(sid))
                .and_then(|s| s.rev.clone())
        })
        .unwrap_or_else(|| detect_git_rev(cwd));

    let timestamp_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mw = MutationWitnessMeta {
        engine: "praxis-mut-v1".to_string(),
        operator: first_kill.operator.as_str().to_string(),
        target_file: first_kill.rel_path.clone(),
        line: first_kill.line,
        mutated_scope_sha256: first_kill.mutated_scope_sha256.clone(),
        tested,
        killed,
        survived,
        compile_errors,
        timeouts,
        diff_base: opts.diff_base.clone().unwrap_or_default(),
    };

    let note = format!(
        "witness-mutate: {} {} at {}:{} ({} -> {}), {}/{} killed (survived={}, compile_err={}, timeout={})",
        mw.engine,
        mw.operator,
        mw.target_file,
        mw.line,
        first_kill.original,
        first_kill.replacement,
        mw.killed,
        mw.tested,
        mw.survived,
        mw.compile_errors,
        mw.timeouts
    );

    let mut rec = ObservationRecord {
        seq,
        timestamp_s,
        subject_id: subj.id.clone(),
        subject_kind: subj.kind.as_str().to_string(),
        instrument: subj
            .instrument
            .clone()
            .unwrap_or_else(|| "shell".to_string()),
        situation_id: situation_id.unwrap_or("").to_string(),
        rev,
        command_sha256: sha256_hex(run_cmd.as_bytes()),
        artifact_sha256,
        scope_sha256: baseline_scope_sha256,
        kernel_build_id: PRAXIS_KERNEL_BUILD_ID.to_string(),
        slot: opts.slot.clone().unwrap_or_default(),
        env_mode: format_env_mode(opts.clean_env, &opts.allow_env),
        vacuous_reason: String::new(),
        mutation_witness: Some(mw),
        exit_code: first_kill.exit_code,
        outcome: Outcome::Red,
        stdout_sha256: first_kill.stdout_sha256.clone(),
        stderr_sha256: first_kill.stderr_sha256.clone(),
        prev_hash,
        record_hash: String::new(),
        hw_metrics: None,
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    existing.push(rec.clone());
    write_obs_log_atomic_with_epoch(&target_log_file, existing_epoch.as_ref(), &existing, shard_sid)?;

    Ok(MutationWitnessReport {
        record: rec,
        arid_stats,
        evaluations,
        survivors,
    })
}

/// Verify tamper-evident JSONL observation log chain and check against current `.px` spec.
pub fn replay_log(
    prog: &Program,
    log_path: &Path,
    base_dir: &Path,
    cwd: &Path,
    exec_verify: bool,
) -> Result<ReplayReport, RunnerError> {
    let records = read_and_verify_log(log_path)?;
    let mut items = Vec::with_capacity(records.len());

    for r in &records {
        let Some(subj) = prog.subject(&r.subject_id) else {
            return Err(RunnerError::Tamper(format!(
                "replay seq {}: subject '{}' was removed from .px spec",
                r.seq, r.subject_id
            )));
        };
        let cur_cmd_hash = sha256_hex(subj.run.as_deref().unwrap_or("").as_bytes());
        let cur_probe_fail_hash = subj
            .probe_fail
            .as_deref()
            .map(|p| sha256_hex(p.as_bytes()));
        let is_probe_fail_rec = cur_probe_fail_hash
            .as_deref()
            .map(|h| h == r.command_sha256)
            .unwrap_or(false);
        let is_adhoc_witness = cur_probe_fail_hash.is_none()
            && r.outcome == Outcome::Red
            && r.note.starts_with("witness-fail:");
        let command_matches_spec =
            cur_cmd_hash == r.command_sha256 || is_probe_fail_rec || is_adhoc_witness;

        let cur_art_hash = match &subj.artifact {
            Some(art) => fs::read(base_dir.join(art))
                .map(|b| sha256_hex(&b))
                .unwrap_or_default(),
            None => String::new(),
        };
        let artifact_matches_spec = cur_art_hash == r.artifact_sha256;

        let (cur_scope_files, cur_scope_hash) =
            compute_subject_live_scope_sha256(base_dir, subj).unwrap_or_default();

        let scope_matches_spec = if r.mutation_witness.is_some() {
            !cur_scope_hash.is_empty() && cur_scope_hash == r.scope_sha256
        } else {
            cur_scope_hash == r.scope_sha256
                || (r.outcome == Outcome::Red
                    && cur_cmd_hash == r.command_sha256
                    && (!subj.scope.is_empty() || !subj.anchors.is_empty()))
        };

        let (replayed_outcome, outcome_matches) = if exec_verify {
            if let Some(mw) = &r.mutation_witness {
                // Re-apply the recorded mutant in an isolated temp worktree and verify `subj.run` kills it.
                let mut replayed = Outcome::Unreadable;
                if let Some(op) = MutOperator::parse(&mw.operator) {
                    let mcfg = MutateConfig {
                        operators: vec![op],
                        arid_filter: false,
                        max_mutants: 0,
                        max_per_line: 16,
                        seed: 0,
                        changed_lines: None,
                    };
                    let (cands, _) = generate_mutants_pure(&cur_scope_files, &mcfg);
                    if let Some(cand) = cands.into_iter().find(|c| {
                        if c.rel_path != mw.target_file || c.line != mw.line {
                            return false;
                        }
                        let mut m = cur_scope_files.clone();
                        m.insert(c.rel_path.clone(), c.mutated_bytes.clone());
                        compute_scope_sha256(&m) == mw.mutated_scope_sha256
                    }) {
                        let wt_guard = TempDirGuard(next_temp_dir("praxis_replay_mut"));
                        let wt_dir = wt_guard.0.join("worktree");
                        let stdio_dir = wt_guard.0.join("stdio");
                        let canon_base =
                            fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
                        let canon_cwd =
                            fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
                        let copy_root = if canon_cwd.starts_with(&canon_base) {
                            canon_base.clone()
                        } else {
                            canon_cwd.clone()
                        };
                        if copy_worktree_iterative(&copy_root, &wt_dir).is_ok() {
                            let w_base = if canon_base.starts_with(&copy_root) {
                                wt_dir.join(
                                    canon_base
                                        .strip_prefix(&copy_root)
                                        .unwrap_or_else(|_| Path::new("")),
                                )
                            } else {
                                wt_dir.clone()
                            };
                            let w_cwd = if canon_cwd.starts_with(&copy_root) {
                                wt_dir.join(
                                    canon_cwd
                                        .strip_prefix(&copy_root)
                                        .unwrap_or_else(|_| Path::new("")),
                                )
                            } else {
                                wt_dir.clone()
                            };
                            let entry = evaluate_single_mutant_in_dir(
                                0,
                                &cand,
                                mw.mutated_scope_sha256.clone(),
                                &w_base,
                                &w_cwd,
                                subj.run.as_deref().unwrap_or(""),
                                &MutateWitnessOptions::default(),
                                &stdio_dir,
                            );
                            replayed = match entry.outcome {
                                MutantOutcome::Killed => Outcome::Red,
                                MutantOutcome::Survived => Outcome::Green,
                                _ => Outcome::Unreadable,
                            };
                        }
                    }
                }
                (Some(replayed), Some(replayed == r.outcome))
            } else {
                let cmd = if is_probe_fail_rec {
                    subj.probe_fail.as_deref().unwrap_or("")
                } else {
                    subj.run.as_deref().unwrap_or("")
                };
                let (_, out, _, _, _, _) = if cmd.trim().is_empty() {
                    (
                        -1,
                        Outcome::Unreadable,
                        String::new(),
                        String::new(),
                        String::new(),
                        String::new(),
                    )
                } else {
                    execute_shell_cmd(cmd, cwd, false, &[])
                };
                (Some(out), Some(out == r.outcome))
            }
        } else {
            (None, None)
        };

        items.push(ReplayItem {
            seq: r.seq,
            subject_id: r.subject_id.clone(),
            recorded_outcome: r.outcome,
            replayed_outcome,
            command_matches_spec,
            artifact_matches_spec,
            scope_matches_spec,
            outcome_matches,
        });
    }

    Ok(ReplayReport {
        total_records: records.len(),
        chain_intact: true,
        items,
    })
}

/// Read and cryptographically verify either a legacy `.obs.jsonl` file (with optional epoch checkpoint)
/// or a per-subject sharded `.praxis/obs/` directory of `<subject_id>.jsonl` files.
pub fn read_and_verify_log_with_meta(
    log_path: &Path,
) -> Result<(Vec<ObservationRecord>, Vec<EpochCheckpointMeta>, String), RunnerError> {
    if log_path.is_dir() {
        let mut shards: BTreeMap<String, String> = BTreeMap::new();
        let entries = fs::read_dir(log_path).map_err(|e| {
            RunnerError::Error(format!("cannot read obs dir '{}': {e}", log_path.display()))
        })?;
        for entry in entries {
            let entry =
                entry.map_err(|e| RunnerError::Error(format!("obs dir entry error: {e}")))?;
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if let Some(sid) = name.strip_suffix(".jsonl") {
                        let raw = fs::read_to_string(&p).map_err(|e| {
                            RunnerError::Error(format!(
                                "cannot read obs shard '{}': {e}",
                                p.display()
                            ))
                        })?;
                        shards.insert(sid.to_string(), raw);
                    }
                }
            }
        }
        let shard_count = shards.len();
        let (recs, epochs) = parse_and_verify_obs_shards(&shards)
            .map_err(|e| RunnerError::Tamper(e.to_string()))?;
        let status = if epochs.is_empty() {
            format!("verified_sharded({} records, {} shards)", recs.len(), shard_count)
        } else {
            format!(
                "verified_sharded({} records, {} shards, {} compacted)",
                recs.len(),
                shard_count,
                epochs.len()
            )
        };
        Ok((recs, epochs, status))
    } else {
        let content = fs::read_to_string(log_path).map_err(|e| {
            RunnerError::Error(format!("cannot read log '{}': {e}", log_path.display()))
        })?;
        let (recs, ec) = parse_and_verify_obs_jsonl_with_meta(&content)
            .map_err(|e| RunnerError::Tamper(e.to_string()))?;
        let epochs: Vec<EpochCheckpointMeta> = ec.into_iter().collect();
        let status = if epochs.is_empty() {
            format!("verified({} records)", recs.len())
        } else {
            format!("verified({} records, compacted)", recs.len())
        };
        Ok((recs, epochs, status))
    }
}

pub fn read_and_verify_log(log_path: &Path) -> Result<Vec<ObservationRecord>, RunnerError> {
    let (recs, _, _) = read_and_verify_log_with_meta(log_path)?;
    Ok(recs)
}

/// Summary of `praxis obs migrate`: splitting a legacy `.obs.jsonl` into per-subject sharded logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsMigrateSummary {
    pub source_path: String,
    pub output_dir: String,
    pub source_records: usize,
    pub shards_written: usize,
    pub shard_counts: BTreeMap<String, usize>,
}

impl ObsMigrateSummary {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "OBS_MIGRATE source={} out_dir={} records={} shards={}",
            self.source_path, self.output_dir, self.source_records, self.shards_written
        )];
        for (sid, count) in &self.shard_counts {
            lines.push(format!("  - {sid}.jsonl: {count} record(s)"));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let shards_j: Vec<String> = self
            .shard_counts
            .iter()
            .map(|(k, v)| format!("\"{}\":{}", escape_str(k), v))
            .collect();
        format!(
            "{{\"source_path\":\"{}\",\"output_dir\":\"{}\",\"source_records\":{},\"shards_written\":{},\"shard_counts\":{{{}}}}}",
            escape_str(&self.source_path),
            escape_str(&self.output_dir),
            self.source_records,
            self.shards_written,
            shards_j.join(",")
        )
    }
}

/// Migrate a verified legacy monolithic `.obs.jsonl` into per-subject sharded `<out_dir>/<subject_id>.jsonl`
/// chains (each re-chained cleanly from `GENESIS_HASH` with read-back verification).
pub fn migrate_obs_log_to_shards(
    legacy_log: &Path,
    out_dir: &Path,
) -> Result<ObsMigrateSummary, RunnerError> {
    let (records, _, _) = read_and_verify_log_with_meta(legacy_log)?;
    let mut grouped: BTreeMap<String, Vec<ObservationRecord>> = BTreeMap::new();
    for r in &records {
        grouped.entry(r.subject_id.clone()).or_default().push(r.clone());
    }
    fs::create_dir_all(out_dir).map_err(|e| {
        RunnerError::Error(format!(
            "cannot create sharded obs dir '{}': {e}",
            out_dir.display()
        ))
    })?;
    let mut shard_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (sid, mut recs) in grouped {
        let mut prev = GENESIS_HASH.to_string();
        for (idx, r) in recs.iter_mut().enumerate() {
            r.seq = idx;
            r.prev_hash = prev;
            r.record_hash = compute_record_hash(r);
            prev = r.record_hash.clone();
        }
        let target = shard_file_path(out_dir, &sid);
        write_obs_log_atomic_with_epoch(&target, None, &recs, Some(&sid))?;
        shard_counts.insert(sid, recs.len());
    }
    Ok(ObsMigrateSummary {
        source_path: legacy_log.display().to_string(),
        output_dir: out_dir.display().to_string(),
        source_records: records.len(),
        shards_written: shard_counts.len(),
        shard_counts,
    })
}

/// Per-file result of `praxis obs compact`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsCompactFileResult {
    pub path: String,
    pub archive_path: Option<String>,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub archived_records: usize,
    pub retained_records: usize,
}

/// Summary of `praxis obs compact`: lossless epoch-checkpoint archival keeping retained tail hashes intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsCompactSummary {
    pub target_path: String,
    pub keep_tail: usize,
    pub files_processed: usize,
    pub files_compacted: usize,
    pub total_archived_records: usize,
    pub total_retained_records: usize,
    pub total_before_bytes: u64,
    pub total_after_bytes: u64,
    pub results: Vec<ObsCompactFileResult>,
}

impl ObsCompactSummary {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "OBS_COMPACT target={} keep_tail={} files={}/{} archived={} retained={} bytes={}->{}",
            self.target_path,
            self.keep_tail,
            self.files_compacted,
            self.files_processed,
            self.total_archived_records,
            self.total_retained_records,
            self.total_before_bytes,
            self.total_after_bytes
        )];
        for r in &self.results {
            let arch = r
                .archive_path
                .as_deref()
                .map(|a| format!(" archive={a}"))
                .unwrap_or_default();
            lines.push(format!(
                "  - {}: archived={} retained={} bytes={}->{}{}",
                r.path, r.archived_records, r.retained_records, r.before_bytes, r.after_bytes, arch
            ));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .results
            .iter()
            .map(|r| {
                let arch = match &r.archive_path {
                    Some(a) => format!("\"{}\"", escape_str(a)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"path\":\"{}\",\"archive_path\":{},\"before_bytes\":{},\"after_bytes\":{},\"archived_records\":{},\"retained_records\":{}}}",
                    escape_str(&r.path),
                    arch,
                    r.before_bytes,
                    r.after_bytes,
                    r.archived_records,
                    r.retained_records
                )
            })
            .collect();
        format!(
            "{{\"target_path\":\"{}\",\"keep_tail\":{},\"files_processed\":{},\"files_compacted\":{},\"total_archived_records\":{},\"total_retained_records\":{},\"total_before_bytes\":{},\"total_after_bytes\":{},\"results\":[{}]}}",
            escape_str(&self.target_path),
            self.keep_tail,
            self.files_processed,
            self.files_compacted,
            self.total_archived_records,
            self.total_retained_records,
            self.total_before_bytes,
            self.total_after_bytes,
            items.join(",")
        )
    }
}

fn compact_single_obs_file(
    file_path: &Path,
    expected_shard_subject: Option<&str>,
    keep_tail: usize,
) -> Result<ObsCompactFileResult, RunnerError> {
    let before_bytes = fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);
    let (existing_epoch, records) = read_single_file_for_append(file_path, expected_shard_subject)?;
    let keep = keep_tail.max(1);
    if records.len() <= keep {
        return Ok(ObsCompactFileResult {
            path: file_path.display().to_string(),
            archive_path: None,
            before_bytes,
            after_bytes: before_bytes,
            archived_records: 0,
            retained_records: records.len(),
        });
    }

    // Never archive the latest non-vacuous Green record or latest Red/mutation-witness
    // record for any (subject_id, slot), since active claims depend on them.
    let mut latest_green_by_key: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut latest_red_by_key: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (idx, rec) in records.iter().enumerate() {
        let key = (rec.subject_id.as_str(), rec.slot.as_str());
        if rec.outcome == Outcome::Green && rec.vacuous_reason.is_empty() {
            latest_green_by_key.insert(key, idx);
        } else if rec.outcome == Outcome::Red || rec.mutation_witness.is_some() {
            latest_red_by_key.insert(key, idx);
        }
    }

    let mut split_at = records.len() - keep;
    for &idx in latest_green_by_key.values() {
        if idx < split_at {
            split_at = idx;
        }
    }
    for &idx in latest_red_by_key.values() {
        if idx < split_at {
            split_at = idx;
        }
    }
    if split_at == 0 {
        return Ok(ObsCompactFileResult {
            path: file_path.display().to_string(),
            archive_path: None,
            before_bytes,
            after_bytes: before_bytes,
            archived_records: 0,
            retained_records: records.len(),
        });
    }

    let archived = &records[..split_at];
    let retained = &records[split_at..];
    let last_archived = archived.last().unwrap();

    let mut archive_buf = String::new();
    if let Some(ec) = &existing_epoch {
        archive_buf.push_str(&epoch_checkpoint_to_json(ec));
        archive_buf.push('\n');
    }
    for r in archived {
        archive_buf.push_str(&record_to_json(r));
        archive_buf.push('\n');
    }
    let archive_sha256 = sha256_hex(archive_buf.as_bytes());

    let parent = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("obs");
    let archive_fname = format!("{stem}.epoch_{}.jsonl", last_archived.seq);
    let archive_dir = parent.join("archives");
    let archive_full = archive_dir.join(&archive_fname);
    write_text_atomic(&archive_full, &archive_buf)?;

    let new_epoch = EpochCheckpointMeta {
        subject_id: expected_shard_subject.unwrap_or("").to_string(),
        archived_count: existing_epoch
            .as_ref()
            .map(|e| e.archived_count)
            .unwrap_or(0)
            .saturating_add(archived.len()),
        archived_head_hash: last_archived.record_hash.clone(),
        archived_seq_start: existing_epoch
            .as_ref()
            .map(|e| e.archived_seq_start)
            .unwrap_or(archived[0].seq),
        archived_seq_end: last_archived.seq,
        archive_sha256,
    };

    write_obs_log_atomic_with_epoch(file_path, Some(&new_epoch), retained, expected_shard_subject)?;
    let after_bytes = fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);

    Ok(ObsCompactFileResult {
        path: file_path.display().to_string(),
        archive_path: Some(archive_full.display().to_string()),
        before_bytes,
        after_bytes,
        archived_records: archived.len(),
        retained_records: retained.len(),
    })
}

/// Compact either a single `.obs.jsonl` file or every `<subject_id>.jsonl` shard in a directory,
/// archiving historical prefix records and emitting a leading `EpochCheckpointMeta` header so
/// every retained tail record keeps its exact original `record_hash`.
pub fn compact_obs_log_or_dir(
    target_path: &Path,
    keep_tail: usize,
) -> Result<ObsCompactSummary, RunnerError> {
    let keep = keep_tail.max(1);
    let mut results = Vec::new();
    if target_path.is_dir() {
        let mut shard_files: BTreeMap<String, PathBuf> = BTreeMap::new();
        let entries = fs::read_dir(target_path).map_err(|e| {
            RunnerError::Error(format!(
                "cannot read obs dir '{}': {e}",
                target_path.display()
            ))
        })?;
        for entry in entries {
            let entry =
                entry.map_err(|e| RunnerError::Error(format!("obs dir entry error: {e}")))?;
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if let Some(sid) = name.strip_suffix(".jsonl") {
                        shard_files.insert(sid.to_string(), p);
                    }
                }
            }
        }
        for (sid, p) in shard_files {
            results.push(compact_single_obs_file(&p, Some(&sid), keep)?);
        }
    } else if target_path.exists() {
        results.push(compact_single_obs_file(target_path, None, keep)?);
    } else {
        return Err(RunnerError::Error(format!(
            "observation log/directory '{}' does not exist",
            target_path.display()
        )));
    }

    let files_processed = results.len();
    let files_compacted = results.iter().filter(|r| r.archived_records > 0).count();
    let total_archived_records = results.iter().map(|r| r.archived_records).sum();
    let total_retained_records = results.iter().map(|r| r.retained_records).sum();
    let total_before_bytes = results.iter().map(|r| r.before_bytes).sum();
    let total_after_bytes = results.iter().map(|r| r.after_bytes).sum();

    Ok(ObsCompactSummary {
        target_path: target_path.display().to_string(),
        keep_tail: keep,
        files_processed,
        files_compacted,
        total_archived_records,
        total_retained_records,
        total_before_bytes,
        total_after_bytes,
        results,
    })
}

/// Summary of post-hoc stale-only batch observation (`praxis observe <spec.px> --stale`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleBatchSummary {
    pub total_executable: usize,
    pub skipped_fresh: usize,
    pub skipped_retired: usize,
    pub observed: usize,
    pub green: usize,
    pub red: usize,
    pub unreadable_or_error: usize,
    pub skipped_subjects: Vec<String>,
    pub entries: Vec<InPartEntry>,
}

/// Post-hoc batch acceptance (`praxis observe <spec.px> --stale`):
/// skips subjects whose latest verified observation record already matches live
/// `(command_sha256, artifact_sha256, scope_sha256)` (plus slot/clean-env constraints)
/// and subjects governed exclusively by retired `tier=task` relations; re-observes
/// only stale or unobserved subjects in one non-avalanche pass.
#[allow(clippy::too_many_arguments)]
pub fn observe_stale_subjects(
    prog: &Program,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
    run_opts: &ObserveRunOptions,
    witness_fail: bool,
) -> Result<StaleBatchSummary, RunnerError> {
    if prog.relations.is_empty() {
        return Err(RunnerError::Error(
            "proposition must precede tool: refuse to run 'observe --stale' with 0 declared relations".to_string(),
        ));
    }

    let existing_records = if log_path.exists() {
        read_and_verify_log(log_path)?
    } else {
        Vec::new()
    };

    // Identify subjects referenced exclusively by retired `tier=task` relations.
    let mut active_ref_subjects: BTreeSet<&str> = BTreeSet::new();
    let mut retired_ref_subjects: BTreeSet<&str> = BTreeSet::new();
    for c in &prog.claims {
        if let Some(sid) = c.subject.as_deref() {
            if let Some(rel) = prog.relation(&c.relation) {
                if rel.tier == ContractTier::Task && rel.status == ContractStatus::Retired {
                    retired_ref_subjects.insert(sid);
                } else {
                    active_ref_subjects.insert(sid);
                }
            }
        }
    }

    let mut summary = StaleBatchSummary {
        total_executable: 0,
        skipped_fresh: 0,
        skipped_retired: 0,
        observed: 0,
        green: 0,
        red: 0,
        unreadable_or_error: 0,
        skipped_subjects: Vec::new(),
        entries: Vec::new(),
    };

    for subj in &prog.subjects {
        let Some(run_cmd) = subj.run.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        summary.total_executable += 1;

        if retired_ref_subjects.contains(subj.id.as_str())
            && !active_ref_subjects.contains(subj.id.as_str())
        {
            summary.skipped_retired += 1;
            summary.skipped_subjects.push(format!("{}(retired)", subj.id));
            continue;
        }

        let cur_cmd_sha = sha256_hex(run_cmd.as_bytes());
        let cur_art_sha = match &subj.artifact {
            Some(art) => fs::read(base_dir.join(art))
                .map(|b| sha256_hex(&b))
                .unwrap_or_default(),
            None => String::new(),
        };
        let cur_scope_sha = compute_subject_live_scope_sha256(base_dir, subj)
            .map(|(_, h)| h)
            .unwrap_or_default();

        let has_fresh_green = existing_records.iter().rev().any(|r| {
            let slot_ok = match &run_opts.slot {
                Some(s) => r.slot == *s,
                None => true,
            };
            let env_ok = !run_opts.clean_env || r.env_mode.starts_with("clean");
            r.subject_id == subj.id
                && r.outcome == Outcome::Green
                && r.vacuous_reason.is_empty()
                && r.command_sha256 == cur_cmd_sha
                && r.artifact_sha256 == cur_art_sha
                && r.scope_sha256 == cur_scope_sha
                && slot_ok
                && env_ok
        });

        let needs_red = witness_fail
            && subj
                .probe_fail
                .as_deref()
                .map(|p| !p.trim().is_empty())
                .unwrap_or(false);
        let has_fresh_red = if !needs_red {
            true
        } else {
            let probe_sha = sha256_hex(subj.probe_fail.as_deref().unwrap_or("").as_bytes());
            existing_records.iter().rev().any(|r| {
                let slot_ok = match &run_opts.slot {
                    Some(s) => r.slot == *s,
                    None => true,
                };
                let env_ok = !run_opts.clean_env || r.env_mode.starts_with("clean");
                r.subject_id == subj.id
                    && r.outcome == Outcome::Red
                    && r.command_sha256 == probe_sha
                    && r.artifact_sha256 == cur_art_sha
                    && r.scope_sha256 == cur_scope_sha
                    && slot_ok
                    && env_ok
            })
        };

        if has_fresh_green && has_fresh_red {
            summary.skipped_fresh += 1;
            summary.skipped_subjects.push(subj.id.clone());
            continue;
        }

        summary.observed += 1;
        if needs_red && !has_fresh_red {
            let _ = observe_subject_witness_fail_with_options(
                prog,
                &subj.id,
                None,
                None,
                rev_override,
                base_dir,
                cwd,
                log_path,
                run_opts,
            );
        }
        match observe_subject_with_options(
            prog,
            &subj.id,
            None,
            rev_override,
            base_dir,
            cwd,
            log_path,
            run_opts,
        ) {
            Ok(rec) => {
                match rec.outcome {
                    Outcome::Green => summary.green += 1,
                    Outcome::Red => summary.red += 1,
                    Outcome::Unreadable => summary.unreadable_or_error += 1,
                }
                summary.entries.push(InPartEntry {
                    subject_id: subj.id.clone(),
                    ok: rec.outcome == Outcome::Green,
                    outcome: Some(rec.outcome),
                    record_hash: Some(rec.record_hash),
                    error: None,
                });
            }
            Err(RunnerError::Tamper(msg)) => return Err(RunnerError::Tamper(msg)),
            Err(RunnerError::Error(msg)) => {
                summary.unreadable_or_error += 1;
                summary.entries.push(InPartEntry {
                    subject_id: subj.id.clone(),
                    ok: false,
                    outcome: None,
                    record_hash: None,
                    error: Some(msg),
                });
            }
        }
    }

    Ok(summary)
}

/// Summary of controlled claim observation syncing across a `.px` entry file and its `import`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncApplyReport {
    pub updated_files: Vec<String>,
    pub updated_claims: Vec<SyncClaimUpdate>,
    pub skipped_sorry_claims: Vec<String>,
    pub pin_invariant_verified: bool,
}

impl SyncApplyReport {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "SYNC_CLAIMS files={} updated_claims={} skipped_sorry={} pin_invariant=OK",
            self.updated_files.len(),
            self.updated_claims.len(),
            self.skipped_sorry_claims.len()
        )];
        for u in &self.updated_claims {
            let sr = u
                .new_seen_red
                .as_deref()
                .map(|s| format!(" seen_red={s}"))
                .unwrap_or_default();
            let rv = u
                .new_rev
                .as_deref()
                .map(|s| format!(" rev={s}"))
                .unwrap_or_default();
            lines.push(format!(
                "  [synced] {} (for {}): obs_hash={}{}{}",
                u.claim_id, u.relation_id, u.new_obs_hash, sr, rv
            ));
        }
        for s in &self.skipped_sorry_claims {
            lines.push(format!(
                "  [kept-sorry] {s} (never auto-upgraded by --sync-claims)"
            ));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let files_j: Vec<String> = self
            .updated_files
            .iter()
            .map(|f| format!("\"{}\"", escape_str(f)))
            .collect();
        let claims_j: Vec<String> = self
            .updated_claims
            .iter()
            .map(|u| {
                let sr = match &u.new_seen_red {
                    Some(v) => format!("\"{}\"", escape_str(v)),
                    None => "null".to_string(),
                };
                let rv = match &u.new_rev {
                    Some(v) => format!("\"{}\"", escape_str(v)),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"claim_id\":\"{}\",\"relation_id\":\"{}\",\"obs_hash\":\"{}\",\"seen_red\":{},\"rev\":{}}}",
                    escape_str(&u.claim_id),
                    escape_str(&u.relation_id),
                    escape_str(&u.new_obs_hash),
                    sr,
                    rv
                )
            })
            .collect();
        let skipped_j: Vec<String> = self
            .skipped_sorry_claims
            .iter()
            .map(|s| format!("\"{}\"", escape_str(s)))
            .collect();
        format!(
            "{{\"updated_files\":[{}],\"updated_claims\":[{}],\"skipped_sorry_claims\":[{}],\"pin_invariant_verified\":{}}}",
            files_j.join(","),
            claims_j.join(","),
            skipped_j.join(","),
            self.pin_invariant_verified
        )
    }
}

/// Sync `obs_hash`, optional `seen_red`, and `rev` on existing `outcome=green` claims across
/// `px_file` and its transitive `import`ed `.px` modules using verified records from `log_path`.
///
/// Guarantees:
/// - Never upgrades `sorry` / `hole` claims.
/// - Never modifies `.pins`.
/// - Re-parses and re-links all proposed `.px` files in memory and runs
///   `verify_sync_pin_invariance(&old_prog, &new_prog)` BEFORE writing any byte to disk;
///   aborts with `RunnerError::Tamper("E_SYNC_CLAIMS_PIN_DRIFT: ...")` on any 1-bit pin drift.
pub fn sync_claims_from_log(
    px_file: &Path,
    log_path: &Path,
    subject_filter: &[String],
) -> Result<SyncApplyReport, RunnerError> {
    let records = read_and_verify_log(log_path)?;
    let filter_set: BTreeSet<&str> = subject_filter.iter().map(|s| s.as_str()).collect();

    // Collect latest green record (and latest red record) per target subject.
    let mut latest_green: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut latest_red: BTreeMap<String, String> = BTreeMap::new();
    for r in &records {
        if !filter_set.is_empty() && !filter_set.contains(r.subject_id.as_str()) {
            continue;
        }
        let short_hash = r.record_hash[..r.record_hash.len().min(12)].to_string();
        match r.outcome {
            Outcome::Green => {
                latest_green.insert(r.subject_id.clone(), (short_hash, r.rev.clone()));
            }
            Outcome::Red => {
                latest_red.insert(r.subject_id.clone(), short_hash);
            }
            Outcome::Unreadable => {}
        }
    }

    let (old_prog, _hist, order, raw_sources) =
        crate::load_from_path_with_sources(px_file).map_err(RunnerError::Error)?;
    let base_dir = px_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let entry_name = px_file
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| {
            RunnerError::Error(format!("cannot determine filename for '{}'", px_file.display()))
        })?;
    let entry_key = crate::module::normalize_module_key(&entry_name).map_err(RunnerError::Error)?;

    let mut proposed_sources = raw_sources.clone();
    let mut updated_files = Vec::new();
    let mut updated_claims = Vec::new();
    let mut skipped_sorry_set: BTreeSet<String> = BTreeSet::new();

    for key in &order {
        let Some(orig_src) = raw_sources.get(key) else {
            continue;
        };
        let mut cur_src = orig_src.clone();
        for (sid, (green_hash, rev)) in &latest_green {
            let red_opt = latest_red.get(sid).map(|s| s.as_str());
            let rev_opt = if rev.is_empty() {
                None
            } else {
                Some(rev.as_str())
            };
            let res = sync_claim_observations_in_source(&cur_src, sid, green_hash, red_opt, rev_opt)
                .map_err(RunnerError::Error)?;
            cur_src = res.patched_source;
            for u in res.updates {
                updated_claims.push(u);
            }
            for s in res.skipped_sorry_claims {
                skipped_sorry_set.insert(s);
            }
        }
        if cur_src != *orig_src {
            proposed_sources.insert(key.clone(), cur_src);
            updated_files.push(key.clone());
        }
    }

    let skipped_sorry_claims: Vec<String> = skipped_sorry_set.into_iter().collect();

    if updated_files.is_empty() {
        return Ok(SyncApplyReport {
            updated_files,
            updated_claims,
            skipped_sorry_claims,
            pin_invariant_verified: true,
        });
    }

    // Fail-closed read-back & cryptographic pin-invariance guard BEFORE writing any file!
    let (new_prog, _, _) = crate::module::load_linked_pure(&entry_key, &proposed_sources)
        .map_err(|e| RunnerError::Error(format!("--sync-claims produced unparseable spec: {e}")))?;
    verify_sync_pin_invariance(&old_prog, &new_prog).map_err(RunnerError::Tamper)?;

    // Atomic temp-write + rename for each modified .px module.
    for key in &updated_files {
        let target_path = if key == &entry_key {
            px_file.to_path_buf()
        } else {
            base_dir.join(key)
        };
        let content = proposed_sources
            .get(key)
            .ok_or_else(|| RunnerError::Error(format!("internal sync missing key '{key}'")))?;
        let tmp_path = PathBuf::from(format!(
            "{}.sync_tmp.{}",
            target_path.display(),
            std::process::id()
        ));
        fs::write(&tmp_path, content.as_bytes()).map_err(|e| {
            RunnerError::Error(format!("cannot write sync temp '{}': {e}", tmp_path.display()))
        })?;
        fs::rename(&tmp_path, &target_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            RunnerError::Error(format!(
                "cannot atomically replace '{}': {e}",
                target_path.display()
            ))
        })?;
    }

    Ok(SyncApplyReport {
        updated_files,
        updated_claims,
        skipped_sorry_claims,
        pin_invariant_verified: true,
    })
}
