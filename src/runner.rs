//! Module 8 (`runner`): Thin Declarative Observation & Reproducible Replay Bridge.
//!
//! Uses `praxis_kernel::obs` for cryptographic SHA-256 hash chaining and performs
//! AnTT-style `write_temp -> read_back(parse_and_verify_obs_jsonl) -> atomic rename`
//! on every log mutation so `.obs.jsonl` is guaranteed decoder-verified on disk.

pub use praxis_kernel::obs::{
    compute_record_hash, compute_scope_sha256, parse_and_verify_obs_jsonl, parse_record_json,
    record_to_json, ObsChainError, ObservationRecord, GENESIS_HASH,
};

use crate::history::sha256_hex;
use crate::ir::{Outcome, Program, SubjectKind};
use crate::praxis::{expand_scope_files, lean_source_contains_sorry};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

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

fn execute_shell_cmd(cmd: &str, cwd: &Path) -> (i32, Outcome, String, String, String) {
    #[cfg(windows)]
    let output = Command::new("cmd")
        .args(["/C", cmd])
        .current_dir(cwd)
        .output();
    #[cfg(not(windows))]
    let output = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .output();
    match output {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let outcome = match out.status.code() {
                Some(0) => Outcome::Green,
                Some(126) | Some(127) | Some(9009) | None => Outcome::Unreadable,
                Some(_) => Outcome::Red,
            };
            let out_hash = sha256_hex(&out.stdout);
            let err_hash = sha256_hex(&out.stderr);
            let stderr_s = String::from_utf8_lossy(&out.stderr);
            let stdout_s = String::from_utf8_lossy(&out.stdout);
            let snippet = stderr_s
                .lines()
                .next()
                .or_else(|| stdout_s.lines().next())
                .unwrap_or("")
                .chars()
                .take(160)
                .collect();
            (code, outcome, out_hash, err_hash, snippet)
        }
        Err(e) => (
            -1,
            Outcome::Unreadable,
            sha256_hex(b""),
            sha256_hex(e.to_string().as_bytes()),
            format!("spawn failed: {e}"),
        ),
    }
}

/// Write an `.obs.jsonl` file via `write_temp -> read_back(parse_and_verify_obs_jsonl) -> atomic rename`.
fn write_obs_log_atomic(
    log_path: &Path,
    records: &[ObservationRecord],
) -> Result<(), RunnerError> {
    let mut buf = String::new();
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
    let verified = parse_and_verify_obs_jsonl(&back).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RunnerError::Error(format!("read_back chain verification failed: {e}"))
    })?;
    if verified != records {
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

    let mut existing = if log_path.exists() {
        read_and_verify_log(log_path)?
    } else {
        Vec::new()
    };
    let seq = existing.len();
    let prev_hash = existing
        .last()
        .map(|r| r.record_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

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

    let scope_sha256 = if subj.scope.is_empty() {
        String::new()
    } else {
        let files = expand_scope_files(base_dir, &subj.scope).map_err(RunnerError::Error)?;
        compute_scope_sha256(&files)
    };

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

    let (exit_code, outcome, stdout_sha256, stderr_sha256, note) =
        if let Some(reason) = artifact_unreadable_reason {
            (
                -1,
                Outcome::Unreadable,
                sha256_hex(b""),
                sha256_hex(reason.as_bytes()),
                reason,
            )
        } else if cmd.trim().is_empty() {
            (
                -1,
                Outcome::Unreadable,
                sha256_hex(b""),
                sha256_hex(b"no run command"),
                "subject has no executable 'run' command".to_string(),
            )
        } else {
            execute_shell_cmd(cmd, cwd)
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
        exit_code,
        outcome,
        stdout_sha256,
        stderr_sha256,
        prev_hash,
        record_hash: String::new(),
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    existing.push(rec.clone());
    write_obs_log_atomic(log_path, &existing)?;

    Ok(rec)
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

    let mut existing = if log_path.exists() {
        read_and_verify_log(log_path)?
    } else {
        Vec::new()
    };
    let seq = existing.len();
    let prev_hash = existing
        .last()
        .map(|r| r.record_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let artifact_sha256 = match &subj.artifact {
        Some(art) => {
            let bytes = fs::read(base_dir.join(art)).map_err(|e| {
                RunnerError::Error(format!("artifact '{art}' missing/unreadable: {e}"))
            })?;
            sha256_hex(&bytes)
        }
        None => String::new(),
    };

    let scope_sha256 = if subj.scope.is_empty() {
        String::new()
    } else {
        let files = expand_scope_files(base_dir, &subj.scope).map_err(RunnerError::Error)?;
        compute_scope_sha256(&files)
    };

    let rev = rev_override
        .map(|s| s.to_string())
        .or_else(|| {
            situation_id
                .and_then(|sid| prog.situation(sid))
                .and_then(|s| s.rev.clone())
        })
        .unwrap_or_else(|| detect_git_rev(cwd));

    let (exit_code, outcome, stdout_sha256, stderr_sha256, snippet) =
        execute_shell_cmd(fail_cmd, cwd);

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
        exit_code,
        outcome,
        stdout_sha256,
        stderr_sha256,
        prev_hash,
        record_hash: String::new(),
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    existing.push(rec.clone());
    write_obs_log_atomic(log_path, &existing)?;

    Ok(rec)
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
        let is_adhoc_witness =
            cur_probe_fail_hash.is_none() && r.outcome == Outcome::Red && r.note.starts_with("witness-fail:");
        let command_matches_spec =
            cur_cmd_hash == r.command_sha256 || is_probe_fail_rec || is_adhoc_witness;

        let cur_art_hash = match &subj.artifact {
            Some(art) => fs::read(base_dir.join(art))
                .map(|b| sha256_hex(&b))
                .unwrap_or_default(),
            None => String::new(),
        };
        let artifact_matches_spec = cur_art_hash == r.artifact_sha256;

        let cur_scope_hash = if subj.scope.is_empty() {
            String::new()
        } else {
            expand_scope_files(base_dir, &subj.scope)
                .map(|f| compute_scope_sha256(&f))
                .unwrap_or_default()
        };
        let scope_matches_spec = cur_scope_hash == r.scope_sha256
            || (r.outcome == Outcome::Red
                && cur_cmd_hash == r.command_sha256
                && !subj.scope.is_empty());

        let (replayed_outcome, outcome_matches) = if exec_verify {
            let cmd = if is_probe_fail_rec {
                subj.probe_fail.as_deref().unwrap_or("")
            } else {
                subj.run.as_deref().unwrap_or("")
            };
            let (_, out, _, _, _) = if cmd.trim().is_empty() {
                (
                    -1,
                    Outcome::Unreadable,
                    String::new(),
                    String::new(),
                    String::new(),
                )
            } else {
                execute_shell_cmd(cmd, cwd)
            };
            (Some(out), Some(out == r.outcome))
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

pub fn read_and_verify_log(log_path: &Path) -> Result<Vec<ObservationRecord>, RunnerError> {
    let content = fs::read_to_string(log_path)
        .map_err(|e| RunnerError::Error(format!("cannot read log '{}': {e}", log_path.display())))?;
    parse_and_verify_obs_jsonl(&content).map_err(|e| RunnerError::Tamper(e.to_string()))
}
