//! Module 8 (`runner`): Thin Declarative Observation & Reproducible Replay Bridge (Gap 5).
//!
//! Zero embedded programming language in PX: all computational checks stay inside the
//! target repository or external instruments (Lean, SSoT, AEL, shell commands).
//! This module executes a declared `subject` command read-only, maps exit codes honestly
//! (`0 -> green`, regular non-zero -> `red`, missing command/signal/missing artifact -> `unreadable`),
//! scans Lean proof artifacts for `sorry`, and appends SHA-256 hash-chained JSONL records
//! that `replay` verifies against both chain tampering (exit code `3`) and spec drift.

use crate::history::sha256_hex;
use crate::ir::{escape_str, Outcome, Program, SubjectKind};
use crate::praxis::lean_source_contains_sorry;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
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
pub struct ObservationRecord {
    pub seq: usize,
    pub timestamp_s: u64,
    pub subject_id: String,
    pub subject_kind: String,
    pub instrument: String,
    pub situation_id: String,
    pub rev: String,
    pub command_sha256: String,
    pub artifact_sha256: String,
    pub exit_code: i32,
    pub outcome: Outcome,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub prev_hash: String,
    pub record_hash: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayItem {
    pub seq: usize,
    pub subject_id: String,
    pub recorded_outcome: Outcome,
    pub replayed_outcome: Option<Outcome>,
    pub command_matches_spec: bool,
    pub artifact_matches_spec: bool,
    pub outcome_matches: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub total_records: usize,
    pub chain_intact: bool,
    pub items: Vec<ReplayItem>,
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn compute_record_hash(r: &ObservationRecord) -> String {
    let canon = format!(
        "obs|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        r.seq,
        r.timestamp_s,
        r.subject_id,
        r.subject_kind,
        r.instrument,
        r.situation_id,
        r.rev,
        r.command_sha256,
        r.artifact_sha256,
        r.exit_code,
        r.outcome.as_str(),
        r.stdout_sha256,
        r.stderr_sha256,
        r.prev_hash
    );
    sha256_hex(canon.as_bytes())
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

/// Execute one declared `subject` observation and append a tamper-evident SHA-256 JSONL record.
pub fn observe_subject(
    prog: &Program,
    subject_id: &str,
    situation_id: Option<&str>,
    rev_override: Option<&str>,
    base_dir: &Path,
    cwd: &Path,
    log_path: &Path,
) -> Result<ObservationRecord, RunnerError> {
    // Proposition-before-tool gate.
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

    // Read existing log to obtain next seq & prev_hash (and verify chain integrity before appending!).
    let existing = if log_path.exists() {
        read_and_verify_log(log_path)?
    } else {
        Vec::new()
    };
    let seq = existing.len();
    let prev_hash = existing
        .last()
        .map(|r| r.record_hash.clone())
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    // Hash bound artifact if declared, and inspect Lean artifacts for `sorry`.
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
                artifact_unreadable_reason = Some(format!("artifact '{art}' missing/unreadable: {e}"));
            }
        }
    }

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
            (-1, Outcome::Unreadable, sha256_hex(b""), sha256_hex(reason.as_bytes()), reason)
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
        instrument: subj.instrument.clone().unwrap_or_else(|| "shell".to_string()),
        situation_id: situation_id.unwrap_or("").to_string(),
        rev,
        command_sha256,
        artifact_sha256,
        exit_code,
        outcome,
        stdout_sha256,
        stderr_sha256,
        prev_hash,
        record_hash: String::new(),
        note,
    };
    rec.record_hash = compute_record_hash(&rec);

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| RunnerError::Error(format!("cannot open log '{}': {e}", log_path.display())))?;
    writeln!(f, "{}", record_to_json(&rec))
        .map_err(|e| RunnerError::Error(format!("cannot write log '{}': {e}", log_path.display())))?;

    Ok(rec)
}

/// Verify tamper-evident JSONL observation log chain and check against current `.px` spec.
/// When `exec_verify` is true, also re-executes each command and compares reproduced outcomes.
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
        let command_matches_spec = cur_cmd_hash == r.command_sha256;

        let cur_art_hash = match &subj.artifact {
            Some(art) => fs::read(base_dir.join(art))
                .map(|b| sha256_hex(&b))
                .unwrap_or_default(),
            None => String::new(),
        };
        let artifact_matches_spec = cur_art_hash == r.artifact_sha256;

        let (replayed_outcome, outcome_matches) = if exec_verify {
            let cmd = subj.run.as_deref().unwrap_or("");
            let (_, out, _, _, _) = if cmd.trim().is_empty() {
                (-1, Outcome::Unreadable, String::new(), String::new(), String::new())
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
    let mut out = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_string();

    for (line_idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let rec = parse_record_json(line).map_err(|e| {
            RunnerError::Tamper(format!("log line {} corrupted: {e}", line_idx + 1))
        })?;
        if rec.seq != out.len() {
            return Err(RunnerError::Tamper(format!(
                "log line {}: sequence mismatch (expected {}, found {})",
                line_idx + 1,
                out.len(),
                rec.seq
            )));
        }
        if rec.prev_hash != expected_prev {
            return Err(RunnerError::Tamper(format!(
                "log line {}: hash chain broken (prev_hash mismatch)",
                line_idx + 1
            )));
        }
        let recomputed = compute_record_hash(&rec);
        if rec.record_hash != recomputed {
            return Err(RunnerError::Tamper(format!(
                "log line {}: record_hash tampered (expected {}, found {})",
                line_idx + 1,
                recomputed,
                rec.record_hash
            )));
        }
        expected_prev = rec.record_hash.clone();
        out.push(rec);
    }
    Ok(out)
}

pub fn record_to_json(r: &ObservationRecord) -> String {
    format!(
        "{{\"seq\":{},\"timestamp_s\":{},\"subject_id\":\"{}\",\"subject_kind\":\"{}\",\"instrument\":\"{}\",\"situation_id\":\"{}\",\"rev\":\"{}\",\"command_sha256\":\"{}\",\"artifact_sha256\":\"{}\",\"exit_code\":{},\"outcome\":\"{}\",\"stdout_sha256\":\"{}\",\"stderr_sha256\":\"{}\",\"prev_hash\":\"{}\",\"record_hash\":\"{}\",\"note\":\"{}\"}}",
        r.seq,
        r.timestamp_s,
        escape_str(&r.subject_id),
        escape_str(&r.subject_kind),
        escape_str(&r.instrument),
        escape_str(&r.situation_id),
        escape_str(&r.rev),
        escape_str(&r.command_sha256),
        escape_str(&r.artifact_sha256),
        r.exit_code,
        r.outcome.as_str(),
        escape_str(&r.stdout_sha256),
        escape_str(&r.stderr_sha256),
        escape_str(&r.prev_hash),
        escape_str(&r.record_hash),
        escape_str(&r.note),
    )
}

/// Minimal zero-dependency parser for flat JSON objects emitted by `record_to_json`.
fn parse_record_json(line: &str) -> Result<ObservationRecord, String> {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < chars.len() && chars[*i].is_whitespace() {
            *i += 1;
        }
    };
    let parse_str = |i: &mut usize| -> Result<String, String> {
        skip_ws(i);
        if *i >= chars.len() || chars[*i] != '"' {
            return Err("expected '\"'".to_string());
        }
        *i += 1;
        let mut s = String::new();
        while *i < chars.len() {
            let ch = chars[*i];
            *i += 1;
            if ch == '"' {
                return Ok(s);
            }
            if ch == '\\' {
                if *i >= chars.len() {
                    return Err("unterminated escape".to_string());
                }
                let esc = chars[*i];
                *i += 1;
                match esc {
                    '"' => s.push('"'),
                    '\\' => s.push('\\'),
                    'n' => s.push('\n'),
                    'r' => s.push('\r'),
                    't' => s.push('\t'),
                    'u' => {
                        if *i + 4 > chars.len() {
                            return Err("short unicode escape".to_string());
                        }
                        let hex: String = chars[*i..*i + 4].iter().collect();
                        *i += 4;
                        let cp = u32::from_str_radix(&hex, 16)
                            .map_err(|_| format!("invalid unicode escape \\u{hex}"))?;
                        if let Some(c) = char::from_u32(cp) {
                            s.push(c);
                        }
                    }
                    other => s.push(other),
                }
            } else {
                s.push(ch);
            }
        }
        Err("unterminated string".to_string())
    };
    let parse_num = |i: &mut usize| -> Result<String, String> {
        skip_ws(i);
        let start = *i;
        if *i < chars.len() && chars[*i] == '-' {
            *i += 1;
        }
        while *i < chars.len() && chars[*i].is_ascii_digit() {
            *i += 1;
        }
        if *i == start {
            return Err("expected integer".to_string());
        }
        Ok(chars[start..*i].iter().collect())
    };

    skip_ws(&mut i);
    if i >= chars.len() || chars[i] != '{' {
        return Err("expected '{'".to_string());
    }
    i += 1;

    let mut map = std::collections::BTreeMap::<String, String>::new();
    loop {
        skip_ws(&mut i);
        if i >= chars.len() {
            return Err("unexpected end of JSON".to_string());
        }
        if chars[i] == '}' {
            break;
        }
        let k = parse_str(&mut i)?;
        skip_ws(&mut i);
        if i >= chars.len() || chars[i] != ':' {
            return Err("expected ':'".to_string());
        }
        i += 1;
        skip_ws(&mut i);
        let v = if i < chars.len() && chars[i] == '"' {
            parse_str(&mut i)?
        } else {
            parse_num(&mut i)?
        };
        map.insert(k, v);
        skip_ws(&mut i);
        if i < chars.len() && chars[i] == ',' {
            i += 1;
        } else if i < chars.len() && chars[i] == '}' {
            break;
        } else {
            return Err("expected ',' or '}'".to_string());
        }
    }

    let get = |k: &str| -> Result<String, String> {
        map.get(k)
            .cloned()
            .ok_or_else(|| format!("missing field '{k}'"))
    };

    let outcome_s = get("outcome")?;
    let outcome = Outcome::parse(&outcome_s)
        .ok_or_else(|| format!("invalid outcome '{outcome_s}'"))?;

    Ok(ObservationRecord {
        seq: get("seq")?.parse().map_err(|_| "bad seq")?,
        timestamp_s: get("timestamp_s")?.parse().map_err(|_| "bad timestamp_s")?,
        subject_id: get("subject_id")?,
        subject_kind: get("subject_kind")?,
        instrument: get("instrument")?,
        situation_id: get("situation_id")?,
        rev: get("rev")?,
        command_sha256: get("command_sha256")?,
        artifact_sha256: get("artifact_sha256")?,
        exit_code: get("exit_code")?.parse().map_err(|_| "bad exit_code")?,
        outcome,
        stdout_sha256: get("stdout_sha256")?,
        stderr_sha256: get("stderr_sha256")?,
        prev_hash: get("prev_hash")?,
        record_hash: get("record_hash")?,
        note: get("note")?,
    })
}
