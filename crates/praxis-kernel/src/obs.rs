//! Pure zero-I/O cryptographic observation log codec & SHA-256 hash-chain verifier.
//!
//! Shared identically by:
//! - `praxis-core` (independent re-checker)
//! - `praxis::runner` (writer + `read_back` decoder verification before atomic rename)
//! - `praxis-kernel::praxis` (cryptographic `claim.obs_hash` and freshness binding)

use crate::history::sha256_hex;
use crate::ir::{escape_str, Outcome};
use std::collections::BTreeMap;

/// Genesis predecessor hash for sequence 0 of every `.obs.jsonl` hash chain.
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Cryptographically hashed provenance for an automated source-mutation `seen_red` witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationWitnessMeta {
    pub engine: String,
    pub operator: String,
    pub target_file: String,
    pub line: usize,
    pub mutated_scope_sha256: String,
    pub tested: usize,
    pub killed: usize,
    pub survived: usize,
    pub compile_errors: usize,
    pub timeouts: usize,
    /// Optional Git base revision when generated via incremental `--diff-base <rev>`.
    pub diff_base: String,
}

/// Pure integer mutation kill ratio percentage (`0..=100`) over clean-compiling evaluable mutants.
/// Excludes compile errors and timeouts from both numerator and denominator (zero float drift).
pub fn compute_kill_ratio_pct(mw: &MutationWitnessMeta) -> usize {
    let evaluable = mw.killed.saturating_add(mw.survived);
    if evaluable == 0 {
        0
    } else {
        mw.killed.saturating_mul(100) / evaluable
    }
}

fn parse_leading_usize(s: &str) -> Option<usize> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<usize>().ok()
    }
}

fn has_positive_count_before_word(norm_line: &str, word: &str) -> bool {
    let toks: Vec<&str> = norm_line.split_whitespace().collect();
    for pair in toks.windows(2) {
        let cleaned =
            pair[1].trim_end_matches(|c: char| matches!(c, ',' | ';' | '.' | ':' | ')' | ']'));
        if cleaned == word {
            let num_str = pair[0].trim_start_matches(|c: char| matches!(c, '(' | '['));
            if let Ok(n) = num_str.parse::<usize>() {
                if n > 0 {
                    return true;
                }
            }
        }
    }
    false
}

/// Pure zero-I/O classifier (`I29`) detecting zero-executed-test runs that still exit `0`
/// across Cargo/rustc, Python unittest/pytest, Go (`go test`), and JS/TS (Jest/Vitest/Mocha/Node).
///
/// Multi-block runs (e.g., `cargo test --workspace` emitting `running 0 tests` for an empty lib
/// harness alongside `running 5 tests` in an integration suite) are NOT flagged as vacuous.
/// Non-test assertion scripts (e.g., `python3 -c "assert 1 == 1"`) return `None`.
pub fn detect_zero_tests_output(stdout: &str, stderr: &str) -> Option<&'static str> {
    let mut cargo_zero = 0usize;
    let mut cargo_nonzero = 0usize;
    let mut unittest_zero = 0usize;
    let mut unittest_nonzero = 0usize;
    let mut pytest_zero = false;
    let mut go_warn_zero = 0usize;
    let mut go_no_files = 0usize;
    let mut go_ok_lines = 0usize;
    let mut go_pass_detail = false;
    let mut js_zero = false;
    let mut any_positive_passed = false;
    let mut any_positive_passing = false;
    let mut node_pass_positive = false;

    for raw in stdout.lines().chain(stderr.lines()) {
        let norm: String = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }

        if has_positive_count_before_word(&norm, "passed") {
            any_positive_passed = true;
        }
        if has_positive_count_before_word(&norm, "passing") {
            any_positive_passing = true;
        }
        if let Some(rest) = norm.strip_prefix("# pass ") {
            if parse_leading_usize(rest).unwrap_or(0) > 0 {
                node_pass_positive = true;
            }
        }

        if let Some(rest) = norm.strip_prefix("running ") {
            if let Some(n) = parse_leading_usize(rest) {
                let after_num = rest
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .trim_start();
                if after_num.starts_with("test") {
                    if n == 0 {
                        cargo_zero += 1;
                    } else {
                        cargo_nonzero += 1;
                    }
                }
            }
        } else if norm.starts_with("test result:")
            && has_positive_count_before_word(&norm, "passed")
        {
            cargo_nonzero += 1;
        }

        if let Some(rest) = norm.strip_prefix("ran ") {
            if let Some(n) = parse_leading_usize(rest) {
                let after_num = rest
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .trim_start();
                if after_num.starts_with("test") {
                    if n == 0 {
                        unittest_zero += 1;
                    } else {
                        unittest_nonzero += 1;
                    }
                }
            }
        }

        if norm.contains("collected 0 items")
            || norm.contains("no tests ran")
            || (norm.contains("0 selected") && norm.contains("deselected"))
        {
            pytest_zero = true;
        }

        if norm.contains("testing: warning: no tests to run") {
            go_warn_zero += 1;
        }
        if norm.contains("[no test files]") {
            go_no_files += 1;
        }
        if norm.starts_with("ok ") {
            go_ok_lines += 1;
        }
        if norm.contains("--- pass:") {
            go_pass_detail = true;
        }

        if norm.contains("tests: 0 total")
            || norm.contains("no test files found")
            || norm.contains("no tests found")
            || norm.starts_with("0 passing")
            || norm == "# tests 0"
        {
            js_zero = true;
        }
    }

    if cargo_zero > 0 && cargo_nonzero == 0 {
        return Some("cargo:running 0 tests");
    }
    if unittest_zero > 0 && unittest_nonzero == 0 {
        return Some("unittest:ran 0 tests");
    }
    if pytest_zero && !any_positive_passed {
        return Some("pytest:0 tests ran");
    }
    if go_warn_zero > 0 && !go_pass_detail && go_ok_lines <= go_warn_zero {
        return Some("go:no tests to run");
    }
    if go_no_files > 0 && go_ok_lines == 0 && !go_pass_detail {
        return Some("go:no test files");
    }
    if js_zero && !any_positive_passed && !any_positive_passing && !node_pass_positive {
        return Some("js:0 tests executed");
    }
    None
}

/// Pure zero-I/O classifier detecting OOM or stack-overflow process aborts (`E_RESOURCE_OOM_ABORT`).
pub fn detect_oom_in_output(exit_code: i32, stdout: &str, stderr: &str) -> bool {
    if exit_code == 137 {
        return true;
    }
    for line in stdout.lines().chain(stderr.lines()) {
        let low = line.to_ascii_lowercase();
        if low.contains("out of memory")
            || low.contains("cuda error: out of memory")
            || low.contains("hip out of memory")
            || low.contains("memory allocation of")
            || low.contains("has overflowed its stack")
            || low.contains("oom-killer")
            || low.contains("oom_killed")
            || low.contains("allocation failed")
        {
            return true;
        }
    }
    false
}

/// Optional cryptographically hashed hardware & numerical telemetry attached to an observation record.
/// When absent or completely empty, omitted from both hash canonicalization and JSON output for
/// 100% byte-backward compatibility with legacy `.obs.jsonl` logs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardwareMetrics {
    pub observed_device: String,
    pub driver_version: String,
    pub runtime_version: String,
    pub max_abs_err: String,
    pub max_rel_err: String,
    pub nan_count: usize,
    pub inf_count: usize,
    pub oom_detected: bool,
    pub determinism_ok: Option<bool>,
    pub throughput_ms: String,
}

impl HardwareMetrics {
    pub fn is_empty(&self) -> bool {
        self.observed_device.is_empty()
            && self.driver_version.is_empty()
            && self.runtime_version.is_empty()
            && self.max_abs_err.is_empty()
            && self.max_rel_err.is_empty()
            && self.nan_count == 0
            && self.inf_count == 0
            && !self.oom_detected
            && self.determinism_ok.is_none()
            && self.throughput_ms.is_empty()
    }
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
    pub scope_sha256: String,
    /// Optional compile-time `PRAXIS_KERNEL_BUILD_ID` of the binary that recorded this observation.
    pub kernel_build_id: String,
    /// Optional automated clean-compiling source-mutation witness metadata (`--witness-mutate`).
    pub mutation_witness: Option<MutationWitnessMeta>,
    /// Optional AnTT-style isolation slot (`""` legacy, `"without-holes"`, or `"with-holes"`).
    pub slot: String,
    /// Optional observer environment hygiene marker (`""` legacy, `"clean"`, or `"clean:<vars>"`).
    pub env_mode: String,
    /// Optional zero-test vacuous execution sentinel marker (`I29`; `""` when non-vacuous).
    pub vacuous_reason: String,
    /// Optional GPU/hardware & numerical telemetry bound into the SHA-256 chain.
    pub hw_metrics: Option<HardwareMetrics>,
    pub exit_code: i32,
    pub outcome: Outcome,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub prev_hash: String,
    pub record_hash: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObsChainError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ObsChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "log line {}: {}", self.line, self.message)
    }
}

/// Deterministic SHA-256 fingerprint over a sorted map of `(normalized_rel_path -> bytes)`.
/// Normalizes CRLF to LF for UTF-8 text files while preserving exact raw byte digests for binaries.
/// Returns empty string when the scope map is empty.
pub fn compute_scope_sha256(files: &BTreeMap<String, Vec<u8>>) -> String {
    if files.is_empty() {
        return String::new();
    }
    let mut manifest = String::new();
    for (rel_path, bytes) in files {
        manifest.push_str(rel_path);
        manifest.push('=');
        manifest.push_str(&crate::history::sha256_normalized_text_or_raw(bytes));
        manifest.push('\n');
    }
    sha256_hex(manifest.as_bytes())
}

/// Canonical SHA-256 hash of an observation record over all tamper-sensitive fields.
/// 100% byte-compatible with Phase 1/2/3 `.obs.jsonl` records when optional fields are absent.
pub fn compute_record_hash(r: &ObservationRecord) -> String {
    let mut canon = format!(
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
    if !r.scope_sha256.is_empty() {
        canon.push_str("|scope=");
        canon.push_str(&r.scope_sha256);
    }
    if !r.kernel_build_id.is_empty() {
        canon.push_str("|kbid=");
        canon.push_str(&r.kernel_build_id);
    }
    if let Some(mw) = &r.mutation_witness {
        canon.push_str(&format!(
            "|mw={}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            mw.engine,
            mw.operator,
            mw.target_file,
            mw.line,
            mw.mutated_scope_sha256,
            mw.tested,
            mw.killed,
            mw.survived,
            mw.compile_errors,
            mw.timeouts
        ));
        if !mw.diff_base.is_empty() {
            canon.push_str("|mwdb=");
            canon.push_str(&mw.diff_base);
        }
    }
    if !r.slot.is_empty() {
        canon.push_str("|slot=");
        canon.push_str(&r.slot);
    }
    if !r.env_mode.is_empty() {
        canon.push_str("|env=");
        canon.push_str(&r.env_mode);
    }
    if !r.vacuous_reason.is_empty() {
        canon.push_str("|vacuous=");
        canon.push_str(&r.vacuous_reason);
    }
    if let Some(hm) = &r.hw_metrics {
        if !hm.is_empty() {
            let det = match hm.determinism_ok {
                None => "",
                Some(true) => "true",
                Some(false) => "false",
            };
            canon.push_str(&format!(
                "|hw={}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                hm.observed_device,
                hm.driver_version,
                hm.runtime_version,
                hm.max_abs_err,
                hm.max_rel_err,
                hm.nan_count,
                hm.inf_count,
                if hm.oom_detected { "true" } else { "false" },
                det,
                hm.throughput_ms
            ));
        }
    }
    sha256_hex(canon.as_bytes())
}

/// Deterministic flat-JSON serialization of one observation record.
/// Omits optional Phase 2/3/4/5/6 fields when absent to preserve byte-identical legacy `.obs.jsonl` output.
pub fn record_to_json(r: &ObservationRecord) -> String {
    let scope_part = if r.scope_sha256.is_empty() {
        String::new()
    } else {
        format!(",\"scope_sha256\":\"{}\"", escape_str(&r.scope_sha256))
    };
    let kbid_part = if r.kernel_build_id.is_empty() {
        String::new()
    } else {
        format!(",\"kernel_build_id\":\"{}\"", escape_str(&r.kernel_build_id))
    };
    let mw_part = match &r.mutation_witness {
        None => String::new(),
        Some(mw) => {
            let db = if mw.diff_base.is_empty() {
                String::new()
            } else {
                format!(",\"mut_diff_base\":\"{}\"", escape_str(&mw.diff_base))
            };
            format!(
                ",\"mut_engine\":\"{}\",\"mut_op\":\"{}\",\"mut_file\":\"{}\",\"mut_line\":{},\"mut_scope_sha256\":\"{}\",\"mut_tested\":{},\"mut_killed\":{},\"mut_survived\":{},\"mut_compile_err\":{},\"mut_timeout\":{}{}",
                escape_str(&mw.engine),
                escape_str(&mw.operator),
                escape_str(&mw.target_file),
                mw.line,
                escape_str(&mw.mutated_scope_sha256),
                mw.tested,
                mw.killed,
                mw.survived,
                mw.compile_errors,
                mw.timeouts,
                db
            )
        }
    };
    let slot_part = if r.slot.is_empty() {
        String::new()
    } else {
        format!(",\"slot\":\"{}\"", escape_str(&r.slot))
    };
    let env_part = if r.env_mode.is_empty() {
        String::new()
    } else {
        format!(",\"env_mode\":\"{}\"", escape_str(&r.env_mode))
    };
    let vacuous_part = if r.vacuous_reason.is_empty() {
        String::new()
    } else {
        format!(",\"vacuous_reason\":\"{}\"", escape_str(&r.vacuous_reason))
    };
    let hw_part = match &r.hw_metrics {
        Some(hm) if !hm.is_empty() => {
            let mut s = String::new();
            if !hm.observed_device.is_empty() {
                s.push_str(&format!(
                    ",\"observed_device\":\"{}\"",
                    escape_str(&hm.observed_device)
                ));
            }
            if !hm.driver_version.is_empty() {
                s.push_str(&format!(
                    ",\"driver_version\":\"{}\"",
                    escape_str(&hm.driver_version)
                ));
            }
            if !hm.runtime_version.is_empty() {
                s.push_str(&format!(
                    ",\"runtime_version\":\"{}\"",
                    escape_str(&hm.runtime_version)
                ));
            }
            if !hm.max_abs_err.is_empty() {
                s.push_str(&format!(
                    ",\"max_abs_err\":\"{}\"",
                    escape_str(&hm.max_abs_err)
                ));
            }
            if !hm.max_rel_err.is_empty() {
                s.push_str(&format!(
                    ",\"max_rel_err\":\"{}\"",
                    escape_str(&hm.max_rel_err)
                ));
            }
            if hm.nan_count > 0 {
                s.push_str(&format!(",\"nan_count\":{}", hm.nan_count));
            }
            if hm.inf_count > 0 {
                s.push_str(&format!(",\"inf_count\":{}", hm.inf_count));
            }
            if hm.oom_detected {
                s.push_str(",\"oom_detected\":true");
            }
            if let Some(det) = hm.determinism_ok {
                s.push_str(&format!(",\"determinism_ok\":{}", if det { "true" } else { "false" }));
            }
            if !hm.throughput_ms.is_empty() {
                s.push_str(&format!(
                    ",\"throughput_ms\":\"{}\"",
                    escape_str(&hm.throughput_ms)
                ));
            }
            s
        }
        _ => String::new(),
    };
    format!(
        "{{\"seq\":{},\"timestamp_s\":{},\"subject_id\":\"{}\",\"subject_kind\":\"{}\",\"instrument\":\"{}\",\"situation_id\":\"{}\",\"rev\":\"{}\",\"command_sha256\":\"{}\",\"artifact_sha256\":\"{}\"{}{}{}{}{}{}{},\"exit_code\":{},\"outcome\":\"{}\",\"stdout_sha256\":\"{}\",\"stderr_sha256\":\"{}\",\"prev_hash\":\"{}\",\"record_hash\":\"{}\",\"note\":\"{}\"}}",
        r.seq,
        r.timestamp_s,
        escape_str(&r.subject_id),
        escape_str(&r.subject_kind),
        escape_str(&r.instrument),
        escape_str(&r.situation_id),
        escape_str(&r.rev),
        escape_str(&r.command_sha256),
        escape_str(&r.artifact_sha256),
        scope_part,
        kbid_part,
        mw_part,
        slot_part,
        env_part,
        vacuous_part,
        hw_part,
        r.exit_code,
        r.outcome.as_str(),
        escape_str(&r.stdout_sha256),
        escape_str(&r.stderr_sha256),
        escape_str(&r.prev_hash),
        escape_str(&r.record_hash),
        escape_str(&r.note),
    )
}

/// Cryptographic epoch checkpoint header anchoring a compacted observation log tail
/// to an archived historical prefix without altering retained records' `record_hash` values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochCheckpointMeta {
    pub subject_id: String,
    pub archived_count: usize,
    pub archived_head_hash: String,
    pub archived_seq_start: usize,
    pub archived_seq_end: usize,
    pub archive_sha256: String,
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn epoch_checkpoint_to_json(ec: &EpochCheckpointMeta) -> String {
    format!(
        "{{\"epoch_checkpoint\":true,\"subject_id\":\"{}\",\"archived_count\":{},\"archived_head_hash\":\"{}\",\"archived_seq_start\":{},\"archived_seq_end\":{},\"archive_sha256\":\"{}\"}}",
        escape_str(&ec.subject_id),
        ec.archived_count,
        escape_str(&ec.archived_head_hash),
        ec.archived_seq_start,
        ec.archived_seq_end,
        escape_str(&ec.archive_sha256)
    )
}

fn parse_flat_json_map(line: &str) -> Result<BTreeMap<String, String>, String> {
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
    let mut map = BTreeMap::<String, String>::new();
    loop {
        skip_ws(&mut i);
        if i >= chars.len() {
            return Err("unexpected end of JSON".to_string());
        }
        if chars[i] == '}' {
            i += 1;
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
        } else if chars[i..].starts_with(&['t', 'r', 'u', 'e']) {
            i += 4;
            "true".to_string()
        } else if chars[i..].starts_with(&['f', 'a', 'l', 's', 'e']) {
            i += 5;
            "false".to_string()
        } else {
            parse_num(&mut i)?
        };
        map.insert(k, v);
        skip_ws(&mut i);
        if i < chars.len() && chars[i] == ',' {
            i += 1;
        } else if i < chars.len() && chars[i] == '}' {
            i += 1;
            break;
        } else {
            return Err("expected ',' or '}'".to_string());
        }
    }
    skip_ws(&mut i);
    if i < chars.len() {
        return Err("unexpected trailing characters after JSON object".to_string());
    }
    Ok(map)
}

fn parse_epoch_checkpoint_json(line: &str) -> Result<EpochCheckpointMeta, String> {
    let map = parse_flat_json_map(line)?;
    if map.get("epoch_checkpoint").map(|s| s.as_str()) != Some("true") {
        return Err("not an epoch_checkpoint header".to_string());
    }
    let get = |k: &str| -> Result<String, String> {
        map.get(k)
            .cloned()
            .ok_or_else(|| format!("missing epoch_checkpoint field '{k}'"))
    };
    let archived_count: usize = get("archived_count")?
        .parse()
        .map_err(|_| "bad archived_count")?;
    let archived_seq_start: usize = get("archived_seq_start")?
        .parse()
        .map_err(|_| "bad archived_seq_start")?;
    let archived_seq_end: usize = get("archived_seq_end")?
        .parse()
        .map_err(|_| "bad archived_seq_end")?;
    let archived_head_hash = get("archived_head_hash")?;
    let archive_sha256 = get("archive_sha256")?;
    if archived_count == 0
        || archived_seq_end < archived_seq_start
        || !is_valid_sha256_hex(&archived_head_hash)
        || !is_valid_sha256_hex(&archive_sha256)
    {
        return Err("invalid epoch_checkpoint invariants".to_string());
    }
    Ok(EpochCheckpointMeta {
        subject_id: map.get("subject_id").cloned().unwrap_or_default(),
        archived_count,
        archived_head_hash,
        archived_seq_start,
        archived_seq_end,
        archive_sha256,
    })
}

/// Parse and cryptographically verify an observation hash chain, returning both verified records
/// and any leading `EpochCheckpointMeta` header produced by `praxis obs compact`.
pub fn parse_and_verify_obs_jsonl_with_meta(
    content: &str,
) -> Result<(Vec<ObservationRecord>, Option<EpochCheckpointMeta>), ObsChainError> {
    let mut out = Vec::new();
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 0usize;
    let mut checkpoint: Option<EpochCheckpointMeta> = None;
    let mut saw_any_nonempty = false;

    for (line_idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let line_no = line_idx + 1;
        if !saw_any_nonempty && line.contains("\"epoch_checkpoint\"") {
            let ec = parse_epoch_checkpoint_json(line).map_err(|e| ObsChainError {
                line: line_no,
                message: format!("corrupted epoch_checkpoint: {e}"),
            })?;
            expected_prev = ec.archived_head_hash.clone();
            expected_seq = ec.archived_seq_end.saturating_add(1);
            checkpoint = Some(ec);
            saw_any_nonempty = true;
            continue;
        }
        saw_any_nonempty = true;
        let rec = parse_record_json(line).map_err(|e| ObsChainError {
            line: line_no,
            message: format!("corrupted: {e}"),
        })?;
        if rec.seq != expected_seq {
            return Err(ObsChainError {
                line: line_no,
                message: format!(
                    "sequence mismatch (expected {}, found {})",
                    expected_seq, rec.seq
                ),
            });
        }
        if rec.prev_hash != expected_prev {
            return Err(ObsChainError {
                line: line_no,
                message: "hash chain broken (prev_hash mismatch)".to_string(),
            });
        }
        let recomputed = compute_record_hash(&rec);
        if rec.record_hash != recomputed {
            return Err(ObsChainError {
                line: line_no,
                message: format!(
                    "record_hash tampered (expected {}, found {})",
                    recomputed, rec.record_hash
                ),
            });
        }
        expected_prev = rec.record_hash.clone();
        expected_seq = expected_seq.saturating_add(1);
        out.push(rec);
    }
    if checkpoint.is_some() && out.is_empty() {
        return Err(ObsChainError {
            line: 1,
            message: "epoch_checkpoint without retained tail records".to_string(),
        });
    }
    Ok((out, checkpoint))
}

/// Parse and cryptographically verify an entire `.obs.jsonl` hash chain in memory.
pub fn parse_and_verify_obs_jsonl(content: &str) -> Result<Vec<ObservationRecord>, ObsChainError> {
    parse_and_verify_obs_jsonl_with_meta(content).map(|(recs, _)| recs)
}

/// Verify a single per-subject shard (`<subject_id>.jsonl`), rejecting cross-subject poisoning.
pub fn parse_and_verify_obs_shard_jsonl(
    expected_subject_id: &str,
    content: &str,
) -> Result<(Vec<ObservationRecord>, Option<EpochCheckpointMeta>), ObsChainError> {
    let (recs, ec) = parse_and_verify_obs_jsonl_with_meta(content)?;
    if let Some(ref c) = ec {
        if !c.subject_id.is_empty() && c.subject_id != expected_subject_id {
            return Err(ObsChainError {
                line: 1,
                message: format!(
                    "shard epoch_checkpoint subject mismatch (expected '{}', found '{}')",
                    expected_subject_id, c.subject_id
                ),
            });
        }
    }
    for (idx, r) in recs.iter().enumerate() {
        if r.subject_id != expected_subject_id {
            return Err(ObsChainError {
                line: idx + 1 + usize::from(ec.is_some()),
                message: format!(
                    "shard subject_id mismatch (expected '{}', found '{}')",
                    expected_subject_id, r.subject_id
                ),
            });
        }
    }
    Ok((recs, ec))
}

/// Verify a map of per-subject shards (`subject_id -> jsonl_content`) and deterministically merge
/// all verified records ordered by `(timestamp_s, subject_id, seq)`.
pub fn parse_and_verify_obs_shards(
    shards: &BTreeMap<String, String>,
) -> Result<(Vec<ObservationRecord>, Vec<EpochCheckpointMeta>), ObsChainError> {
    let mut all_recs = Vec::new();
    let mut epochs = Vec::new();
    for (sid, content) in shards {
        let (mut recs, ec) = parse_and_verify_obs_shard_jsonl(sid, content).map_err(|e| {
            ObsChainError {
                line: e.line,
                message: format!("shard '{sid}': {}", e.message),
            }
        })?;
        all_recs.append(&mut recs);
        if let Some(c) = ec {
            epochs.push(c);
        }
    }
    all_recs.sort_by(|a, b| {
        a.timestamp_s
            .cmp(&b.timestamp_s)
            .then_with(|| a.subject_id.cmp(&b.subject_id))
            .then_with(|| a.seq.cmp(&b.seq))
    });
    Ok((all_recs, epochs))
}

/// Minimal zero-dependency parser for flat JSON objects emitted by `record_to_json`.
pub fn parse_record_json(line: &str) -> Result<ObservationRecord, String> {
    let map = parse_flat_json_map(line)?;

    let get = |k: &str| -> Result<String, String> {
        map.get(k)
            .cloned()
            .ok_or_else(|| format!("missing field '{k}'"))
    };

    let outcome_s = get("outcome")?;
    let outcome = Outcome::parse(&outcome_s)
        .ok_or_else(|| format!("invalid outcome '{outcome_s}'"))?;

    let scope_sha256 = map.get("scope_sha256").cloned().unwrap_or_default();
    let kernel_build_id = map.get("kernel_build_id").cloned().unwrap_or_default();
    let slot = map.get("slot").cloned().unwrap_or_default();
    let env_mode = map.get("env_mode").cloned().unwrap_or_default();
    let vacuous_reason = map.get("vacuous_reason").cloned().unwrap_or_default();

    let hw_keys = [
        "observed_device",
        "driver_version",
        "runtime_version",
        "max_abs_err",
        "max_rel_err",
        "nan_count",
        "inf_count",
        "oom_detected",
        "determinism_ok",
        "throughput_ms",
    ];
    let has_any_hw = hw_keys.iter().any(|k| map.contains_key(*k));
    let hw_metrics = if has_any_hw {
        let parse_bool_opt = |k: &str| -> Result<Option<bool>, String> {
            match map.get(k).map(|s| s.as_str()) {
                None => Ok(None),
                Some("true") => Ok(Some(true)),
                Some("false") => Ok(Some(false)),
                Some(other) => Err(format!("bad {k} '{other}'")),
            }
        };
        let hm = HardwareMetrics {
            observed_device: map.get("observed_device").cloned().unwrap_or_default(),
            driver_version: map.get("driver_version").cloned().unwrap_or_default(),
            runtime_version: map.get("runtime_version").cloned().unwrap_or_default(),
            max_abs_err: map.get("max_abs_err").cloned().unwrap_or_default(),
            max_rel_err: map.get("max_rel_err").cloned().unwrap_or_default(),
            nan_count: match map.get("nan_count") {
                Some(v) => v.parse().map_err(|_| "bad nan_count")?,
                None => 0,
            },
            inf_count: match map.get("inf_count") {
                Some(v) => v.parse().map_err(|_| "bad inf_count")?,
                None => 0,
            },
            oom_detected: parse_bool_opt("oom_detected")?.unwrap_or(false),
            determinism_ok: parse_bool_opt("determinism_ok")?,
            throughput_ms: map.get("throughput_ms").cloned().unwrap_or_default(),
        };
        if hm.is_empty() {
            None
        } else {
            Some(hm)
        }
    } else {
        None
    };

    let mut_keys = [
        "mut_engine",
        "mut_op",
        "mut_file",
        "mut_line",
        "mut_scope_sha256",
        "mut_tested",
        "mut_killed",
        "mut_survived",
        "mut_compile_err",
        "mut_timeout",
        "mut_diff_base",
    ];
    let has_any_mut = mut_keys.iter().any(|k| map.contains_key(*k));
    let mutation_witness = if has_any_mut {
        Some(MutationWitnessMeta {
            engine: get("mut_engine")?,
            operator: get("mut_op")?,
            target_file: get("mut_file")?,
            line: get("mut_line")?.parse().map_err(|_| "bad mut_line")?,
            mutated_scope_sha256: get("mut_scope_sha256")?,
            tested: get("mut_tested")?.parse().map_err(|_| "bad mut_tested")?,
            killed: get("mut_killed")?.parse().map_err(|_| "bad mut_killed")?,
            survived: get("mut_survived")?.parse().map_err(|_| "bad mut_survived")?,
            compile_errors: get("mut_compile_err")?
                .parse()
                .map_err(|_| "bad mut_compile_err")?,
            timeouts: get("mut_timeout")?.parse().map_err(|_| "bad mut_timeout")?,
            diff_base: map.get("mut_diff_base").cloned().unwrap_or_default(),
        })
    } else {
        None
    };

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
        scope_sha256,
        kernel_build_id,
        mutation_witness,
        slot,
        env_mode,
        vacuous_reason,
        hw_metrics,
        exit_code: get("exit_code")?.parse().map_err(|_| "bad exit_code")?,
        outcome,
        stdout_sha256: get("stdout_sha256")?,
        stderr_sha256: get("stderr_sha256")?,
        prev_hash: get("prev_hash")?,
        record_hash: get("record_hash")?,
        note: get("note")?,
    })
}
