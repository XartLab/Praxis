//! Layer 2 Pure-Rust Pluggable Accelerator (`advice` boundary) with AnTT verify-on-return.
//!
//! Architecture (strictly obeying AnTT's untrusted-advice separation):
//! - Accelerators (whether the built-in multi-threaded pure-Rust `u64` bitset engine
//!   `--accel native` or an out-of-process Rust CUDA/PTX/WGPU binary `--accel <bin>`)
//!   are **100% untrusted advice**.
//! - Every proposal returned by an accelerator MUST pass deterministic re-verification
//!   against `praxis_kernel::eval::eval_use` (or `inquire`) before any result is accepted.
//! - Any discrepancy between accelerated advice and `praxis-kernel` fails closed immediately
//!   with **`E_ACCEL_VERIFY_MISMATCH`**.
//! - Zero external crates, `#![forbid(unsafe_code)]`, zero network access.

use crate::eval::{eval_use, EvalStatus};
use crate::history::ResolvedHistory;
use crate::ir::{escape_str, Program, UseSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Instant;

pub const ACCEL_PROTOCOL_VERSION: &str = "praxis-accel-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccelMode {
    Off,
    Native,
    External(PathBuf),
}

impl AccelMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
            Ok(Self::Off)
        } else if s.eq_ignore_ascii_case("native") {
            Ok(Self::Native)
        } else {
            Ok(Self::External(PathBuf::from(s)))
        }
    }
}

/// Untrusted evaluation proposal produced by an accelerator backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccelEvalProposal {
    pub use_name: String,
    pub status: String,
    pub surviving_worlds: Vec<String>,
    pub class_count: usize,
    pub backend: String,
    pub elapsed_us: u128,
}

/// Verified evaluation outcome after `praxis-kernel` cross-checks the accelerator proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccelEval {
    pub proposal: AccelEvalProposal,
    pub kernel_verified: bool,
}

/// Untrusted probe-ranking proposal for inquiry acceleration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccelProbeProposal {
    pub use_name: String,
    pub best_probe: Option<String>,
    pub ranked_probes: Vec<(String, usize)>,
    pub backend: String,
    pub elapsed_us: u128,
}

/// Pack world compatibility across active evidence into `u64` words using pure-Rust
/// multi-threaded `std::thread::scope` chunks (zero external crates, zero unsafe).
pub fn native_parallel_eval_proposal(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> AccelEvalProposal {
    let t0 = Instant::now();
    let n_worlds = prog.worlds.len();
    let n_words = n_worlds.div_ceil(64);
    let n_ev = hist.active_evidence.len();

    let n_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .max(1);

    let mut mask = vec![!0u64; n_words];
    if n_worlds % 64 != 0 && !mask.is_empty() {
        let last_bits = n_worlds % 64;
        *mask.last_mut().unwrap() = (1u64 << last_bits) - 1;
    }

    if n_ev > 0 && n_words > 0 {
        let chunk = n_ev.div_ceil(n_threads).max(1);
        let partial_masks: Vec<Vec<u64>> = thread::scope(|s| {
            let mut handles = Vec::new();
            for start in (0..n_ev).step_by(chunk) {
                let end = (start + chunk).min(n_ev);
                let ev_slice = &hist.active_evidence[start..end];
                handles.push(s.spawn(move || {
                    let mut local = vec![!0u64; n_words];
                    if n_worlds % 64 != 0 && !local.is_empty() {
                        let last_bits = n_worlds % 64;
                        *local.last_mut().unwrap() = (1u64 << last_bits) - 1;
                    }
                    for ev in ev_slice {
                        for (wi, w) in prog.worlds.iter().enumerate() {
                            let ok = w.get(&ev.attr).map(|v| v == ev.value).unwrap_or(false);
                            if !ok {
                                local[wi / 64] &= !(1u64 << (wi % 64));
                            }
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("native accel worker thread panicked"))
                .collect()
        });
        for pm in partial_masks {
            for (dst, src) in mask.iter_mut().zip(pm.iter()) {
                *dst &= *src;
            }
        }
    }

    let mut surviving_indices = Vec::new();
    for (word_i, &word) in mask.iter().enumerate() {
        let mut wbits = word;
        while wbits != 0 {
            let tz = wbits.trailing_zeros() as usize;
            let idx = word_i * 64 + tz;
            if idx < n_worlds {
                surviving_indices.push(idx);
            }
            wbits &= wbits - 1;
        }
    }

    let surviving_worlds: Vec<String> = surviving_indices
        .iter()
        .map(|&wi| prog.worlds[wi].id.clone())
        .collect();

    let (status, class_count) = if surviving_indices.is_empty() {
        ("CONFLICT".to_string(), 0)
    } else {
        let missing_any = surviving_indices
            .iter()
            .any(|&wi| u.ask.iter().any(|a| prog.worlds[wi].get(a).is_none()));
        if missing_any {
            ("UNSUPPORTED".to_string(), 0)
        } else {
            let mut classes: BTreeSet<Vec<String>> = BTreeSet::new();
            for &wi in &surviving_indices {
                let key: Vec<String> = u
                    .ask
                    .iter()
                    .map(|a| {
                        prog.worlds[wi]
                            .get(a)
                            .map(|v| v.to_string())
                            .unwrap_or_default()
                    })
                    .collect();
                classes.insert(key);
            }
            let cnt = classes.len();
            let st = if cnt <= 1 { "READY" } else { "BREAKDOWN" };
            (st.to_string(), cnt)
        }
    };

    AccelEvalProposal {
        use_name: u.name.clone(),
        status,
        surviving_worlds,
        class_count,
        backend: format!("native-u64-bitset({n_threads}T)"),
        elapsed_us: t0.elapsed().as_micros(),
    }
}

/// Pure-Rust parallel probe-scoring proposal for `inquire` (ranks candidate probes by worst-case
/// surviving-class split reduction over the surviving worlds).
pub fn native_parallel_probe_proposal(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> AccelProbeProposal {
    let t0 = Instant::now();
    let eval_prop = native_parallel_eval_proposal(prog, hist, u);
    let surv_set: BTreeSet<&str> = eval_prop
        .surviving_worlds
        .iter()
        .map(|s| s.as_str())
        .collect();
    let surv_worlds: Vec<_> = prog
        .worlds
        .iter()
        .filter(|w| surv_set.contains(w.id.as_str()))
        .collect();

    let mut candidate_probes: BTreeSet<String> = BTreeSet::new();
    for k in prog.probe_costs.keys() {
        candidate_probes.insert(k.clone());
    }
    for w in &surv_worlds {
        for (k, _) in &w.attrs {
            if !u.ask.contains(k) {
                candidate_probes.insert(k.clone());
            }
        }
    }
    let probes: Vec<String> = candidate_probes.into_iter().collect();

    let mut ranked: Vec<(String, usize)> = thread::scope(|s| {
        let mut handles = Vec::new();
        for p in &probes {
            let p_name = p.clone();
            let sw = &surv_worlds;
            let ask = &u.ask;
            handles.push(s.spawn(move || {
                // Score = number of distinct (probe_val -> ask_class_set) partitions separating ask classes.
                let mut by_val: BTreeMap<String, BTreeSet<Vec<String>>> = BTreeMap::new();
                for w in sw {
                    let pv = w
                        .get(&p_name)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "<missing>".to_string());
                    let cls: Vec<String> = ask
                        .iter()
                        .map(|a| w.get(a).map(|v| v.to_string()).unwrap_or_default())
                        .collect();
                    by_val.entry(pv).or_default().insert(cls);
                }
                let worst_ambiguity = by_val.values().map(|s| s.len()).max().unwrap_or(0);
                (p_name, worst_ambiguity)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("native probe thread panicked"))
            .collect()
    });
    ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let best_probe = ranked.first().map(|(p, _)| p.clone());

    AccelProbeProposal {
        use_name: u.name.clone(),
        best_probe,
        ranked_probes: ranked,
        backend: "native-u64-bitset".to_string(),
        elapsed_us: t0.elapsed().as_micros(),
    }
}

/// Serialize a `praxis-accel-v1` JSONL request for `eval_use`.
pub fn format_eval_request_jsonl(prog: &Program, hist: &ResolvedHistory, u: &UseSpec) -> String {
    let worlds: Vec<String> = prog
        .worlds
        .iter()
        .map(|w| {
            let attrs: Vec<String> = w
                .attrs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "\"{}\":\"{}\"",
                        escape_str(k),
                        escape_str(&v.to_string())
                    )
                })
                .collect();
            format!(
                "{{\"id\":\"{}\",\"attrs\":{{{}}}}}",
                escape_str(&w.id),
                attrs.join(",")
            )
        })
        .collect();
    let evs: Vec<String> = hist
        .active_evidence
        .iter()
        .map(|e| {
            format!(
                "{{\"attr\":\"{}\",\"value\":\"{}\"}}",
                escape_str(&e.attr),
                escape_str(&e.value.to_string())
            )
        })
        .collect();
    let asks: Vec<String> = u
        .ask
        .iter()
        .map(|a| format!("\"{}\"", escape_str(a)))
        .collect();
    format!(
        "{{\"protocol\":\"{}\",\"op\":\"eval_use\",\"use_name\":\"{}\",\"ask\":[{}],\"worlds\":[{}],\"evidence\":[{}]}}",
        ACCEL_PROTOCOL_VERSION,
        escape_str(&u.name),
        asks.join(","),
        worlds.join(","),
        evs.join(",")
    )
}

fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_usize(line: &str, key: &str) -> Option<usize> {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat)? + pat.len();
    let rest = line[start..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<usize>().ok()
}

fn extract_json_str_array(line: &str, key: &str) -> Option<Vec<String>> {
    let pat = format!("\"{key}\":[");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    let body = rest[..end].trim();
    if body.is_empty() {
        return Some(Vec::new());
    }
    let mut items = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut s = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        s.push(n);
                    }
                } else if c == '"' {
                    break;
                } else {
                    s.push(c);
                }
            }
            items.push(s);
        }
    }
    Some(items)
}

/// Invoke an external Rust GPU/accelerator binary over versioned stdin/stdout JSONL IPC
/// (`praxis-accel-v1`). The returned proposal is untrusted until verified by `verify_eval_proposal`.
pub fn external_eval_proposal(
    bin_path: &Path,
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> Result<AccelEvalProposal, String> {
    let t0 = Instant::now();
    let req = format_eval_request_jsonl(prog, hist, u);
    let mut child = Command::new(bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "E_ACCEL_VERIFY_MISMATCH: failed to spawn external accelerator '{}': {e}",
                bin_path.display()
            )
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{req}").map_err(|e| {
            format!("E_ACCEL_VERIFY_MISMATCH: failed writing request to accelerator stdin: {e}")
        })?;
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "E_ACCEL_VERIFY_MISMATCH: missing accelerator stdout".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).map_err(|e| {
        format!("E_ACCEL_VERIFY_MISMATCH: failed reading accelerator response: {e}")
    })?;
    let status = child.wait().map_err(|e| {
        format!("E_ACCEL_VERIFY_MISMATCH: failed waiting on accelerator process: {e}")
    })?;
    if !status.success() {
        return Err(format!(
            "E_ACCEL_VERIFY_MISMATCH: external accelerator '{}' exited with status {:?}",
            bin_path.display(),
            status.code()
        ));
    }

    let proto = extract_json_str(&resp_line, "protocol").unwrap_or_default();
    if proto != ACCEL_PROTOCOL_VERSION {
        return Err(format!(
            "E_ACCEL_VERIFY_MISMATCH: unsupported accelerator protocol '{}' (expected '{}')",
            proto, ACCEL_PROTOCOL_VERSION
        ));
    }
    let st = extract_json_str(&resp_line, "status")
        .ok_or_else(|| "E_ACCEL_VERIFY_MISMATCH: accelerator response missing 'status'".to_string())?;
    let surviving_worlds = extract_json_str_array(&resp_line, "surviving_worlds").ok_or_else(
        || "E_ACCEL_VERIFY_MISMATCH: accelerator response missing 'surviving_worlds'".to_string(),
    )?;
    let class_count = extract_json_usize(&resp_line, "class_count").ok_or_else(|| {
        "E_ACCEL_VERIFY_MISMATCH: accelerator response missing 'class_count'".to_string()
    })?;
    let backend = extract_json_str(&resp_line, "backend")
        .unwrap_or_else(|| format!("external:{}", bin_path.display()));

    Ok(AccelEvalProposal {
        use_name: u.name.clone(),
        status: st,
        surviving_worlds,
        class_count,
        backend,
        elapsed_us: t0.elapsed().as_micros(),
    })
}

/// Mandatory AnTT Verify-on-Return gate: cross-checks any untrusted `AccelEvalProposal`
/// against the zero-I/O `praxis_kernel::eval::eval_use` truth source.
///
/// Fails closed with `E_ACCEL_VERIFY_MISMATCH` on ANY discrepancy in status, surviving worlds,
/// or equivalence class count.
pub fn verify_eval_proposal(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
    proposal: AccelEvalProposal,
) -> Result<VerifiedAccelEval, String> {
    let truth = eval_use(prog, hist, u);
    let (truth_status, mut truth_worlds, truth_classes) = match truth.status {
        EvalStatus::Ready {
            surviving_worlds, ..
        } => ("READY", surviving_worlds, 1usize),
        EvalStatus::Breakdown {
            surviving_worlds,
            classes,
            witness_pair: _,
        } => ("BREAKDOWN", surviving_worlds, classes.len()),
        EvalStatus::Conflict(_) => ("CONFLICT", Vec::new(), 0usize),
        EvalStatus::Unsupported { .. } => {
            // Recompute surviving worlds set for UNSUPPORTED comparison
            let mut ws: Vec<String> = prog
                .worlds
                .iter()
                .filter(|w| {
                    hist.active_evidence
                        .iter()
                        .all(|ev| w.get(&ev.attr).map(|v| v == ev.value).unwrap_or(false))
                })
                .map(|w| w.id.clone())
                .collect();
            ws.sort();
            ("UNSUPPORTED", ws, 0usize)
        }
    };
    truth_worlds.sort();
    let mut prop_worlds = proposal.surviving_worlds.clone();
    prop_worlds.sort();

    if proposal.status != truth_status
        || prop_worlds != truth_worlds
        || proposal.class_count != truth_classes
    {
        return Err(format!(
            "E_ACCEL_VERIFY_MISMATCH: accelerator '{}' disagreed with praxis-kernel on use '{}' (proposed status={}, worlds={:?}, classes={} vs kernel status={}, worlds={:?}, classes={})",
            proposal.backend,
            u.name,
            proposal.status,
            prop_worlds,
            proposal.class_count,
            truth_status,
            truth_worlds,
            truth_classes
        ));
    }

    Ok(VerifiedAccelEval {
        proposal,
        kernel_verified: true,
    })
}

/// End-to-end accelerated evaluation entry point: runs selected backend and unconditionally
/// verifies the proposal through `verify_eval_proposal`.
pub fn run_accelerated_eval(
    mode: &AccelMode,
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> Result<Option<VerifiedAccelEval>, String> {
    match mode {
        AccelMode::Off => Ok(None),
        AccelMode::Native => {
            let prop = native_parallel_eval_proposal(prog, hist, u);
            Ok(Some(verify_eval_proposal(prog, hist, u, prop)?))
        }
        AccelMode::External(bin) => {
            let prop = external_eval_proposal(bin, prog, hist, u)?;
            Ok(Some(verify_eval_proposal(prog, hist, u, prop)?))
        }
    }
}
