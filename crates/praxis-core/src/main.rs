#![forbid(unsafe_code)]
//! `praxis-core`: Independent minimal re-checker binary for Praxis (PX 0.5).
//!
//! Compile-time isolated from the `praxis` CLI, `runner`, and `render` modules:
//! depends strictly on the zero-I/O `praxis-kernel` crate alone.
//! Independently re-parses `.px`, verifies `.pins`, cryptographically verifies
//! `.obs.jsonl` hash chains + live `command_sha256` / `artifact_sha256` freshness,
//! runs `praxis-kernel` verification, and emits deterministic `.verdict.axioms`.

use praxis_kernel::obs::parse_and_verify_obs_jsonl;
use praxis_kernel::pin::{
    compute_pins_pure, parse_pins, verify_pins, ArtifactMap, PinDrift, EXIT_SPEC_TAMPER,
};
use praxis_kernel::praxis::{verify_praxis_pure, VerifyOptions};
use praxis_kernel::trust::{format_verdict_axioms, verdict_axioms_to_json};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

enum CoreErr {
    Error(String),
    Tamper(String),
}

fn usage() -> &'static str {
    "praxis-core 0.5.0 — independent minimal re-checker (TCB = praxis-kernel only)\n\n\
     Usage:\n\
       praxis-core <file.px> [--pins <file.pins>] [--log <file.obs.jsonl>] [--require-obs-log] [--allow-spec-edit] [--out-axioms <file>] [--json]\n\n\
     Exit codes:\n\
       0  kernel_checked=true (check verdict.axioms / `clean` for TrustedAdmission status)\n\
       1  Parse, I/O, or kernel hard violation\n\
       3  Tamper detected (pin drift or .obs.jsonl hash-chain corruption)\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(CoreErr::Tamper(msg)) => {
            eprintln!("praxis-core tamper: {msg}");
            ExitCode::from(EXIT_SPEC_TAMPER)
        }
        Err(CoreErr::Error(msg)) => {
            eprintln!("praxis-core error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn default_sidecar(px_path: &Path, suffix: &str) -> PathBuf {
    let mut s = px_path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn load_artifacts_from_disk(
    prog: &praxis_kernel::ir::Program,
    base_dir: &Path,
) -> (ArtifactMap, BTreeMap<String, String>) {
    let mut artifacts = ArtifactMap::new();
    let mut missing = BTreeMap::new();
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if artifacts.contains_key(art) || missing.contains_key(art) {
                continue;
            }
            let p = base_dir.join(art);
            match fs::read(&p) {
                Ok(bytes) => {
                    artifacts.insert(art.clone(), bytes);
                }
                Err(e) => {
                    missing.insert(art.clone(), e.to_string());
                }
            }
        }
    }
    (artifacts, missing)
}

/// Write `.verdict.axioms` using temp -> read-back verify -> atomic rename.
fn write_axioms_atomic(path: &Path, content: &str) -> Result<(), CoreErr> {
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    fs::write(&tmp, content)
        .map_err(|e| CoreErr::Error(format!("cannot write temp '{}': {e}", tmp.display())))?;
    let back = fs::read_to_string(&tmp).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CoreErr::Error(format!("read_back failed for '{}': {e}", tmp.display()))
    })?;
    if back != content || !back.starts_with("# praxis-verdict-axioms v1\n") {
        let _ = fs::remove_file(&tmp);
        return Err(CoreErr::Error(format!(
            "read_back mismatch while writing '{}'",
            path.display()
        )));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        CoreErr::Error(format!("atomic rename to '{}' failed: {e}", path.display()))
    })?;
    Ok(())
}

fn run(args: &[String]) -> Result<String, CoreErr> {
    let px_path = Path::new(&args[0]);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut pins_override: Option<PathBuf> = None;
    let mut log_override: Option<PathBuf> = None;
    let mut out_axioms: Option<PathBuf> = None;
    let mut require_obs_log = false;
    let mut allow_spec_edit = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pins" => {
                i += 1;
                pins_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--pins requires a path".to_string()))?,
                ));
            }
            "--log" => {
                i += 1;
                log_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--log requires a path".to_string()))?,
                ));
            }
            "--out-axioms" => {
                i += 1;
                out_axioms = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    CoreErr::Error("--out-axioms requires a path".to_string())
                })?));
            }
            "--require-obs-log" => require_obs_log = true,
            "--allow-spec-edit" => allow_spec_edit = true,
            "--json" => as_json = true,
            other => return Err(CoreErr::Error(format!("unknown flag '{other}'"))),
        }
        i += 1;
    }

    let source = fs::read_to_string(px_path)
        .map_err(|e| CoreErr::Error(format!("cannot read '{}': {e}", px_path.display())))?;
    let (prog, hist) = praxis_kernel::load(&source).map_err(CoreErr::Error)?;
    let (artifacts, missing_artifacts) = load_artifacts_from_disk(&prog, base_dir);

    // 1. Independently verify `.pins` unless explicitly bypassed with `--allow-spec-edit`.
    let pin_status = if allow_spec_edit {
        "bypassed(--allow-spec-edit)".to_string()
    } else {
        let candidate = pins_override.unwrap_or_else(|| default_sidecar(px_path, ".pins"));
        if candidate.exists() {
            let pins_src = fs::read_to_string(&candidate).map_err(|e| {
                CoreErr::Error(format!("cannot read pins '{}': {e}", candidate.display()))
            })?;
            let pinned = parse_pins(&pins_src).map_err(CoreErr::Tamper)?;
            let current = compute_pins_pure(&prog, &artifacts);
            let drifts = verify_pins(&pinned, &current);
            if !drifts.is_empty() {
                let mut lines = vec![format!(
                    "pinned spec/artifact drifted against '{}' ({} drift(s)):",
                    candidate.display(),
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
                return Err(CoreErr::Tamper(lines.join("\n")));
            }
            format!("verified({})", pinned.len())
        } else {
            "no_pins_file".to_string()
        }
    };

    // 2. Independently load & cryptographically verify `.obs.jsonl` hash chain if present or specified.
    let (obs_log, obs_log_status) = match log_override {
        Some(lp) => {
            let raw = fs::read_to_string(&lp)
                .map_err(|e| CoreErr::Error(format!("cannot read log '{}': {e}", lp.display())))?;
            let recs = parse_and_verify_obs_jsonl(&raw)
                .map_err(|e| CoreErr::Tamper(e.to_string()))?;
            let status = format!("verified({} records)", recs.len());
            (Some(recs), status)
        }
        None => {
            let auto = default_sidecar(px_path, ".obs.jsonl");
            if auto.exists() {
                let raw = fs::read_to_string(&auto).map_err(|e| {
                    CoreErr::Error(format!("cannot read log '{}': {e}", auto.display()))
                })?;
                let recs = parse_and_verify_obs_jsonl(&raw)
                    .map_err(|e| CoreErr::Tamper(e.to_string()))?;
                let status = format!("verified({} records)", recs.len());
                (Some(recs), status)
            } else {
                (None, "none".to_string())
            }
        }
    };

    let opts = VerifyOptions {
        artifacts,
        missing_artifacts,
        obs_log,
        require_obs_log,
        allow_spec_edit,
        pin_status,
        obs_log_status,
    };

    let report = verify_praxis_pure(&prog, &hist, &opts);
    let va = report.to_verdict_axioms();
    let va_text = format_verdict_axioms(&va);

    if let Some(out_path) = &out_axioms {
        write_axioms_atomic(out_path, &va_text)?;
    }

    if !report.is_valid() {
        let msgs: Vec<String> = report
            .hard_violations
            .iter()
            .map(|v| format!("[{}] line {} ({}): {}", v.code, v.line, v.entity, v.message))
            .collect();
        return Err(CoreErr::Error(format!(
            "verification failed ({} hard violation(s)):\n{}",
            msgs.len(),
            msgs.join("\n")
        )));
    }

    if as_json {
        Ok(verdict_axioms_to_json(&va))
    } else {
        Ok(va_text.trim_end().to_string())
    }
}
