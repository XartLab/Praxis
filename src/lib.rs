#![forbid(unsafe_code)]
//! PX 0.5 minimal pure-Rust kernel facade (zero external third-party crates).
//!
//! All zero-I/O trusted verification logic lives in `crates/praxis-kernel` (`praxis_kernel`).
//! This root crate re-exports `praxis_kernel` modules directly (keeping 100% API compatibility
//! with all existing tests) and provides thin filesystem/process adapters in `pin`, `praxis`,
//! and `runner`.

pub use praxis_tools::advise;
pub use praxis_tools::anchor;
pub use praxis_tools::diff;
pub use praxis_kernel::anchor_core;
pub use praxis_kernel::eval;
pub use praxis_kernel::guards;
pub use praxis_tools::explain;
pub use praxis_kernel::gate;
pub use praxis_kernel::history;
pub use praxis_kernel::inquire;
pub use praxis_kernel::ir;
pub use praxis_kernel::module;
pub use praxis_tools::mutate;
pub use praxis_kernel::obs;
pub use praxis_tools::onboard;
pub use praxis_kernel::parser;
pub use praxis_tools::render;
pub use praxis_tools::review;
pub use praxis_tools::sarif;
pub use praxis_tools::survey;
pub use praxis_tools::sync;
pub mod scale {
    pub use praxis_kernel::scale::*;
    pub use praxis_tools::scale_tools::{format_scale_report_text, unfold_use_into_scale_entries};
}
pub use praxis_kernel::trust;
pub use praxis_tools::vet;
pub use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;

pub mod accel;
pub mod doctor;
pub mod hook;
pub mod pin;
pub mod praxis;
pub mod repo_cache;
pub mod runner;
pub mod scaffold;
pub mod skill;

use crate::history::ResolvedHistory;
use crate::ir::Program;
use crate::praxis::{PraxisReport, VerifyOptions};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Parse and resolve provenance history of a PX document into `(Program, ResolvedHistory)`.
pub fn load(source: &str) -> Result<(Program, ResolvedHistory), String> {
    praxis_kernel::load(source)
}

/// Pure zero-I/O load and verification directly through `praxis-kernel`.
pub use praxis_kernel::load_and_verify_pure;

/// Iteratively load a `.px` entry file and all transitively `import`ed `.px` modules from disk,
/// returning `(Program, ResolvedHistory, loaded_module_keys, raw_px_sources)` so callers can run
/// Unicode/deception audits over the exact raw text alongside verification.
pub fn load_from_path_with_sources(
    px_path: &Path,
) -> Result<(Program, ResolvedHistory, Vec<String>, BTreeMap<String, String>), String> {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let entry_name = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| format!("cannot determine filename for '{}'", px_path.display()))?;
    let entry_key = module::normalize_module_key(&entry_name)?;

    let entry_src = fs::read_to_string(px_path)
        .map_err(|e| format!("cannot read '{}': {e}", px_path.display()))?;

    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    sources.insert(entry_key.clone(), entry_src);
    queued.insert(entry_key.clone());
    queue.push_back(entry_key.clone());

    while let Some(cur_key) = queue.pop_front() {
        let Some(src) = sources.get(&cur_key) else {
            continue;
        };
        let Ok(parsed) = parser::parse_program(src) else {
            continue;
        };
        for imp in &parsed.imports {
            let dep_key = module::normalize_import_path(&cur_key, &imp.path)?;
            if queued.insert(dep_key.clone()) {
                let dep_path = base_dir.join(&dep_key);
                if let Ok(dep_src) = fs::read_to_string(&dep_path) {
                    sources.insert(dep_key.clone(), dep_src);
                    queue.push_back(dep_key);
                }
            }
        }
    }

    let (prog, hist, order) = module::load_linked_pure(&entry_key, &sources)?;
    Ok((prog, hist, order, sources))
}

/// Iteratively load a `.px` entry file and all transitively `import`ed `.px` modules from disk,
/// handing an immutable in-memory snapshot to `praxis_kernel::module::load_linked_pure`.
pub fn load_from_path(px_path: &Path) -> Result<(Program, ResolvedHistory, Vec<String>), String> {
    let (prog, hist, order, _) = load_from_path_with_sources(px_path)?;
    Ok((prog, hist, order))
}

/// Iteratively load a `.px` entry file and all transitively `import`ed `.px` modules from a
/// read-only Git revision (`git show <rev>:<rel_path>`), enforcing identical Fail-Closed checks.
pub fn load_from_git(
    repo_root: &Path,
    git_rev: &str,
    git_rel: &str,
) -> Result<(Program, ResolvedHistory, Vec<String>), String> {
    let entry_key = module::normalize_module_key(git_rel)?;
    let entry_spec = format!("{git_rev}:{entry_key}");
    let out = Command::new("git")
        .args(["show", &entry_spec])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("cannot run git show '{entry_spec}': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show '{entry_spec}' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let entry_src = String::from_utf8(out.stdout)
        .map_err(|e| format!("git show '{entry_spec}' is not UTF-8: {e}"))?;

    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    sources.insert(entry_key.clone(), entry_src);
    queued.insert(entry_key.clone());
    queue.push_back(entry_key.clone());

    while let Some(cur_key) = queue.pop_front() {
        let Some(src) = sources.get(&cur_key) else {
            continue;
        };
        let Ok(parsed) = parser::parse_program(src) else {
            continue;
        };
        for imp in &parsed.imports {
            let dep_key = module::normalize_import_path(&cur_key, &imp.path)?;
            if queued.insert(dep_key.clone()) {
                let dep_spec = format!("{git_rev}:{dep_key}");
                let dep_out = Command::new("git")
                    .args(["show", &dep_spec])
                    .current_dir(repo_root)
                    .output()
                    .map_err(|e| format!("cannot run git show '{dep_spec}': {e}"))?;
                if dep_out.status.success() {
                    let dep_src = String::from_utf8(dep_out.stdout)
                        .map_err(|e| format!("git show '{dep_spec}' is not UTF-8: {e}"))?;
                    sources.insert(dep_key.clone(), dep_src);
                    queue.push_back(dep_key);
                }
            }
        }
    }

    module::load_linked_pure(&entry_key, &sources)
}

/// Parse, resolve history, and run full PX 0.5 P1-P6 deterministic verification (backwards-compatible).
pub fn load_and_verify(
    source: &str,
    base_dir: Option<&Path>,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    let report = praxis::verify_praxis(&prog, &hist, base_dir);
    Ok((prog, hist, report))
}

/// Parse, resolve history, and run verification with full hardening options (`.obs.jsonl`, `--require-obs-log`, etc.).
pub fn load_and_verify_with_options(
    source: &str,
    base_dir: Option<&Path>,
    mut opts: VerifyOptions,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let (prog, hist) = load(source)?;
    if let Some(dir) = base_dir {
        praxis::populate_artifacts_from_dir(&prog, dir, &mut opts);
    }
    let report = praxis_kernel::praxis::verify_praxis_pure(&prog, &hist, &opts);
    Ok((prog, hist, report))
}

/// Load a `.px` file (including multi-file `import`s) from disk and verify with full options.
pub fn load_path_and_verify_with_options(
    px_path: &Path,
    mut opts: VerifyOptions,
) -> Result<(Program, ResolvedHistory, PraxisReport), String> {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (prog, hist, _, raw_sources) = load_from_path_with_sources(px_path)?;
    if opts.raw_px_sources.is_empty() {
        opts.raw_px_sources = raw_sources;
    }
    praxis::populate_artifacts_from_dir(&prog, base_dir, &mut opts);
    let report = praxis_kernel::praxis::verify_praxis_pure(&prog, &hist, &opts);
    Ok((prog, hist, report))
}
