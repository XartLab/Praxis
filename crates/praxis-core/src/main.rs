#![forbid(unsafe_code)]
//! `praxis-core`: Independent minimal re-checker binary for Praxis (PX 0.5).
//!
//! Compile-time isolated from the `praxis` CLI, `runner`, and `render` modules:
//! depends strictly on the zero-I/O `praxis-kernel` crate alone.
//! Independently re-parses `.px`, verifies `.pins`, cryptographically verifies
//! `.obs.jsonl` hash chains + live `command_sha256` / `artifact_sha256` freshness,
//! runs `praxis-kernel` verification, and emits deterministic `.verdict.axioms`.

mod ref_oracle;

use praxis_kernel::history::ResolvedHistory;
use praxis_kernel::ir::Program;
use praxis_kernel::module::{load_linked_pure, normalize_import_path, normalize_module_key};
use praxis_kernel::obs::{
    parse_and_verify_obs_jsonl_with_meta, parse_and_verify_obs_shards, EpochCheckpointMeta,
    ObservationRecord,
};
use praxis_kernel::parser::parse_program;
use praxis_kernel::pin::{
    compute_pins_pure, compute_spec_pins_pure, parse_pins, verify_pins, ArtifactMap, PinDrift,
    EXIT_SPEC_TAMPER,
};
use praxis_kernel::praxis::{verify_praxis_pure, VerifyOptions};
use praxis_kernel::trust::{format_verdict_axioms, verdict_axioms_to_json};
use praxis_kernel::PRAXIS_KERNEL_BUILD_ID;
use ref_oracle::{cross_check, EXIT_ORACLE_DISAGREEMENT};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

enum CoreErr {
    Error(String),
    Tamper(String),
    OracleDisagreement(String),
}

fn usage() -> &'static str {
    "praxis-core 0.6.0 — independent minimal re-checker (TCB = praxis-kernel only)\n\n\
     Usage:\n\
       praxis-core <file.px> [--pins <file.pins>] [--git-base <rev>] [--log <file.obs.jsonl|obs_dir>] [--obs-dir <dir>] [--slot <without-holes|with-holes>] [--min-kill-ratio <0..=100>] [--require-clean-env] [--require-obs-log] [--require-seen-red] [--require-mutation-witness] [--cross-check] [--allow-spec-edit] [--out-axioms <file>] [--json]\n\
       praxis-core --scale <file.pxs> [--pins <file.pins>] [--json]\n\
       praxis-core --version\n\n\
     Exit codes:\n\
       0  kernel_checked=true (check verdict.axioms / `clean` for TrustedAdmission status)\n\
       1  Parse, I/O, or kernel hard violation\n\
       3  Tamper detected (pin drift, git-base spec drift, or .obs.jsonl/shard hash-chain corruption)\n\
       4  Cross-check soundness disagreement between praxis-kernel and independent ref_oracle\n"
}

fn validate_slot_name(slot: &str) -> Result<String, CoreErr> {
    match slot {
        "without-holes" | "with-holes" => Ok(slot.to_string()),
        other => Err(CoreErr::Error(format!(
            "unknown --slot '{other}' (expected 'without-holes' or 'with-holes')"
        ))),
    }
}

fn default_slot_log_path(px_path: &Path, slot: &str) -> PathBuf {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "praxis.px".to_string());
    base_dir
        .join(".praxis")
        .join("slots")
        .join(slot)
        .join(format!("{fname}.obs.jsonl"))
}

fn default_sharded_obs_dir(px_path: &Path, slot: Option<&str>) -> PathBuf {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match slot {
        Some(s) => base_dir.join(".praxis").join("slots").join(s).join("obs"),
        None => base_dir.join(".praxis").join("obs"),
    }
}

fn read_obs_path_or_dir(
    path: &Path,
) -> Result<(Vec<ObservationRecord>, Vec<EpochCheckpointMeta>, String), CoreErr> {
    if path.is_dir() {
        let mut shards: BTreeMap<String, String> = BTreeMap::new();
        let entries = fs::read_dir(path)
            .map_err(|e| CoreErr::Error(format!("cannot read obs dir '{}': {e}", path.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| CoreErr::Error(format!("obs dir entry error: {e}")))?;
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if let Some(sid) = name.strip_suffix(".jsonl") {
                        let raw = fs::read_to_string(&p).map_err(|e| {
                            CoreErr::Error(format!("cannot read obs shard '{}': {e}", p.display()))
                        })?;
                        shards.insert(sid.to_string(), raw);
                    }
                }
            }
        }
        let shard_count = shards.len();
        let (recs, epochs) =
            parse_and_verify_obs_shards(&shards).map_err(|e| CoreErr::Tamper(e.to_string()))?;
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
        let raw = fs::read_to_string(path)
            .map_err(|e| CoreErr::Error(format!("cannot read log '{}': {e}", path.display())))?;
        let (recs, ec) =
            parse_and_verify_obs_jsonl_with_meta(&raw).map_err(|e| CoreErr::Tamper(e.to_string()))?;
        let epochs: Vec<EpochCheckpointMeta> = ec.into_iter().collect();
        let status = if epochs.is_empty() {
            format!("verified({} records)", recs.len())
        } else {
            format!("verified({} records, compacted)", recs.len())
        };
        Ok((recs, epochs, status))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!(
            "praxis-core 0.6.0 (kernel_build_id: {})",
            PRAXIS_KERNEL_BUILD_ID
        );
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
        Err(CoreErr::OracleDisagreement(msg)) => {
            eprintln!("praxis-core cross-check disagreement: {msg}");
            ExitCode::from(EXIT_ORACLE_DISAGREEMENT)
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

fn normalize_rel_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

fn validate_scope_pattern(pat: &str) -> Result<String, String> {
    let p = pat.trim().replace('\\', "/");
    let p = p.strip_prefix("./").unwrap_or(&p).to_string();
    if p.is_empty()
        || p.starts_with('/')
        || p.split('/').any(|seg| seg == "..")
        || p.contains('\0')
    {
        return Err(format!(
            "invalid scope pattern '{}' (must be a workspace-relative path without '..')",
            pat
        ));
    }
    Ok(p)
}

fn glob_name_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix('*') {
        return name.ends_with(rest);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    if let Some((pre, suf)) = pattern.split_once('*') {
        return name.len() >= pre.len() + suf.len()
            && name.starts_with(pre)
            && name.ends_with(suf);
    }
    name == pattern
}

fn expand_scope_files(base_dir: &Path, patterns: &[String]) -> Result<ArtifactMap, String> {
    let mut files = ArtifactMap::new();
    for raw_pat in patterns {
        let pat = validate_scope_pattern(raw_pat)?;
        if let Some((dir_part, file_glob)) = pat
            .split_once("/**/")
            .or_else(|| pat.strip_suffix("/**").map(|d| (d, "*")))
        {
            let root = if dir_part.is_empty() {
                base_dir.to_path_buf()
            } else {
                base_dir.join(dir_part)
            };
            if !root.exists() {
                continue;
            }
            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                    let path = entry.path();
                    let fname = entry.file_name();
                    let fname_s = fname.to_string_lossy();
                    if path.is_dir() {
                        if matches!(
                            fname_s.as_ref(),
                            ".git" | "target" | "node_modules" | ".praxis" | ".scratch"
                        ) {
                            continue;
                        }
                        stack.push(path);
                    } else if path.is_file() && glob_name_matches(file_glob, &fname_s) {
                        let rel = path.strip_prefix(base_dir).unwrap_or(&path);
                        let bytes = fs::read(&path).map_err(|e| {
                            format!("cannot read scoped file '{}': {e}", path.display())
                        })?;
                        files.insert(normalize_rel_path(rel), bytes);
                    }
                }
            }
        } else if let Some(file_glob) = pat.strip_prefix("**/") {
            let mut stack = vec![base_dir.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                    let path = entry.path();
                    let fname = entry.file_name();
                    let fname_s = fname.to_string_lossy();
                    if path.is_dir() {
                        if matches!(
                            fname_s.as_ref(),
                            ".git" | "target" | "node_modules" | ".praxis" | ".scratch"
                        ) {
                            continue;
                        }
                        stack.push(path);
                    } else if path.is_file() && glob_name_matches(file_glob, &fname_s) {
                        let rel = path.strip_prefix(base_dir).unwrap_or(&path);
                        let bytes = fs::read(&path).map_err(|e| {
                            format!("cannot read scoped file '{}': {e}", path.display())
                        })?;
                        files.insert(normalize_rel_path(rel), bytes);
                    }
                }
            }
        } else if pat.contains('*') {
            let (dir_part, file_glob) = match pat.rsplit_once('/') {
                Some((d, g)) => (d, g),
                None => ("", pat.as_str()),
            };
            let dir = if dir_part.is_empty() {
                base_dir.to_path_buf()
            } else {
                base_dir.join(dir_part)
            };
            if !dir.exists() {
                continue;
            }
            let entries = fs::read_dir(&dir)
                .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                let path = entry.path();
                let fname = entry.file_name();
                let fname_s = fname.to_string_lossy();
                if path.is_file() && glob_name_matches(file_glob, &fname_s) {
                    let rel = path.strip_prefix(base_dir).unwrap_or(&path);
                    let bytes = fs::read(&path).map_err(|e| {
                        format!("cannot read scoped file '{}': {e}", path.display())
                    })?;
                    files.insert(normalize_rel_path(rel), bytes);
                }
            }
        } else {
            let full = base_dir.join(&pat);
            if full.is_dir() {
                return Err(format!(
                    "scope entry '{}' is a directory; use a glob like '{}/**/*.rs'",
                    raw_pat, pat
                ));
            }
            let bytes = fs::read(&full)
                .map_err(|e| format!("scoped file '{}' unreadable: {e}", raw_pat))?;
            files.insert(pat, bytes);
        }
    }
    if files.is_empty() {
        return Err(format!(
            "scope patterns {:?} matched 0 files under '{}'",
            patterns,
            base_dir.display()
        ));
    }
    Ok(files)
}

#[allow(clippy::type_complexity)]
fn load_artifacts_and_scopes_from_disk(
    prog: &praxis_kernel::ir::Program,
    base_dir: &Path,
) -> (
    ArtifactMap,
    BTreeMap<String, String>,
    BTreeMap<String, ArtifactMap>,
    BTreeMap<String, String>,
) {
    let mut artifacts = ArtifactMap::new();
    let mut missing = BTreeMap::new();
    let mut scope_snapshots = BTreeMap::new();
    let mut scope_errors = BTreeMap::new();
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if !artifacts.contains_key(art) && !missing.contains_key(art) {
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
        let has_scope_or_anchors = !s.scope.is_empty() || !s.anchors.is_empty();
        if has_scope_or_anchors
            && !scope_snapshots.contains_key(&s.id)
            && !scope_errors.contains_key(&s.id)
        {
            let mut combined: ArtifactMap = ArtifactMap::new();
            let mut had_scope_err = false;
            if !s.scope.is_empty() {
                match expand_scope_files(base_dir, &s.scope) {
                    Ok(files) => {
                        combined = files;
                    }
                    Err(e) => {
                        scope_errors.insert(s.id.clone(), e);
                        had_scope_err = true;
                    }
                }
            }
            if !had_scope_err && !s.anchors.is_empty() {
                for rel in praxis_kernel::anchor_core::anchor_referenced_files(&s.anchors) {
                    if !combined.contains_key(&rel) {
                        let p = base_dir.join(&rel);
                        if let Ok(bytes) = fs::read(&p) {
                            combined.insert(rel, bytes);
                        }
                    }
                }
            }
            if !had_scope_err {
                scope_snapshots.insert(s.id.clone(), combined);
            }
        }
    }
    (artifacts, missing, scope_snapshots, scope_errors)
}

fn load_from_path(
    px_path: &Path,
) -> Result<(Program, ResolvedHistory, Vec<String>, BTreeMap<String, String>), CoreErr> {
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let entry_name = px_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| {
            CoreErr::Error(format!(
                "cannot determine filename for '{}'",
                px_path.display()
            ))
        })?;
    let entry_key = normalize_module_key(&entry_name).map_err(CoreErr::Error)?;
    let entry_src = fs::read_to_string(px_path)
        .map_err(|e| CoreErr::Error(format!("cannot read '{}': {e}", px_path.display())))?;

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
        let Ok(parsed) = parse_program(src) else {
            continue;
        };
        for imp in &parsed.imports {
            let dep_key = normalize_import_path(&cur_key, &imp.path).map_err(CoreErr::Error)?;
            if queued.insert(dep_key.clone()) {
                let dep_path = base_dir.join(&dep_key);
                if let Ok(dep_src) = fs::read_to_string(&dep_path) {
                    sources.insert(dep_key.clone(), dep_src);
                    queue.push_back(dep_key);
                }
            }
        }
    }

    let (prog, hist, order) = load_linked_pure(&entry_key, &sources).map_err(CoreErr::Error)?;
    Ok((prog, hist, order, sources))
}

fn load_from_git(
    repo_root: &Path,
    git_rev: &str,
    git_rel: &str,
) -> Result<(Program, ResolvedHistory, Vec<String>), CoreErr> {
    let entry_key = normalize_module_key(git_rel).map_err(CoreErr::Error)?;
    let entry_spec = format!("{git_rev}:{entry_key}");
    let out = Command::new("git")
        .args(["show", &entry_spec])
        .current_dir(repo_root)
        .output()
        .map_err(|e| CoreErr::Error(format!("cannot run git show '{entry_spec}': {e}")))?;
    if !out.status.success() {
        return Err(CoreErr::Error(format!(
            "git show '{entry_spec}' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let entry_src = String::from_utf8(out.stdout)
        .map_err(|e| CoreErr::Error(format!("git show '{entry_spec}' is not UTF-8: {e}")))?;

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
        let Ok(parsed) = parse_program(src) else {
            continue;
        };
        for imp in &parsed.imports {
            let dep_key = normalize_import_path(&cur_key, &imp.path).map_err(CoreErr::Error)?;
            if queued.insert(dep_key.clone()) {
                let dep_spec = format!("{git_rev}:{dep_key}");
                let dep_out = Command::new("git")
                    .args(["show", &dep_spec])
                    .current_dir(repo_root)
                    .output()
                    .map_err(|e| CoreErr::Error(format!("cannot run git show '{dep_spec}': {e}")))?;
                if dep_out.status.success() {
                    let dep_src = String::from_utf8(dep_out.stdout).map_err(|e| {
                        CoreErr::Error(format!("git show '{dep_spec}' is not UTF-8: {e}"))
                    })?;
                    sources.insert(dep_key.clone(), dep_src);
                    queue.push_back(dep_key);
                }
            }
        }
    }

    load_linked_pure(&entry_key, &sources).map_err(CoreErr::Error)
}

fn check_git_base_anchor(
    prog: &praxis_kernel::ir::Program,
    px_path: &Path,
    base_dir: &Path,
    git_rev: &str,
    allow_spec_edit: bool,
) -> Result<(bool, String), CoreErr> {
    let canon_px = fs::canonicalize(px_path).map_err(|e| {
        CoreErr::Error(format!(
            "cannot resolve canonical path for '{}': {e}",
            px_path.display()
        ))
    })?;
    let top_out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(base_dir)
        .output()
        .map_err(|e| CoreErr::Error(format!("cannot run git rev-parse: {e}")))?;
    if !top_out.status.success() {
        return Err(CoreErr::Error(format!(
            "git-base check requires a git repository: {}",
            String::from_utf8_lossy(&top_out.stderr).trim()
        )));
    }
    let repo_root_raw = String::from_utf8_lossy(&top_out.stdout).trim().to_string();
    let repo_root = fs::canonicalize(&repo_root_raw).unwrap_or_else(|_| PathBuf::from(&repo_root_raw));
    let rel_px = canon_px
        .strip_prefix(&repo_root)
        .map_err(|_| {
            CoreErr::Error(format!(
                "file '{}' is outside git repository '{}'",
                canon_px.display(),
                repo_root.display()
            ))
        })?;
    let git_rel = normalize_rel_path(rel_px);
    let spec = format!("{git_rev}:{git_rel}");
    let (base_prog, _, _) = load_from_git(&repo_root, git_rev, &git_rel)?;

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
            "spec drifted against read-only Git anchor '{}' ({} drift(s)):",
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
        return Err(CoreErr::Tamper(lines.join("\n")));
    }
    Ok((
        false,
        format!("verified({git_rev}, {} entries)", base_pins.len()),
    ))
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

fn run_scale_core(args: &[String]) -> Result<String, CoreErr> {
    let pxs_path = Path::new(
        args.get(1)
            .ok_or_else(|| CoreErr::Error("--scale requires a <file.pxs> path".to_string()))?,
    );
    let mut pins_override: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--pins" => {
                i += 1;
                pins_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--pins requires a path".to_string()))?,
                ));
            }
            "--json" => as_json = true,
            other => return Err(CoreErr::Error(format!("unknown --scale flag '{other}'"))),
        }
        i += 1;
    }

    let raw = fs::read_to_string(pxs_path)
        .map_err(|e| CoreErr::Error(format!("cannot read scale file '{}': {e}", pxs_path.display())))?;
    let doc = praxis_kernel::scale::parse_scale_document(&raw).map_err(CoreErr::Error)?;

    let pins_path = pins_override.unwrap_or_else(|| default_sidecar(pxs_path, ".pins"));
    let locked_pins = if pins_path.exists() {
        let pins_src = fs::read_to_string(&pins_path)
            .map_err(|e| CoreErr::Error(format!("cannot read pins '{}': {e}", pins_path.display())))?;
        Some(parse_pins(&pins_src).map_err(CoreErr::Tamper)?)
    } else {
        None
    };

    let report = praxis_kernel::scale::weigh_scale_document(&doc, locked_pins.as_ref());
    let rendered = if as_json {
        praxis_kernel::scale::scale_report_to_json(&report)
    } else {
        let mut lines = vec![format!(
            "PX {} scale (kernel_checked={}, tamper={}, pin_status={})",
            report.kernel_version, report.kernel_checked, report.tamper_detected, report.pin_status
        )];
        for r in &report.readings {
            lines.push(format!(
                "[{}] {} ({} -> {}, modal={}, support={}, hist={})",
                r.reading.as_str(),
                r.prop_id,
                r.stance.as_str(),
                r.observed.as_str(),
                r.ground_modality.as_str(),
                r.ground_support.display(),
                r.ground_historicity.display()
            ));
        }
        lines.join("\n")
    };

    if report.tamper_detected {
        return Err(CoreErr::Tamper(rendered));
    }
    if !report.kernel_checked {
        return Err(CoreErr::Error(rendered));
    }
    Ok(rendered)
}

fn run(args: &[String]) -> Result<String, CoreErr> {
    if args[0].as_str() == "--scale" {
        return run_scale_core(args);
    }
    let px_path = Path::new(&args[0]);
    let base_dir = px_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut pins_override: Option<PathBuf> = None;
    let mut git_base_rev: Option<String> = None;
    let mut log_override: Option<PathBuf> = None;
    let mut out_axioms: Option<PathBuf> = None;
    let mut require_slot: Option<String> = None;
    let mut min_kill_ratio_pct: Option<u8> = None;
    let mut step_limit: Option<usize> = None;
    let mut require_clean_env = false;
    let mut require_obs_log = false;
    let mut require_seen_red = false;
    let mut require_mutation_witness = false;
    let mut do_cross_check = false;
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
            "--git-base" => {
                i += 1;
                git_base_rev = Some(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--git-base requires a git revision".to_string()))?
                        .clone(),
                );
            }
            "--log" => {
                i += 1;
                log_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--log requires a path".to_string()))?,
                ));
            }
            "--obs-dir" => {
                i += 1;
                log_override = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| CoreErr::Error("--obs-dir requires a directory path".to_string()))?,
                ));
            }
            "--slot" => {
                i += 1;
                let s = args.get(i).ok_or_else(|| {
                    CoreErr::Error("--slot requires 'without-holes' or 'with-holes'".to_string())
                })?;
                require_slot = Some(validate_slot_name(s)?);
            }
            "--min-kill-ratio" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CoreErr::Error("--min-kill-ratio requires an integer in 0..=100".to_string())
                })?;
                let pct = v
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| p <= 100)
                    .ok_or_else(|| {
                        CoreErr::Error(format!(
                            "invalid --min-kill-ratio '{v}' (expected integer 0..=100)"
                        ))
                    })?;
                min_kill_ratio_pct = Some(pct);
            }
            "--step-limit" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    CoreErr::Error("--step-limit requires a positive integer".to_string())
                })?;
                let n = v.parse::<usize>().ok().filter(|&x| x > 0).ok_or_else(|| {
                    CoreErr::Error(format!(
                        "invalid --step-limit '{v}' (expected positive integer)"
                    ))
                })?;
                step_limit = Some(n);
            }
            "--out-axioms" => {
                i += 1;
                out_axioms = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    CoreErr::Error("--out-axioms requires a path".to_string())
                })?));
            }
            "--require-clean-env" => require_clean_env = true,
            "--require-obs-log" => require_obs_log = true,
            "--require-seen-red" => require_seen_red = true,
            "--require-mutation-witness" => require_mutation_witness = true,
            "--cross-check" => do_cross_check = true,
            "--allow-spec-edit" => allow_spec_edit = true,
            "--json" => as_json = true,
            other => return Err(CoreErr::Error(format!("unknown flag '{other}'"))),
        }
        i += 1;
    }

    let (prog, hist, _, raw_px_sources) = load_from_path(px_path)?;
    let (artifacts, missing_artifacts, scope_snapshots, scope_errors) =
        load_artifacts_and_scopes_from_disk(&prog, base_dir);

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

    // 1b. Read-only Git trust anchor (`--git-base <rev>`): blocks deleted/re-pinned `.pins` forgery.
    let (git_anchor_bypass, git_base_status) = match git_base_rev.as_deref() {
        Some(rev) => check_git_base_anchor(&prog, px_path, base_dir, rev, allow_spec_edit)?,
        None => (false, "not_checked".to_string()),
    };

    // 2. Independently load & cryptographically verify `.obs.jsonl` or sharded `.praxis/obs/` hash chains.
    let (obs_log, compacted_epochs, obs_log_status) = match log_override {
        Some(lp) => {
            let (recs, epochs, status) = read_obs_path_or_dir(&lp)?;
            (Some(recs), epochs, status)
        }
        None => {
            let sharded_dir = default_sharded_obs_dir(px_path, require_slot.as_deref());
            let legacy_file = match require_slot.as_deref() {
                Some(slot) => default_slot_log_path(px_path, slot),
                None => default_sidecar(px_path, ".obs.jsonl"),
            };
            if sharded_dir.is_dir() {
                let (recs, epochs, status) = read_obs_path_or_dir(&sharded_dir)?;
                (Some(recs), epochs, status)
            } else if legacy_file.exists() {
                let (recs, epochs, status) = read_obs_path_or_dir(&legacy_file)?;
                (Some(recs), epochs, status)
            } else {
                (None, Vec::new(), "none".to_string())
            }
        }
    };

    let opts = VerifyOptions {
        artifacts,
        missing_artifacts,
        scope_snapshots,
        scope_errors,
        obs_log,
        compacted_epochs,
        require_obs_log,
        require_seen_red,
        require_mutation_witness,
        require_slot,
        min_kill_ratio_pct,
        require_clean_env,
        allow_spec_edit,
        git_anchor_bypass,
        step_limit,
        raw_px_sources,
        pin_status,
        obs_log_status,
        git_base_status,
    };

    let report = verify_praxis_pure(&prog, &hist, &opts);
    if do_cross_check {
        let diffs = cross_check(&prog, &hist, &opts, &report);
        if !diffs.is_empty() {
            let lines: Vec<String> = diffs.iter().map(|d| format!("  - {d}")).collect();
            return Err(CoreErr::OracleDisagreement(format!(
                "{} soundness disagreement(s) between praxis-kernel and ref_oracle:\n{}",
                lines.len(),
                lines.join("\n")
            )));
        }
    }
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
