//! Host filesystem adapter over pure zero-I/O `praxis_kernel::praxis`.

pub use praxis_kernel::praxis::{
    contract_for_file, contract_to_json, contract_to_text, lean_source_contains_sorry, scan_jargon,
    verify_praxis_pure, AskState, AxiomEntry, ContractRelation, ContractReport, HardViolation,
    HonestTier, JargonLeak, PraxisReport, RelationEval, RelationStatus, TobeState, VerifyOptions,
    JARGON_DENYLIST_EN, JARGON_DENYLIST_ZH,
};

use crate::history::ResolvedHistory;
use crate::ir::Program;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Safely expand `subject.scope` patterns relative to `base_dir` into a deterministic
/// `(rel_path -> bytes)` snapshot map. Uses iterative heap-stack traversal (zero recursion),
/// rejects path escapes (`..` or absolute paths), skips `.git` / `target`, and errors if 0 files match.
pub fn expand_scope_files(
    base_dir: &Path,
    patterns: &[String],
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for raw_pat in patterns {
        let pat = validate_scope_pattern(raw_pat)?;
        if let Some((dir_part, file_glob)) = pat.split_once("/**/") {
            let root = if dir_part.is_empty() {
                base_dir.to_path_buf()
            } else {
                base_dir.join(dir_part)
            };
            if !root.exists() {
                continue;
            }
            let mut stack: Vec<PathBuf> = vec![root];
            while let Some(dir) = stack.pop() {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                    let path = entry.path();
                    let fname = entry.file_name();
                    let fname_s = fname.to_string_lossy();
                    if path.is_dir() {
                        if matches!(fname_s.as_ref(), ".git" | "target" | "node_modules") {
                            continue;
                        }
                        stack.push(path);
                    } else if path.is_file() && glob_name_matches(file_glob, &fname_s) {
                        let rel = path.strip_prefix(base_dir).unwrap_or(&path);
                        let key = normalize_rel_path(rel);
                        let bytes = fs::read(&path).map_err(|e| {
                            format!("cannot read scoped file '{}': {e}", path.display())
                        })?;
                        files.insert(key, bytes);
                    }
                }
            }
        } else if let Some(file_glob) = pat.strip_prefix("**/") {
            let mut stack: Vec<PathBuf> = vec![base_dir.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                    let path = entry.path();
                    let fname = entry.file_name();
                    let fname_s = fname.to_string_lossy();
                    if path.is_dir() {
                        if matches!(fname_s.as_ref(), ".git" | "target" | "node_modules") {
                            continue;
                        }
                        stack.push(path);
                    } else if path.is_file() && glob_name_matches(file_glob, &fname_s) {
                        let rel = path.strip_prefix(base_dir).unwrap_or(&path);
                        let key = normalize_rel_path(rel);
                        let bytes = fs::read(&path).map_err(|e| {
                            format!("cannot read scoped file '{}': {e}", path.display())
                        })?;
                        files.insert(key, bytes);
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
                    let key = normalize_rel_path(rel);
                    let bytes = fs::read(&path).map_err(|e| {
                        format!("cannot read scoped file '{}': {e}", path.display())
                    })?;
                    files.insert(key, bytes);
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

/// Expand a subject's declared `scope` globs AND read any files referenced by `subject.anchors`.
///
/// If `scope` is non-empty, `expand_scope_files` must succeed. Anchor-referenced files that exist
/// on disk are merged into the snapshot map (missing anchor files are left absent so the pure
/// kernel reports `E_ANCHOR_NOT_FOUND` cleanly rather than aborting unrelated subjects).
pub fn expand_subject_scope_and_anchors(
    base_dir: &Path,
    subj: &crate::ir::Subject,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = if !subj.scope.is_empty() {
        expand_scope_files(base_dir, &subj.scope)?
    } else {
        BTreeMap::new()
    };
    for rel in praxis_kernel::anchor::anchor_referenced_files(&subj.anchors) {
        if let Ok(pat) = validate_scope_pattern(&rel) {
            if !files.contains_key(&pat) {
                let full = base_dir.join(&pat);
                if full.is_file() {
                    if let Ok(bytes) = fs::read(&full) {
                        files.insert(pat, bytes);
                    }
                }
            }
        }
    }
    Ok(files)
}

/// Load any declared `subject.artifact`, `subject.scope`, and `subject.anchors` snapshots from `dir` into `opts`.
pub fn populate_artifacts_from_dir(prog: &Program, dir: &Path, opts: &mut VerifyOptions) {
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if !opts.artifacts.contains_key(art) && !opts.missing_artifacts.contains_key(art) {
                let p = dir.join(art);
                match fs::read(&p) {
                    Ok(bytes) => {
                        opts.artifacts.insert(art.clone(), bytes);
                    }
                    Err(e) => {
                        opts.missing_artifacts.insert(art.clone(), e.to_string());
                    }
                }
            }
        }
        if (!s.scope.is_empty() || !s.anchors.is_empty())
            && !opts.scope_snapshots.contains_key(&s.id)
            && !opts.scope_errors.contains_key(&s.id)
        {
            match expand_subject_scope_and_anchors(dir, s) {
                Ok(files) => {
                    opts.scope_snapshots.insert(s.id.clone(), files);
                }
                Err(e) => {
                    opts.scope_errors.insert(s.id.clone(), e);
                }
            }
        }
    }
}

/// Backwards-compatible PX 0.5 verifier wrapper delegating to `praxis_kernel::praxis::verify_praxis_pure`.
pub fn verify_praxis(
    prog: &Program,
    hist: &ResolvedHistory,
    base_dir: Option<&Path>,
) -> PraxisReport {
    let mut opts = VerifyOptions::default();
    if let Some(dir) = base_dir {
        populate_artifacts_from_dir(prog, dir, &mut opts);
    }
    verify_praxis_pure(prog, hist, &opts)
}
