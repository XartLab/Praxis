//! Host filesystem adapter over pure zero-I/O `praxis_kernel::praxis`.

pub use praxis_kernel::praxis::{
    lean_source_contains_sorry, scan_jargon, verify_praxis_pure, AskState, AxiomEntry,
    HardViolation, HonestTier, JargonLeak, PraxisReport, RelationEval, RelationStatus, TobeState,
    VerifyOptions, JARGON_DENYLIST_EN, JARGON_DENYLIST_ZH,
};
pub use praxis_tools::scale_tools::{
    contract_for_file, contract_to_json, contract_to_text, ContractRelation, ContractReport,
};

use crate::history::ResolvedHistory;
use crate::ir::Program;
use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Debug, Clone)]
struct CachedDirEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
    is_file: bool,
}

/// Per-invocation directory listing & file byte cache avoiding repeated stat/read_dir/read
/// syscalls when multiple subjects share overlapping scopes (e.g. 30+ subjects over FUSE).
#[derive(Default)]
struct DirReadCache {
    dir_entries: BTreeMap<PathBuf, Vec<CachedDirEntry>>,
    file_bytes: BTreeMap<String, Vec<u8>>,
}

impl DirReadCache {
    fn read_dir_cached(&mut self, dir: &Path) -> Result<&[CachedDirEntry], String> {
        if !self.dir_entries.contains_key(dir) {
            let entries = fs::read_dir(dir)
                .map_err(|e| format!("cannot read scope dir '{}': {e}", dir.display()))?;
            let mut list = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| format!("scope dir entry error: {e}"))?;
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let (is_dir, is_file) = match entry.file_type() {
                    Ok(ft) if !ft.is_symlink() => (ft.is_dir(), ft.is_file()),
                    _ => (path.is_dir(), path.is_file()),
                };
                list.push(CachedDirEntry {
                    name,
                    path,
                    is_dir,
                    is_file,
                });
            }
            self.dir_entries.insert(dir.to_path_buf(), list);
        }
        Ok(self.dir_entries.get(dir).map(Vec::as_slice).unwrap_or(&[]))
    }

    fn read_file_cached(&mut self, key: &str, full_path: &Path) -> Result<Vec<u8>, String> {
        if let Some(bytes) = self.file_bytes.get(key) {
            return Ok(bytes.clone());
        }
        let bytes = fs::read(full_path)
            .map_err(|e| format!("cannot read scoped file '{}': {e}", full_path.display()))?;
        self.file_bytes.insert(key.to_string(), bytes.clone());
        Ok(bytes)
    }
}

/// Expand `subject.scope` patterns into normalized workspace-relative paths without reading
/// any file contents (strictly iterative, cached directory listings).
fn expand_scope_paths_cached(
    base_dir: &Path,
    patterns: &[String],
    cache: &mut DirReadCache,
) -> Result<BTreeSet<String>, String> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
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
            let mut stack: Vec<PathBuf> = vec![root];
            while let Some(dir) = stack.pop() {
                let entries = cache.read_dir_cached(&dir)?.to_vec();
                for entry in entries {
                    if entry.is_dir {
                        if matches!(
                            entry.name.as_str(),
                            ".git" | "target" | "node_modules" | ".praxis" | ".scratch"
                        ) {
                            continue;
                        }
                        stack.push(entry.path);
                    } else if entry.is_file && glob_name_matches(file_glob, &entry.name) {
                        let rel = entry.path.strip_prefix(base_dir).unwrap_or(&entry.path);
                        keys.insert(normalize_rel_path(rel));
                    }
                }
            }
        } else if let Some(file_glob) = pat.strip_prefix("**/") {
            let mut stack: Vec<PathBuf> = vec![base_dir.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let entries = cache.read_dir_cached(&dir)?.to_vec();
                for entry in entries {
                    if entry.is_dir {
                        if matches!(
                            entry.name.as_str(),
                            ".git" | "target" | "node_modules" | ".praxis" | ".scratch"
                        ) {
                            continue;
                        }
                        stack.push(entry.path);
                    } else if entry.is_file && glob_name_matches(file_glob, &entry.name) {
                        let rel = entry.path.strip_prefix(base_dir).unwrap_or(&entry.path);
                        keys.insert(normalize_rel_path(rel));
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
            let entries = cache.read_dir_cached(&dir)?.to_vec();
            for entry in entries {
                if entry.is_file && glob_name_matches(file_glob, &entry.name) {
                    let rel = entry.path.strip_prefix(base_dir).unwrap_or(&entry.path);
                    keys.insert(normalize_rel_path(rel));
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
            if !full.is_file() {
                return Err(format!("scoped file '{}' unreadable: not found", raw_pat));
            }
            keys.insert(pat);
        }
    }
    if keys.is_empty() {
        return Err(format!(
            "scope patterns {:?} matched 0 files under '{}'",
            patterns,
            base_dir.display()
        ));
    }
    Ok(keys)
}

/// Zero-read expansion of all `subject.scope` path sets for `praxis vet` and `praxis impact`.
/// Performs zero file content reads and deduplicates directory walks across all subjects.
pub fn expand_scope_paths_for_program(
    prog: &Program,
    base_dir: &Path,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut cache = DirReadCache::default();
    let mut out = BTreeMap::new();
    for s in &prog.subjects {
        if s.scope.is_empty() {
            continue;
        }
        if let Ok(paths) = expand_scope_paths_cached(base_dir, &s.scope, &mut cache) {
            out.insert(s.id.clone(), paths);
        }
    }
    out
}

/// Safely expand `subject.scope` patterns relative to `base_dir` into a deterministic
/// `(rel_path -> bytes)` snapshot map. Uses iterative heap-stack traversal (zero recursion),
/// rejects path escapes (`..` or absolute paths), skips `.git` / `target`, and errors if 0 files match.
pub fn expand_scope_files(
    base_dir: &Path,
    patterns: &[String],
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut cache = DirReadCache::default();
    expand_scope_files_cached(base_dir, patterns, &mut cache)
}

fn expand_scope_files_cached(
    base_dir: &Path,
    patterns: &[String],
    cache: &mut DirReadCache,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let keys = expand_scope_paths_cached(base_dir, patterns, cache)?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for key in keys {
        let full = base_dir.join(&key);
        let bytes = cache.read_file_cached(&key, &full)?;
        files.insert(key, bytes);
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
    let mut cache = DirReadCache::default();
    expand_subject_scope_and_anchors_cached(base_dir, subj, &mut cache)
}

fn expand_subject_scope_and_anchors_cached(
    base_dir: &Path,
    subj: &crate::ir::Subject,
    cache: &mut DirReadCache,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = if !subj.scope.is_empty() {
        expand_scope_files_cached(base_dir, &subj.scope, cache)?
    } else {
        BTreeMap::new()
    };
    for rel in praxis_tools::anchor::anchor_referenced_files(&subj.anchors) {
        if let Ok(pat) = validate_scope_pattern(&rel) {
            if !files.contains_key(&pat) {
                let full = base_dir.join(&pat);
                if full.is_file() {
                    if let Ok(bytes) = cache.read_file_cached(&pat, &full) {
                        files.insert(pat, bytes);
                    }
                }
            }
        }
    }
    Ok(files)
}

/// Load any declared `subject.artifact`, `subject.scope`, and `subject.anchors` snapshots from `dir` into `opts`.
/// Uses a per-invocation `DirReadCache` so shared directories and files across subjects are walked/read at most once.
pub fn populate_artifacts_from_dir(prog: &Program, dir: &Path, opts: &mut VerifyOptions) {
    let mut cache = DirReadCache::default();
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if !opts.artifacts.contains_key(art) && !opts.missing_artifacts.contains_key(art) {
                let p = dir.join(art);
                match cache.read_file_cached(art, &p) {
                    Ok(bytes) => {
                        opts.artifacts.insert(art.clone(), bytes);
                    }
                    Err(e) => {
                        opts.missing_artifacts.insert(art.clone(), e);
                    }
                }
            }
        }
        if (!s.scope.is_empty() || !s.anchors.is_empty())
            && !opts.scope_snapshots.contains_key(&s.id)
            && !opts.scope_errors.contains_key(&s.id)
        {
            match expand_subject_scope_and_anchors_cached(dir, s, &mut cache) {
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
