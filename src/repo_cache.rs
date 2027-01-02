//! Host-side untrusted local repository index cache & parallel file scanner.
//!
//! Designed for large repositories (500–5,000+ source files) with:
//! - Heavy directory pruning (`.git`, `target`, `node_modules`, `.venv`, `venv`, `dist`, `build`,
//!   `.praxis`, `.scratch`, `vendor`, `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.next`, `out`)
//! - `std::thread::scope` parallel scanning when > 64 files need reading, with deterministic
//!   `BTreeMap` reduction (identical output across 1 or N workers)
//! - Untrusted `.praxis/repo_index.v1.tsv` cache keyed by `(rel_path, size, mtime_secs, mtime_nanos)`
//!   storing `sha256`, `line_count`, local import hints, and candidate `@px-label`/symbol anchors
//! - Atomic write-temp-then-rename cache persistence
//! - Strict security invariant: `praxis-kernel` and `praxis-core` NEVER read `.praxis/repo_index.v1.tsv`,
//!   and `--no-cache` produces byte-identical results to warm cached runs.

use praxis_tools::anchor::extract_candidate_anchors_for_file;
use praxis_kernel::history::{sha256_hex, sha256_normalized_text_or_raw};
use praxis_tools::onboard::{extract_local_imports_hint, OnboardFileInput};
use praxis_tools::vet::{extract_file_import_edges_pure, is_vettable_source_path, ImportEdge};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::UNIX_EPOCH;

pub const REPO_INDEX_CACHE_REL: &str = ".praxis/repo_index.v1.tsv";
const CACHE_HEADER: &str = "#praxis_repo_index_v2";
const PARALLEL_THRESHOLD: usize = 64;

/// Directory names pruned during large-repository traversal.
pub fn is_pruned_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".praxis"
            | ".scratch"
            | "__pycache__"
            | ".venv"
            | "venv"
            | "dist"
            | "build"
            | "vendor"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".next"
            | "out"
            | ".tox"
            | ".cargo"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoFileMeta {
    pub rel_path: String,
    pub size: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub sha256: String,
    pub line_count: usize,
    pub local_imports: Vec<String>,
    pub candidate_anchors: Vec<String>,
    pub vet_imports: Vec<ImportEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoIndexScan {
    pub files: BTreeMap<String, RepoFileMeta>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub parallel_workers: usize,
}

impl RepoIndexScan {
    pub fn file_set(&self) -> BTreeSet<String> {
        self.files.keys().cloned().collect()
    }

    pub fn to_onboard_inputs(&self) -> Vec<OnboardFileInput> {
        self.files
            .values()
            .map(|m| {
                let mut merged: BTreeSet<String> = m.local_imports.iter().cloned().collect();
                for edge in &m.vet_imports {
                    merged.insert(edge.target.clone());
                }
                OnboardFileInput {
                    path: m.rel_path.clone(),
                    line_count: m.line_count,
                    local_imports: merged.into_iter().collect(),
                    suggested_anchors: m.candidate_anchors.clone(),
                }
            })
            .collect()
    }

    /// Build the exact typed local import graph (`src_file -> Vec<ImportEdge>`) directly from
    /// the cached/scanned repository index, eliminating redundant file reads on warm `vet` runs
    /// while preserving byte-identical parity with `--no-cache`.
    pub fn to_vet_import_graph(&self) -> BTreeMap<String, Vec<ImportEdge>> {
        let mut graph = BTreeMap::new();
        for (path, meta) in &self.files {
            if !meta.vet_imports.is_empty() {
                graph.insert(path.clone(), meta.vet_imports.clone());
            }
        }
        graph
    }
}

/// Iteratively collect all vettable source paths under `root_dir`, pruning heavy build/vendor dirs.
pub fn collect_repo_vettable_files_pruned(root_dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("cannot scan directory '{}': {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let fname = entry.file_name();
            let fname_s = fname.to_string_lossy();
            if is_pruned_dir_name(fname_s.as_ref()) {
                continue;
            }
            let path = entry.path();
            let ftype = entry
                .file_type()
                .map_err(|e| format!("file_type error for '{}': {e}", path.display()))?;
            if ftype.is_dir() {
                stack.push(path);
            } else if ftype.is_file() {
                if let Ok(rel) = path.strip_prefix(root_dir) {
                    let norm = rel.to_string_lossy().replace('\\', "/");
                    let norm = norm.strip_prefix("./").unwrap_or(&norm).to_string();
                    if is_vettable_source_path(&norm) {
                        out.insert(norm);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn stat_size_mtime(path: &Path) -> Option<(u64, u64, u32)> {
    let md = fs::metadata(path).ok()?;
    let size = md.len();
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    Some((size, mtime.0, mtime.1))
}

fn escape_tsv_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn unescape_tsv_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn encode_list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| escape_tsv_field(&s.replace('\x1f', " ")))
        .collect::<Vec<_>>()
        .join("\x1f")
}

fn decode_list(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('\x1f')
        .map(unescape_tsv_field)
        .filter(|s| !s.is_empty())
        .collect()
}

fn encode_vet_imports(edges: &[ImportEdge]) -> String {
    edges
        .iter()
        .map(|e| {
            let prefix = if e.type_only { "T:" } else { "V:" };
            escape_tsv_field(&format!("{prefix}{}", e.target.replace('\x1f', " ")))
        })
        .collect::<Vec<_>>()
        .join("\x1f")
}

fn decode_vet_imports(raw: &str) -> Vec<ImportEdge> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for item in raw.split('\x1f') {
        let dec = unescape_tsv_field(item);
        if let Some(target) = dec.strip_prefix("T:") {
            if !target.is_empty() {
                out.push(ImportEdge {
                    target: target.to_string(),
                    type_only: true,
                });
            }
        } else if let Some(target) = dec.strip_prefix("V:") {
            if !target.is_empty() {
                out.push(ImportEdge {
                    target: target.to_string(),
                    type_only: false,
                });
            }
        }
    }
    out
}

fn compute_path_set_digest(all_files: &BTreeSet<String>) -> String {
    let mut buf = String::new();
    for f in all_files {
        buf.push_str(f);
        buf.push('\n');
    }
    sha256_hex(buf.as_bytes())
}

fn load_cache_tsv(cache_path: &Path, expected_path_digest: &str) -> BTreeMap<String, RepoFileMeta> {
    let mut map = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(cache_path) else {
        return map;
    };
    let mut lines = raw.lines();
    let Some(header) = lines.next() else {
        return map;
    };
    let expected_header = format!("{CACHE_HEADER}\t{expected_path_digest}");
    if header.trim() != expected_header {
        return map;
    }
    for line in lines {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 9 {
            continue;
        }
        let rel_path = unescape_tsv_field(cols[0]);
        let Ok(size) = cols[1].parse::<u64>() else {
            continue;
        };
        let Ok(mtime_secs) = cols[2].parse::<u64>() else {
            continue;
        };
        let Ok(mtime_nanos) = cols[3].parse::<u32>() else {
            continue;
        };
        let sha256 = cols[4].to_string();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(line_count) = cols[5].parse::<usize>() else {
            continue;
        };
        let local_imports = decode_list(cols[6]);
        let candidate_anchors = decode_list(cols[7]);
        let vet_imports = decode_vet_imports(cols[8]);
        map.insert(
            rel_path.clone(),
            RepoFileMeta {
                rel_path,
                size,
                mtime_secs,
                mtime_nanos,
                sha256,
                line_count,
                local_imports,
                candidate_anchors,
                vet_imports,
            },
        );
    }
    map
}

fn save_cache_tsv_atomic(
    cache_path: &Path,
    path_digest: &str,
    files: &BTreeMap<String, RepoFileMeta>,
) -> Result<(), String> {
    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create cache dir '{}': {e}", parent.display()))?;
    }
    let mut out = String::with_capacity(files.len() * 160 + 128);
    out.push_str(CACHE_HEADER);
    out.push('\t');
    out.push_str(path_digest);
    out.push('\n');
    for m in files.values() {
        out.push_str(&escape_tsv_field(&m.rel_path));
        out.push('\t');
        out.push_str(&m.size.to_string());
        out.push('\t');
        out.push_str(&m.mtime_secs.to_string());
        out.push('\t');
        out.push_str(&m.mtime_nanos.to_string());
        out.push('\t');
        out.push_str(&m.sha256);
        out.push('\t');
        out.push_str(&m.line_count.to_string());
        out.push('\t');
        out.push_str(&encode_list(&m.local_imports));
        out.push('\t');
        out.push_str(&encode_list(&m.candidate_anchors));
        out.push('\t');
        out.push_str(&encode_vet_imports(&m.vet_imports));
        out.push('\n');
    }
    let tmp_path = PathBuf::from(format!(
        "{}.tmp.{}",
        cache_path.display(),
        std::process::id()
    ));
    fs::write(&tmp_path, out.as_bytes())
        .map_err(|e| format!("cannot write cache temp '{}': {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, cache_path)
        .map_err(|e| format!("cannot rename cache '{}': {e}", cache_path.display()))?;
    Ok(())
}

fn index_one_file(
    root_dir: &Path,
    rel_path: &str,
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    all_files: &BTreeSet<String>,
) -> Option<RepoFileMeta> {
    let full = root_dir.join(rel_path);
    let bytes = fs::read(&full).ok()?;
    let sha256 = sha256_normalized_text_or_raw(&bytes);
    let text = String::from_utf8_lossy(&bytes);
    let line_count = text.lines().count();
    let local_imports = extract_local_imports_hint(rel_path, &text, all_files);
    let candidate_anchors = extract_candidate_anchors_for_file(rel_path, &text, 6);
    let vet_imports = extract_file_import_edges_pure(rel_path, &text, all_files);
    Some(RepoFileMeta {
        rel_path: rel_path.to_string(),
        size,
        mtime_secs,
        mtime_nanos,
        sha256,
        line_count,
        local_imports,
        candidate_anchors,
        vet_imports,
    })
}

fn determine_workers(item_count: usize, jobs: Option<usize>) -> usize {
    if item_count <= PARALLEL_THRESHOLD {
        return 1;
    }
    let requested = jobs.unwrap_or_else(|| {
        thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8)
    });
    requested.clamp(1, 16)
}

/// Scan a repository's vettable source files using optional untrusted `.praxis/repo_index.v1.tsv`
/// caching and `std::thread::scope` parallel hashing/parsing for repositories > 64 changed files.
///
/// Output is reduced into a deterministic `BTreeMap` independent of thread scheduling.
pub fn scan_repo_index(
    root_dir: &Path,
    use_cache: bool,
    jobs: Option<usize>,
) -> Result<RepoIndexScan, String> {
    let all_files = collect_repo_vettable_files_pruned(root_dir)?;
    let path_digest = compute_path_set_digest(&all_files);
    let cache_path = root_dir.join(REPO_INDEX_CACHE_REL);
    let prev_cache = if use_cache {
        load_cache_tsv(&cache_path, &path_digest)
    } else {
        BTreeMap::new()
    };

    let mut files: BTreeMap<String, RepoFileMeta> = BTreeMap::new();
    let mut to_scan: Vec<(String, u64, u64, u32)> = Vec::new();
    let mut cache_hits = 0usize;

    for rel in &all_files {
        let full = root_dir.join(rel);
        let Some((size, mtime_secs, mtime_nanos)) = stat_size_mtime(&full) else {
            continue;
        };
        if use_cache {
            if let Some(cached) = prev_cache.get(rel) {
                if cached.size == size
                    && cached.mtime_secs == mtime_secs
                    && cached.mtime_nanos == mtime_nanos
                {
                    files.insert(rel.clone(), cached.clone());
                    cache_hits += 1;
                    continue;
                }
            }
        }
        to_scan.push((rel.clone(), size, mtime_secs, mtime_nanos));
    }

    let cache_misses = to_scan.len();
    let workers = determine_workers(to_scan.len(), jobs);

    if workers <= 1 {
        for (rel, size, ms, mn) in &to_scan {
            if let Some(meta) = index_one_file(root_dir, rel, *size, *ms, *mn, &all_files) {
                files.insert(meta.rel_path.clone(), meta);
            }
        }
    } else {
        let chunk_size = to_scan.len().div_ceil(workers);
        let all_files_ref = &all_files;
        let scanned_chunks: Vec<Vec<RepoFileMeta>> = thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in to_scan.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (rel, size, ms, mn) in chunk {
                        if let Some(meta) =
                            index_one_file(root_dir, rel, *size, *ms, *mn, all_files_ref)
                        {
                            local.push(meta);
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        for chunk in scanned_chunks {
            for meta in chunk {
                files.insert(meta.rel_path.clone(), meta);
            }
        }
    }

    if use_cache && (cache_misses > 0 || prev_cache.len() != files.len() || !cache_path.exists()) {
        // Best-effort atomic cache persistence; read-only repos never fail the scan.
        let _ = save_cache_tsv_atomic(&cache_path, &path_digest, &files);
    }

    Ok(RepoIndexScan {
        files,
        cache_hits,
        cache_misses,
        parallel_workers: workers,
    })
}

/// Parallel source-content reader with deterministic `BTreeMap` reduction for `praxis vet`
/// on large repositories (> 64 files).
pub fn load_source_contents_parallel(
    root_dir: &Path,
    paths: &BTreeSet<String>,
    jobs: Option<usize>,
) -> BTreeMap<String, String> {
    let list: Vec<String> = paths.iter().cloned().collect();
    let workers = determine_workers(list.len(), jobs);
    let mut out = BTreeMap::new();
    if workers <= 1 {
        for rel in &list {
            if let Ok(content) = fs::read_to_string(root_dir.join(rel)) {
                out.insert(rel.clone(), content);
            }
        }
        return out;
    }
    let chunk_size = list.len().div_ceil(workers);
    let chunks: Vec<Vec<(String, String)>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in list.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for rel in chunk {
                    if let Ok(content) = fs::read_to_string(root_dir.join(rel)) {
                        local.push((rel.clone(), content));
                    }
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    for chunk in chunks {
        for (rel, content) in chunk {
            out.insert(rel, content);
        }
    }
    out
}
