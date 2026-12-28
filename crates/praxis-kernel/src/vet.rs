//! Pure zero-I/O repository contract vetting engine (`praxis vet`, `I28` + Phase 5 `#15`).
//!
//! Inspired by AEL's `vet` + Deletion Test + architectural boundary discipline while remaining
//! 100% pure Rust with zero external dependencies (no Tree-sitter/KCL) and zero recursion:
//! - Surfaces high-churn source files not guarded by any active `subject.scope` (blind spots)
//! - Pure-Rust local import graph extraction (Rust `mod`/`use crate::`/`super::`/`self::` +
//!   Python `import`/`from ... import` incl. relative dots) and iterative BFS unscoped-import closure
//! - Git cochange blindspot ranking (uncovered files frequently modified alongside covered files)
//! - Architectural `forbids` rule enforcement over local import edges (locked in `.pins` / `--git-base`)
//! - Detects orphan/unused subjects, empty scopes, duplicate `(run, scope)` subjects, and
//!   dormant/unobserved relations.

use crate::history::ResolvedHistory;
use crate::ir::{escape_str, ClaimVerdict, Determinacy, Program};
use crate::obs::ObservationRecord;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// One repository source file not covered by any active `subject.scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncoveredFile {
    pub path: String,
    pub churn: usize,
    pub suggested_subject: Option<String>,
}

/// One resolved local intra-repository import edge (`src -> target`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportEdge {
    pub target: String,
    pub type_only: bool,
}

/// Multiple active subjects sharing the exact same `(run, scope_files)` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateSubjectGroup {
    pub run: String,
    pub scope_files: Vec<String>,
    pub subject_ids: Vec<String>,
}

/// An uncovered local source file reachable via local imports from at least one covered file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnscopedImport {
    pub path: String,
    pub imported_by: Vec<String>,
    pub depth: usize,
    pub churn: usize,
}

/// An uncovered source file that frequently co-changes in Git commits with covered source files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CochangeBlindspot {
    pub path: String,
    pub cochange_count: usize,
    pub cochanged_with: Vec<String>,
    pub churn: usize,
}

/// A local import edge violating a human-pinned `forbids` architectural boundary rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbidViolation {
    pub rule_id: String,
    pub reason: String,
    pub from_file: String,
    pub to_file: String,
    pub line: usize,
}

/// Anti-deception finding (Rattle-inspired): Unicode spoofing, vacuous/error-swallowing commands,
/// or universal prose overclaiming beyond weak `cases`/`measured` evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDeceptionFinding {
    pub code: &'static str,
    pub blocking: bool,
    pub entity: String,
    pub line: usize,
    pub message: String,
}

/// Deterministic repository contract vetting report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VetReport {
    pub total_source_files: usize,
    pub covered_source_files: usize,
    pub scope_coverage_pct: usize,
    pub intra_import_edges: usize,
    pub cross_import_edges: usize,
    pub cohesion_pct: usize,
    pub uncovered_files: Vec<UncoveredFile>,
    pub orphan_subjects: Vec<String>,
    pub empty_scope_subjects: Vec<String>,
    pub duplicate_subjects: Vec<DuplicateSubjectGroup>,
    pub dormant_relations: Vec<String>,
    pub unscoped_imports: Vec<UnscopedImport>,
    pub cochange_blindspots: Vec<CochangeBlindspot>,
    pub forbid_violations: Vec<ForbidViolation>,
    pub deception_findings: Vec<ContractDeceptionFinding>,
    pub step_budget_exceeded: bool,
}

impl VetReport {
    pub fn has_blindspots(&self) -> bool {
        !self.uncovered_files.is_empty()
            || !self.empty_scope_subjects.is_empty()
            || !self.unscoped_imports.is_empty()
            || !self.forbid_violations.is_empty()
            || self.deception_findings.iter().any(|f| f.blocking)
            || self.step_budget_exceeded
    }
}

/// Detect BiDi directional overrides, zero-width invisible characters, NBSP/Tab comment disguises,
/// and mixed-script Cyrillic/Greek+ASCII homoglyph tokens in contract text (strictly iterative).
pub fn scan_unicode_deception(
    entity: &str,
    line: usize,
    text: &str,
    out: &mut Vec<ContractDeceptionFinding>,
) {
    let mut reported_bidi = false;
    let mut reported_zw = false;
    let mut reported_nbsp = false;
    for (idx, ch) in text.chars().enumerate() {
        let cp = ch as u32;
        let is_bidi = matches!(
            cp,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        );
        if is_bidi && !reported_bidi {
            reported_bidi = true;
            out.push(ContractDeceptionFinding {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                blocking: true,
                entity: entity.to_string(),
                line,
                message: format!(
                    "BiDi directional override control character U+{cp:04X} detected in '{entity}'"
                ),
            });
        }
        let is_zw = matches!(cp, 0x200B..=0x200D | 0x2060) || (cp == 0xFEFF && idx > 0);
        if is_zw && !reported_zw {
            reported_zw = true;
            out.push(ContractDeceptionFinding {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                blocking: true,
                entity: entity.to_string(),
                line,
                message: format!(
                    "invisible zero-width Unicode character U+{cp:04X} detected in '{entity}'"
                ),
            });
        }
        if cp == 0x00A0 && !reported_nbsp {
            reported_nbsp = true;
            out.push(ContractDeceptionFinding {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                blocking: true,
                entity: entity.to_string(),
                line,
                message: format!(
                    "non-breaking space (NBSP U+00A0) disguise detected in '{entity}'"
                ),
            });
        }
    }
    // Tab-prefixed `--` / `#` comment disguise on non-comment-leading line.
    for (l_off, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with("--")
            && (raw_line.contains("\t--") || raw_line.contains("\t#"))
        {
            out.push(ContractDeceptionFinding {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                blocking: true,
                entity: entity.to_string(),
                line: line.saturating_add(l_off),
                message: format!(
                    "tab-prefixed comment disguise detected in '{entity}'"
                ),
            });
            break;
        }
    }
    // Mixed-script homoglyph check: a single contiguous word token mixing ASCII Latin with
    // Cyrillic (U+0400..=U+04FF) or Greek (U+0370..=U+03FF) confusables.
    for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if tok.is_empty() {
            continue;
        }
        let has_ascii_latin = tok.chars().any(|c| c.is_ascii_alphabetic());
        let has_cyrillic_or_greek = tok.chars().any(|c| {
            let cp = c as u32;
            (0x0400..=0x04FF).contains(&cp) || (0x0370..=0x03FF).contains(&cp)
        });
        if has_ascii_latin && has_cyrillic_or_greek {
            out.push(ContractDeceptionFinding {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                blocking: true,
                entity: entity.to_string(),
                line,
                message: format!(
                    "mixed-script Cyrillic/Greek + ASCII homoglyph token '{tok}' detected in '{entity}'"
                ),
            });
            break;
        }
    }
}

/// Detect vacuous or error-swallowing shell commands in `subject.run` (`E_CONTRACT_VACUOUS_RUN`).
/// Strictly iterative; catches bare no-ops, trailing `|| true`/`; true`/`|| :`/`|| exit 0`,
/// and bare `echo ...` commands lacking any real test or assertion step.
pub fn detect_vacuous_run_command(cmd: &str) -> Option<&'static str> {
    let trimmed = cmd.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Some("empty command");
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true"
    ) {
        return Some("bare no-op command");
    }
    let norm_ws: String = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    for suffix in [
        "|| true",
        "|| :",
        "|| exit 0",
        "|| /bin/true",
        "; true",
        "; :",
        "; exit 0",
        ";true",
        ";:",
        "||true",
    ] {
        if norm_ws.ends_with(suffix) {
            return Some("error-swallowing trailing true/exit-0 clause");
        }
    }
    if (norm_ws == "echo" || norm_ws.starts_with("echo "))
        && !norm_ws.contains("&&")
        && !norm_ws.contains("||")
        && !norm_ws.contains('|')
        && !norm_ws.contains(';')
    {
        return Some("bare echo command without assertion");
    }
    None
}

/// Check if a relation's human prose uses strong universal quantifier wording that may mislead
/// readers when backed only by weak `cases` or `measured` evidence.
pub fn detect_universal_overclaim_phrase(statement: &str) -> Option<&'static str> {
    for phrase in ["100%", "绝对", "永不", "所有", "任何", "总是", "一定"] {
        if statement.contains(phrase) {
            return Some(phrase);
        }
    }
    let lower = statement.to_ascii_lowercase();
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '%') {
        match tok {
            "always" => return Some("always"),
            "never" => return Some("never"),
            "every" => return Some("every"),
            "100%" => return Some("100%"),
            _ => {}
        }
    }
    None
}

/// Pure anti-deception audit across a `Program` (and optional raw `.px` module sources).
pub fn audit_program_deception_pure(
    prog: &Program,
    hist: &ResolvedHistory,
    raw_px_sources: &BTreeMap<String, String>,
) -> Vec<ContractDeceptionFinding> {
    let mut findings = Vec::new();
    for (path, src) in raw_px_sources {
        scan_unicode_deception(path, 1, src, &mut findings);
    }
    if raw_px_sources.is_empty() {
        for t in &prog.tobes {
            scan_unicode_deception(&format!("tobe:{}", t.id), t.line, &t.text, &mut findings);
        }
        for r in &prog.relations {
            scan_unicode_deception(&format!("relation:{}", r.id), r.line, &r.statement, &mut findings);
            scan_unicode_deception(&format!("relation:{}.cancel", r.id), r.line, &r.cancel, &mut findings);
        }
        for s in &prog.subjects {
            scan_unicode_deception(&format!("subject:{}", s.id), s.line, &s.id, &mut findings);
            if let Some(cmd) = &s.run {
                scan_unicode_deception(&format!("subject:{}.run", s.id), s.line, cmd, &mut findings);
            }
        }
    }
    for s in &prog.subjects {
        if let Some(cmd) = &s.run {
            if let Some(reason) = detect_vacuous_run_command(cmd) {
                findings.push(ContractDeceptionFinding {
                    code: "E_CONTRACT_VACUOUS_RUN",
                    blocking: true,
                    entity: format!("subject:{}", s.id),
                    line: s.line,
                    message: format!(
                        "subject '{}' has vacuous/error-swallowing run command ({reason}): `{cmd}`",
                        s.id
                    ),
                });
            }
        }
    }
    // Check strong universal prose vs. weak `cases`/`measured` modality ceiling.
    let active_claims: Vec<_> = prog
        .claims
        .iter()
        .filter(|c| !hist.retracted_claims.contains_key(&c.id) && c.verdict.is_supporting())
        .collect();
    for r in &prog.relations {
        if let Some(phrase) = detect_universal_overclaim_phrase(&r.statement) {
            let strongest = active_claims
                .iter()
                .filter(|c| c.relation == r.id)
                .map(|c| c.modality)
                .max_by_key(|m| m.rank());
            if let Some(m) = strongest {
                if matches!(m, crate::ir::Modality::Cases | crate::ir::Modality::Measured) {
                    findings.push(ContractDeceptionFinding {
                        code: "E_CONTRACT_MODALITY_OVERCLAIM_TEXT",
                        blocking: false,
                        entity: format!("relation:{}", r.id),
                        line: r.line,
                        message: format!(
                            "relation '{}' uses strong universal wording '{}' while strongest evidence is only modality={}",
                            r.id,
                            phrase,
                            m.as_str()
                        ),
                    });
                }
            }
        }
    }
    findings
}

/// Returns true if a normalized relative path is a code source file tracked by `praxis vet`.
pub fn is_vettable_source_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".py")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".go")
        || lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".cc")
        || lower.ends_with(".cpp")
        || lower.ends_with(".java")
        || lower.ends_with(".sh")
}

fn normalize_rel_path(p: &str) -> String {
    let s = p.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn parent_dir(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn file_stem(path: &str) -> &str {
    let base = path.rsplit_once('/').map(|(_, f)| f).unwrap_or(path);
    base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base)
}

fn join_rel(dir: &str, rel: &str) -> String {
    if dir.is_empty() {
        normalize_rel_path(rel)
    } else {
        normalize_rel_path(&format!("{dir}/{rel}"))
    }
}

/// Find the enclosing Rust crate `src` root directory for `src_file`, if any.
fn rust_crate_src_root(src_file: &str, repo_files: &BTreeSet<String>) -> String {
    let mut dir = parent_dir(src_file);
    loop {
        let lib_cand = join_rel(&dir, "lib.rs");
        let main_cand = join_rel(&dir, "main.rs");
        if repo_files.contains(&lib_cand) || repo_files.contains(&main_cand) {
            return dir;
        }
        if dir.ends_with("/src") || dir == "src" {
            return dir;
        }
        if dir.is_empty() {
            return String::new();
        }
        dir = parent_dir(&dir);
    }
}

/// Try resolving a Rust module segment chain under `base_dir` to an existing repo `.rs` file.
fn resolve_rust_segments(
    base_dir: &str,
    segments: &[&str],
    repo_files: &BTreeSet<String>,
) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    // Try longest matching prefix down to 1 segment (handles `use crate::foo::BarStruct;`).
    for len in (1..=segments.len()).rev() {
        let sub = segments[..len].join("/");
        let direct = join_rel(base_dir, &format!("{sub}.rs"));
        if repo_files.contains(&direct) {
            return Some(direct);
        }
        let mod_rs = join_rel(base_dir, &format!("{sub}/mod.rs"));
        if repo_files.contains(&mod_rs) {
            return Some(mod_rs);
        }
    }
    None
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_rust_imports(
    src_file: &str,
    content: &str,
    repo_files: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let cur_dir = parent_dir(src_file);
    let stem = file_stem(src_file);
    let crate_root = rust_crate_src_root(src_file, repo_files);

    // Submodule search directory: for lib.rs/main.rs/mod.rs it's `cur_dir`, else `cur_dir/<stem>`.
    let submod_dir = if matches!(stem, "lib" | "main" | "mod") {
        cur_dir.clone()
    } else {
        join_rel(&cur_dir, stem)
    };

    for raw in content.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // 1. `mod foo;` or `pub mod foo;` / `pub(crate) mod foo;`
        let after_vis = strip_rust_vis(line);
        if let Some(rest) = after_vis.strip_prefix("mod ") {
            let trimmed = rest.trim();
            if let Some(semi) = trimmed.strip_suffix(';') {
                let mod_name = semi.trim();
                if !mod_name.is_empty() && mod_name.bytes().all(is_ident_char) {
                    if let Some(hit) = resolve_rust_segments(&submod_dir, &[mod_name], repo_files)
                        .or_else(|| resolve_rust_segments(&cur_dir, &[mod_name], repo_files))
                    {
                        if hit != src_file {
                            targets.insert(hit);
                        }
                    }
                }
            }
            continue;
        }

        // 2. `use crate::...;` / `use super::...;` / `use self::...;` / external local crate `use praxis_kernel::...;`
        if let Some(rest) = after_vis.strip_prefix("use ") {
            let stmt = rest.trim().trim_end_matches(';').trim();
            if let Some(after_crate) = stmt.strip_prefix("crate::") {
                for segs in expand_rust_use_paths(after_crate) {
                    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    if let Some(hit) = resolve_rust_segments(&crate_root, &refs, repo_files) {
                        if hit != src_file {
                            targets.insert(hit);
                        }
                    }
                }
            } else if let Some(after_super) = stmt.strip_prefix("super::") {
                let mut up_dir = if matches!(stem, "lib" | "main" | "mod") {
                    parent_dir(&cur_dir)
                } else {
                    cur_dir.clone()
                };
                let mut rem = after_super;
                while let Some(next) = rem.strip_prefix("super::") {
                    up_dir = parent_dir(&up_dir);
                    rem = next;
                }
                for segs in expand_rust_use_paths(rem) {
                    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    if let Some(hit) = resolve_rust_segments(&up_dir, &refs, repo_files) {
                        if hit != src_file {
                            targets.insert(hit);
                        }
                    }
                }
            } else if let Some(after_self) = stmt.strip_prefix("self::") {
                for segs in expand_rust_use_paths(after_self) {
                    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    if let Some(hit) = resolve_rust_segments(&submod_dir, &refs, repo_files)
                        .or_else(|| resolve_rust_segments(&cur_dir, &refs, repo_files))
                    {
                        if hit != src_file {
                            targets.insert(hit);
                        }
                    }
                }
            } else if let Some((first_crate, rest_path)) = stmt.split_once("::") {
                let first = first_crate.trim();
                if matches!(first, "std" | "core" | "alloc") {
                    continue;
                }
                // Workspace local crate match: prefer `crates/<crate-name>/src` when present;
                // only fall back to root `src/` when no dedicated workspace member crate exists.
                let crate_dash = first.replace('_', "-");
                let member_roots = [
                    format!("crates/{crate_dash}/src"),
                    format!("crates/{first}/src"),
                ];
                let mut matched_member_root = false;
                let mut candidate_roots: Vec<String> = Vec::new();
                for mr in &member_roots {
                    if repo_files.contains(&format!("{mr}/lib.rs"))
                        || repo_files.contains(&format!("{mr}/main.rs"))
                    {
                        matched_member_root = true;
                        if !candidate_roots.contains(mr) {
                            candidate_roots.push(mr.clone());
                        }
                    }
                }
                if !matched_member_root
                    && (repo_files.contains("src/lib.rs") || repo_files.contains("src/main.rs"))
                {
                    candidate_roots.push("src".to_string());
                }
                for cand_root in candidate_roots {
                    for segs in expand_rust_use_paths(rest_path) {
                        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                        if let Some(hit) = resolve_rust_segments(&cand_root, &refs, repo_files) {
                            if hit != src_file {
                                targets.insert(hit);
                            }
                        }
                    }
                }
            }
        }
    }
    targets
}

fn strip_rust_vis(line: &str) -> &str {
    let s = line.trim_start();
    if let Some(rest) = s.strip_prefix("pub(") {
        if let Some((_, after)) = rest.split_once(')') {
            return after.trim_start();
        }
    }
    if let Some(rest) = s.strip_prefix("pub ") {
        return rest.trim_start();
    }
    s
}

/// Expand single-level Rust use paths like `a::b::{c, d}` into segment vectors (iterative, zero recursion).
fn expand_rust_use_paths(expr: &str) -> Vec<Vec<String>> {
    let clean = expr.split(" as ").next().unwrap_or(expr).trim();
    if let Some((prefix, brace_rest)) = clean.split_once('{') {
        let base: Vec<String> = prefix
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.bytes().all(is_ident_char))
            .map(str::to_string)
            .collect();
        let inner = brace_rest.split('}').next().unwrap_or("");
        let mut out = Vec::new();
        for item in inner.split(',') {
            let item_clean = item.split(" as ").next().unwrap_or(item).trim();
            if item_clean.is_empty() || item_clean == "*" || item_clean == "self" {
                if !base.is_empty() {
                    out.push(base.clone());
                }
                continue;
            }
            let mut full = base.clone();
            for seg in item_clean.split("::") {
                let s = seg.trim();
                if !s.is_empty() && s.bytes().all(is_ident_char) {
                    full.push(s.to_string());
                }
            }
            if !full.is_empty() {
                out.push(full);
            }
        }
        if out.is_empty() && !base.is_empty() {
            out.push(base);
        }
        out
    } else {
        let segs: Vec<String> = clean
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*" && s.bytes().all(is_ident_char))
            .map(str::to_string)
            .collect();
        if segs.is_empty() {
            Vec::new()
        } else {
            vec![segs]
        }
    }
}

fn resolve_python_module(
    base_dir: &str,
    mod_parts: &[&str],
    repo_files: &BTreeSet<String>,
) -> Option<String> {
    if mod_parts.is_empty() {
        return None;
    }
    for len in (1..=mod_parts.len()).rev() {
        let sub = mod_parts[..len].join("/");
        let py = join_rel(base_dir, &format!("{sub}.py"));
        if repo_files.contains(&py) {
            return Some(py);
        }
        let init_py = join_rel(base_dir, &format!("{sub}/__init__.py"));
        if repo_files.contains(&init_py) {
            return Some(init_py);
        }
    }
    None
}

/// Record a resolved local import edge into a per-target `type_only` map.
/// Conservative merge: if a target is imported at runtime anywhere in the file (`type_only = false`),
/// it remains runtime (`false`) even if also imported via `import type` / `TYPE_CHECKING`.
fn record_import_edge(
    edges: &mut BTreeMap<String, bool>,
    src_file: &str,
    target: String,
    type_only: bool,
) {
    if target == src_file {
        return;
    }
    edges
        .entry(target)
        .and_modify(|existing_type_only| {
            if !type_only {
                *existing_type_only = false;
            }
        })
        .or_insert(type_only);
}

/// Returns true if `top_mod` is a Python 3 standard-library top-level module name,
/// preventing false-positive local matches (e.g. `import logging` matching `pkg/logging.py`).
pub fn is_python_stdlib_module(top_mod: &str) -> bool {
    const PYTHON_STDLIB_TOP: &[&str] = &[
        "__future__", "_thread", "abc", "argparse", "array", "ast", "asyncio", "atexit",
        "base64", "bdb", "binascii", "bisect", "builtins", "bz2", "cProfile", "calendar",
        "cmath", "cmd", "code", "codecs", "codeop", "collections", "colorsys", "compileall",
        "concurrent", "configparser", "contextlib", "contextvars", "copy", "copyreg", "csv",
        "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib", "dis",
        "doctest", "email", "encodings", "enum", "errno", "faulthandler", "fcntl", "filecmp",
        "fileinput", "fnmatch", "fractions", "ftplib", "functools", "gc", "getopt", "getpass",
        "gettext", "glob", "graphlib", "grp", "gzip", "hashlib", "heapq", "hmac", "html",
        "http", "imaplib", "importlib", "inspect", "io", "ipaddress", "itertools", "json",
        "keyword", "linecache", "locale", "logging", "lzma", "mailbox", "marshal", "math",
        "mimetypes", "mmap", "modulefinder", "multiprocessing", "netrc", "numbers", "operator",
        "optparse", "os", "pathlib", "pdb", "pickle", "pickletools", "pkgutil", "platform",
        "plistlib", "poplib", "posix", "posixpath", "pprint", "profile", "pstats", "pty",
        "pwd", "py_compile", "pyclbr", "pydoc", "queue", "quopri", "random", "re", "readline",
        "reprlib", "resource", "rlcompleter", "runpy", "sched", "secrets", "select",
        "selectors", "shelve", "shlex", "shutil", "signal", "site", "smtplib", "socket",
        "socketserver", "sqlite3", "ssl", "stat", "statistics", "string", "stringprep",
        "struct", "subprocess", "sys", "sysconfig", "syslog", "tabnanny", "tarfile",
        "tempfile", "termios", "test", "textwrap", "threading", "time", "timeit", "tkinter",
        "token", "tokenize", "tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle",
        "types", "typing", "unicodedata", "unittest", "urllib", "uuid", "venv", "warnings",
        "wave", "weakref", "webbrowser", "wsgiref", "xml", "xmlrpc", "zipapp", "zipfile",
        "zipimport", "zlib", "zoneinfo",
    ];
    PYTHON_STDLIB_TOP.binary_search(&top_mod).is_ok()
}

/// Extract a single- or double-quoted string literal starting at `s` (after trimming leading whitespace).
fn parse_leading_quoted_literal(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let quote = bytes[0];
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            out.push(b as char);
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == quote {
            return Some((out, &trimmed[i + 1..]));
        }
        out.push(b as char);
        i += 1;
    }
    None
}

/// Scan a Python line for literal `importlib.import_module("...")`, `import_module("...")`,
/// or `__import__("...")` calls (anti-bypass enforcement under `forbids` and `unscoped_imports`).
fn extract_python_dynamic_import_specs(line: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let patterns = ["importlib.import_module(", "import_module(", "__import__("];
    for pat in patterns {
        let mut search_from = 0usize;
        while search_from < line.len() {
            let Some(rel_idx) = line[search_from..].find(pat) else {
                break;
            };
            let idx = search_from + rel_idx;
            search_from = idx + pat.len();
            // Prevent matching `my_import_module(` or `foo__import__(` unless preceded by `.` for importlib.
            if idx > 0 {
                let prev = bytes[idx - 1];
                if is_ident_char(prev) || (pat == "import_module(" && prev == b'.') {
                    continue;
                }
            }
            let after_open = &line[idx + pat.len()..];
            // Support optional `name=` keyword argument.
            let arg1_src = after_open
                .trim_start()
                .strip_prefix("name=")
                .unwrap_or(after_open);
            if let Some((mod_lit, rest)) = parse_leading_quoted_literal(arg1_src) {
                let mut pkg_lit = None;
                let rest_trim = rest.trim_start();
                if let Some(after_comma) = rest_trim.strip_prefix(',') {
                    let arg2_src = after_comma
                        .trim_start()
                        .strip_prefix("package=")
                        .unwrap_or(after_comma);
                    if let Some((pkg, _)) = parse_leading_quoted_literal(arg2_src) {
                        pkg_lit = Some(pkg);
                    }
                }
                if !mod_lit.is_empty() {
                    out.push((mod_lit, pkg_lit));
                }
            }
        }
    }
    out
}

fn resolve_python_dynamic_spec(
    src_file: &str,
    cur_dir: &str,
    mod_spec: &str,
    pkg_spec: Option<&str>,
    repo_files: &BTreeSet<String>,
) -> Vec<String> {
    let mut hits = Vec::new();
    let trimmed = mod_spec.trim();
    if trimmed.is_empty() {
        return hits;
    }
    let dots = trimmed.bytes().take_while(|&b| b == b'.').count();
    let tail = &trimmed[dots..];
    let tail_parts: Vec<&str> = tail
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(is_ident_char))
        .collect();
    if tail_parts.is_empty() {
        return hits;
    }
    if dots == 0 {
        if is_python_stdlib_module(tail_parts[0]) {
            return hits;
        }
        for base in [String::new(), "src".to_string(), cur_dir.to_string()] {
            if let Some(hit) = resolve_python_module(&base, &tail_parts, repo_files) {
                if hit != src_file && !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
        }
    } else {
        let mut base = if let Some(pkg) = pkg_spec {
            let pkg_parts: Vec<&str> = pkg
                .split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.bytes().all(is_ident_char))
                .collect();
            if pkg_parts.is_empty() {
                cur_dir.to_string()
            } else {
                pkg_parts.join("/")
            }
        } else {
            cur_dir.to_string()
        };
        for _ in 1..dots {
            base = parent_dir(&base);
        }
        for cand_base in [base.clone(), join_rel("src", &base)] {
            if let Some(hit) = resolve_python_module(&cand_base, &tail_parts, repo_files) {
                if hit != src_file && !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
        }
    }
    hits
}

fn strip_python_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && (in_single || in_double) {
            escaped = true;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#' && !in_single && !in_double {
            return &raw[..i];
        }
    }
    raw
}

fn extract_python_imports(
    src_file: &str,
    content: &str,
    repo_files: &BTreeSet<String>,
) -> Vec<ImportEdge> {
    let mut edges: BTreeMap<String, bool> = BTreeMap::new();
    let cur_dir = parent_dir(src_file);
    let mut type_checking_indent: Option<usize> = None;

    for raw in content.lines() {
        let code = strip_python_comment(raw);
        let indent = code.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
        let line = code.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(tc_ind) = type_checking_indent {
            if indent <= tc_ind {
                type_checking_indent = None;
            }
        }
        if (line.starts_with("if TYPE_CHECKING") || line.starts_with("if typing.TYPE_CHECKING"))
            && line.ends_with(':')
        {
            type_checking_indent = Some(indent);
            continue;
        }
        let in_type_checking = type_checking_indent.is_some();

        if let Some(rest) = line.strip_prefix("from ") {
            if let Some((mod_part, imp_part)) = rest.split_once(" import ") {
                let mod_spec = mod_part.trim();
                let dots = mod_spec.bytes().take_while(|&b| b == b'.').count();
                let tail = &mod_spec[dots..];
                let tail_parts: Vec<&str> = tail
                    .split('.')
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.bytes().all(is_ident_char))
                    .collect();

                // Skip Python standard-library absolute imports to prevent local-name false positives.
                if dots == 0
                    && tail_parts
                        .first()
                        .map(|m| is_python_stdlib_module(m))
                        .unwrap_or(false)
                {
                    continue;
                }

                let mut search_bases: Vec<String> = Vec::new();
                if dots > 0 {
                    let mut rel_base = cur_dir.clone();
                    for _ in 1..dots {
                        rel_base = parent_dir(&rel_base);
                    }
                    search_bases.push(rel_base);
                } else {
                    search_bases.push(String::new());
                    if !cur_dir.is_empty() {
                        search_bases.push(cur_dir.clone());
                    }
                    search_bases.push("src".to_string());
                }

                for base in &search_bases {
                    if let Some(hit) = resolve_python_module(base, &tail_parts, repo_files) {
                        record_import_edge(&mut edges, src_file, hit, in_type_checking);
                    }
                    for item in imp_part.trim_matches(|c| c == '(' || c == ')').split(',') {
                        let name = item.split(" as ").next().unwrap_or(item).trim();
                        if name.is_empty() || !name.bytes().all(is_ident_char) {
                            continue;
                        }
                        let mut combined = tail_parts.clone();
                        combined.push(name);
                        if let Some(hit) = resolve_python_module(base, &combined, repo_files) {
                            record_import_edge(&mut edges, src_file, hit, in_type_checking);
                        }
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let mod_spec = item.split(" as ").next().unwrap_or(item).trim();
                let parts: Vec<&str> = mod_spec
                    .split('.')
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.bytes().all(is_ident_char))
                    .collect();
                if parts.is_empty() || is_python_stdlib_module(parts[0]) {
                    continue;
                }
                for base in [String::new(), cur_dir.clone(), "src".to_string()] {
                    if let Some(hit) = resolve_python_module(&base, &parts, repo_files) {
                        record_import_edge(&mut edges, src_file, hit, in_type_checking);
                    }
                }
            }
        }

        // Dynamic literal imports: `importlib.import_module("...")` / `__import__("...")`.
        for (mod_lit, pkg_lit) in extract_python_dynamic_import_specs(line) {
            for hit in resolve_python_dynamic_spec(
                src_file,
                &cur_dir,
                &mod_lit,
                pkg_lit.as_deref(),
                repo_files,
            ) {
                record_import_edge(&mut edges, src_file, hit, in_type_checking);
            }
        }
    }

    edges
        .into_iter()
        .map(|(target, type_only)| ImportEdge { target, type_only })
        .collect()
}

/// Strip `//` and `/* ... */` comments from a JS/TS/Go line while tracking block-comment state
/// and respecting quoted string literals (strictly iterative).
fn strip_c_style_comments_stateful(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let b = bytes[i];
        if let Some(q) = quote {
            out.push(b as char);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn resolve_tsjs_specifier(
    cur_dir: &str,
    spec: &str,
    repo_files: &BTreeSet<String>,
) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate_base = if trimmed.starts_with("./") || trimmed.starts_with("../") {
        join_rel(cur_dir, trimmed)
    } else if trimmed.starts_with("src/") {
        normalize_rel_path(trimmed)
    } else {
        return None;
    };
    if repo_files.contains(&candidate_base) {
        return Some(candidate_base);
    }
    // NodeNext / ESM TypeScript convention: `./foo.js` -> `./foo.ts` / `./foo.tsx`
    let stem_base = candidate_base
        .strip_suffix(".js")
        .or_else(|| candidate_base.strip_suffix(".jsx"))
        .or_else(|| candidate_base.strip_suffix(".mjs"))
        .or_else(|| candidate_base.strip_suffix(".cjs"))
        .unwrap_or(&candidate_base);
    for ext in [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
    ] {
        let cand = format!("{stem_base}{ext}");
        if repo_files.contains(&cand) {
            return Some(cand);
        }
    }
    for idx in [
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.js",
        "/index.jsx",
    ] {
        let cand = format!("{stem_base}{idx}");
        if repo_files.contains(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Check if an `import { type A, type B } from ...` clause consists exclusively of inline `type` specifiers.
fn is_all_inline_type_specifiers(clause_before_from: &str) -> bool {
    let trimmed = clause_before_from.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut count = 0usize;
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        count += 1;
        if !p.starts_with("type ") && !p.starts_with("type\t") {
            return false;
        }
    }
    count > 0
}

fn extract_tsjs_imports(
    src_file: &str,
    content: &str,
    repo_files: &BTreeSet<String>,
) -> Vec<ImportEdge> {
    let mut edges: BTreeMap<String, bool> = BTreeMap::new();
    let cur_dir = parent_dir(src_file);
    let mut in_bc = false;

    for raw in content.lines() {
        let clean = strip_c_style_comments_stateful(raw, &mut in_bc);
        let line = clean.trim();
        if line.is_empty() {
            continue;
        }

        // 1. Static ES `import` / `export ... from` statements.
        if let Some(after_imp) = line.strip_prefix("import") {
            let next_ch = after_imp.chars().next();
            if next_ch.map(|c| c.is_whitespace() || c == '{' || c == '*' || c == '"' || c == '\'').unwrap_or(false) {
                let rest = after_imp.trim_start();
                if let Some((spec, _)) = parse_leading_quoted_literal(rest) {
                    if let Some(hit) = resolve_tsjs_specifier(&cur_dir, &spec, repo_files) {
                        record_import_edge(&mut edges, src_file, hit, false);
                    }
                } else if let Some((clause, after_from)) = rest.rsplit_once("from") {
                    if let Some((spec, _)) = parse_leading_quoted_literal(after_from) {
                        let clause_t = clause.trim();
                        let type_only = clause_t.starts_with("type ")
                            || clause_t.starts_with("type{")
                            || clause_t.starts_with("type*")
                            || is_all_inline_type_specifiers(clause_t);
                        if let Some(hit) = resolve_tsjs_specifier(&cur_dir, &spec, repo_files) {
                            record_import_edge(&mut edges, src_file, hit, type_only);
                        }
                    }
                }
            }
        } else if let Some(after_exp) = line.strip_prefix("export") {
            if after_exp.chars().next().map(|c| c.is_whitespace() || c == '{' || c == '*').unwrap_or(false) {
                let rest = after_exp.trim_start();
                if let Some((clause, after_from)) = rest.rsplit_once("from") {
                    if let Some((spec, _)) = parse_leading_quoted_literal(after_from) {
                        let clause_t = clause.trim();
                        let type_only = clause_t.starts_with("type ")
                            || clause_t.starts_with("type{")
                            || clause_t.starts_with("type*")
                            || is_all_inline_type_specifiers(clause_t);
                        if let Some(hit) = resolve_tsjs_specifier(&cur_dir, &spec, repo_files) {
                            record_import_edge(&mut edges, src_file, hit, type_only);
                        }
                    }
                }
            }
        }

        // 2. Runtime `require("...")` and dynamic `import("...")` expressions anywhere on the line.
        let bytes = line.as_bytes();
        for pat in ["require(", "import("] {
            let mut pos = 0usize;
            while pos < line.len() {
                let Some(rel) = line[pos..].find(pat) else {
                    break;
                };
                let idx = pos + rel;
                pos = idx + pat.len();
                if idx > 0 {
                    let prev = bytes[idx - 1];
                    if is_ident_char(prev) || prev == b'.' {
                        continue;
                    }
                }
                if let Some((spec, _)) = parse_leading_quoted_literal(&line[idx + pat.len()..]) {
                    if let Some(hit) = resolve_tsjs_specifier(&cur_dir, &spec, repo_files) {
                        record_import_edge(&mut edges, src_file, hit, false);
                    }
                }
            }
        }
    }

    edges
        .into_iter()
        .map(|(target, type_only)| ImportEdge { target, type_only })
        .collect()
}

fn resolve_go_import_dir(
    cur_dir: &str,
    imp_path: &str,
    go_files_by_dir: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let trimmed = imp_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("./") || trimmed.starts_with("../") {
        let dir = join_rel(cur_dir, trimmed);
        if go_files_by_dir.contains_key(&dir) {
            return Some(dir);
        }
        return None;
    }
    // Only consider module-qualified import paths (domain dot in first segment) or multi-segment
    // local packages to avoid matching Go stdlib (`fmt`, `net/http`, `os`, `sync`).
    let first_seg = trimmed.split('/').next().unwrap_or("");
    let has_domain_dot = first_seg.contains('.');
    if !has_domain_dot {
        // Direct match only if the full path itself is a local repo directory with `.go` files.
        if go_files_by_dir.contains_key(trimmed) {
            return Some(trimmed.to_string());
        }
        return None;
    }
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    for start in 1..segs.len() {
        let suffix = segs[start..].join("/");
        if go_files_by_dir.contains_key(&suffix) {
            return Some(suffix);
        }
    }
    None
}

fn extract_go_imports(
    src_file: &str,
    content: &str,
    repo_files: &BTreeSet<String>,
) -> Vec<ImportEdge> {
    let mut go_files_by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in repo_files {
        let lower = f.to_ascii_lowercase();
        if lower.ends_with(".go") && !lower.ends_with("_test.go") {
            go_files_by_dir
                .entry(parent_dir(f))
                .or_default()
                .push(f.clone());
        }
    }
    if go_files_by_dir.is_empty() {
        return Vec::new();
    }

    let cur_dir = parent_dir(src_file);
    let mut edges: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_bc = false;
    let mut in_import_block = false;

    for raw in content.lines() {
        let clean = strip_c_style_comments_stateful(raw, &mut in_bc);
        let line = clean.trim();
        if line.is_empty() {
            continue;
        }
        if in_import_block {
            if line.starts_with(')') {
                in_import_block = false;
                continue;
            }
            if let Some(q_idx) = line.find('"') {
                if let Some((imp_path, _)) = parse_leading_quoted_literal(&line[q_idx..]) {
                    if let Some(dir) = resolve_go_import_dir(&cur_dir, &imp_path, &go_files_by_dir) {
                        if dir != cur_dir {
                            if let Some(targets) = go_files_by_dir.get(&dir) {
                                for t in targets {
                                    record_import_edge(&mut edges, src_file, t.clone(), false);
                                }
                            }
                        }
                    }
                }
            }
            if line.contains(')') {
                in_import_block = false;
            }
            continue;
        }
        if let Some(after) = line.strip_prefix("import") {
            let next_ok = after
                .chars()
                .next()
                .map(|c| c.is_whitespace() || c == '(' || c == '"')
                .unwrap_or(false);
            if !next_ok {
                continue;
            }
            let rest = after.trim();
            if rest.starts_with('(') {
                if let Some(q_idx) = rest.find('"') {
                    if let Some((imp_path, _)) = parse_leading_quoted_literal(&rest[q_idx..]) {
                        if let Some(dir) = resolve_go_import_dir(&cur_dir, &imp_path, &go_files_by_dir) {
                            if dir != cur_dir {
                                if let Some(targets) = go_files_by_dir.get(&dir) {
                                    for t in targets {
                                        record_import_edge(&mut edges, src_file, t.clone(), false);
                                    }
                                }
                            }
                        }
                    }
                }
                if !rest.contains(')') {
                    in_import_block = true;
                }
            } else if let Some(q_idx) = rest.find('"') {
                if let Some((imp_path, _)) = parse_leading_quoted_literal(&rest[q_idx..]) {
                    if let Some(dir) = resolve_go_import_dir(&cur_dir, &imp_path, &go_files_by_dir) {
                        if dir != cur_dir {
                            if let Some(targets) = go_files_by_dir.get(&dir) {
                                for t in targets {
                                    record_import_edge(&mut edges, src_file, t.clone(), false);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    edges
        .into_iter()
        .map(|(target, type_only)| ImportEdge { target, type_only })
        .collect()
}

/// Extract typed local intra-repository import edges for a single source file.
/// Supports Rust (`.rs`), Python (`.py`, incl. stdlib filtering + `importlib.import_module`/`__import__` + `TYPE_CHECKING`),
/// TypeScript/JavaScript (`.ts`/`.tsx`/`.mts`/`.cts`/`.js`/`.jsx`/`.mjs`/`.cjs`, incl. `import type`/`export type` vs runtime),
/// and Go (`.go`). Zero I/O, zero recursion.
pub fn extract_file_import_edges_pure(
    src_file: &str,
    content: &str,
    repo_source_files: &BTreeSet<String>,
) -> Vec<ImportEdge> {
    let lower = src_file.to_ascii_lowercase();
    if lower.ends_with(".rs") {
        extract_rust_imports(src_file, content, repo_source_files)
            .into_iter()
            .map(|target| ImportEdge {
                target,
                type_only: false,
            })
            .collect()
    } else if lower.ends_with(".py") {
        extract_python_imports(src_file, content, repo_source_files)
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        extract_tsjs_imports(src_file, content, repo_source_files)
    } else if lower.ends_with(".go") {
        extract_go_imports(src_file, content, repo_source_files)
    } else {
        Vec::new()
    }
}

/// Extract typed pure local intra-repository import edges (`src_file -> Vec<ImportEdge>`)
/// across Rust, Python, TypeScript/JavaScript, and Go files. Zero I/O, zero recursion.
pub fn extract_local_import_edges_pure(
    repo_source_files: &BTreeSet<String>,
    file_contents: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<ImportEdge>> {
    let mut graph: BTreeMap<String, Vec<ImportEdge>> = BTreeMap::new();
    for (path, content) in file_contents {
        let deps = extract_file_import_edges_pure(path, content, repo_source_files);
        if !deps.is_empty() {
            graph.insert(path.clone(), deps);
        }
    }
    graph
}

/// Extract pure local intra-repository import edges (`src_file -> {imported_repo_files}`)
/// across Rust, Python, TypeScript/JavaScript, and Go files. Zero I/O, zero recursion.
pub fn extract_local_imports_pure(
    repo_source_files: &BTreeSet<String>,
    file_contents: &BTreeMap<String, String>,
) -> BTreeMap<String, BTreeSet<String>> {
    extract_local_import_edges_pure(repo_source_files, file_contents)
        .into_iter()
        .map(|(src, edges)| (src, edges.into_iter().map(|e| e.target).collect()))
        .collect()
}

/// Iterative glob/prefix matcher for `forbids` rules (`*` matches within one segment,
/// `**` matches across segments, trailing `/` matches any file beneath that prefix).
/// Strictly iterative (zero recursion).
pub fn path_matches_rule_pattern(path: &str, pattern: &str) -> bool {
    let norm_path = normalize_rel_path(path);
    let trimmed = pattern.trim().replace('\\', "/");
    let norm_pat = trimmed.trim_start_matches("./");
    if norm_pat.is_empty() {
        return false;
    }
    if norm_pat.ends_with('/') {
        let prefix = norm_pat.trim_end_matches('/');
        return norm_path == prefix || norm_path.starts_with(&format!("{prefix}/"));
    }
    if !norm_pat.contains('*') {
        return norm_path == norm_pat || norm_path.starts_with(&format!("{norm_pat}/"));
    }
    // Segment-level DP matching supporting `*` (intra-segment wildcard) and `**` (0+ segments).
    let p_segs: Vec<&str> = norm_pat.split('/').collect();
    let s_segs: Vec<&str> = norm_path.split('/').collect();
    let m = p_segs.len();
    let n = s_segs.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if p_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=m {
        for j in 1..=n {
            if p_segs[i - 1] == "**" {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if seg_matches_wildcard(s_segs[j - 1], p_segs[i - 1]) {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}

fn seg_matches_wildcard(seg: &str, pat: &str) -> bool {
    let s = seg.as_bytes();
    let p = pat.as_bytes();
    let (mut si, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            si += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Pure zero-I/O contract vetting over pre-collected repository source files, expanded subject
/// scopes, Git commit churn counts, and optional observation logs (backward-compatible entry point).
pub fn vet_program_pure(
    prog: &Program,
    hist: &ResolvedHistory,
    repo_source_files: &BTreeSet<String>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    git_churn_counts: &BTreeMap<String, usize>,
    obs_log: Option<&[ObservationRecord]>,
) -> VetReport {
    vet_program_deep_pure(
        prog,
        hist,
        repo_source_files,
        scope_files_by_subject,
        git_churn_counts,
        obs_log,
        &BTreeMap::new(),
        &[],
    )
}

fn common_dir_prefix_depth(a: &str, b: &str) -> usize {
    let da = parent_dir(a);
    let db = parent_dir(b);
    if da.is_empty() || db.is_empty() {
        return 0;
    }
    let sa: Vec<&str> = da.split('/').collect();
    let sb: Vec<&str> = db.split('/').collect();
    let mut depth = 0usize;
    for (x, y) in sa.iter().zip(sb.iter()) {
        if x == y {
            depth += 1;
        } else {
            break;
        }
    }
    depth
}

fn suggest_subject_for_uncovered(
    uncovered_path: &str,
    subjects_by_file: &BTreeMap<String, BTreeSet<String>>,
    import_graph: &BTreeMap<String, Vec<ImportEdge>>,
    reverse_imports: &BTreeMap<String, Vec<String>>,
    subject_dirs: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    // 1. Prefer an active subject whose files directly import or are imported by `uncovered_path`.
    let mut neighbor_votes: BTreeMap<&str, usize> = BTreeMap::new();
    if let Some(out_edges) = import_graph.get(uncovered_path) {
        for e in out_edges {
            if let Some(subjs) = subjects_by_file.get(&e.target) {
                for sid in subjs {
                    *neighbor_votes.entry(sid.as_str()).or_insert(0) += 1;
                }
            }
        }
    }
    if let Some(in_srcs) = reverse_imports.get(uncovered_path) {
        for src in in_srcs {
            if let Some(subjs) = subjects_by_file.get(src) {
                for sid in subjs {
                    *neighbor_votes.entry(sid.as_str()).or_insert(0) += 1;
                }
            }
        }
    }
    if let Some((best_sid, _)) = neighbor_votes
        .into_iter()
        .max_by(|(sa, ca), (sb, cb)| ca.cmp(cb).then_with(|| sb.cmp(sa)))
    {
        return Some(best_sid.to_string());
    }

    // 2. Fallback: active subject with deepest shared directory prefix.
    let mut best: Option<(usize, &str)> = None;
    for (sid, dirs) in subject_dirs {
        let mut max_d = 0usize;
        for sample_file in dirs {
            let d = common_dir_prefix_depth(uncovered_path, sample_file);
            if d > max_d {
                max_d = d;
            }
        }
        if max_d > 0 {
            match best {
                None => best = Some((max_d, sid.as_str())),
                Some((bd, bsid)) => {
                    if max_d > bd || (max_d == bd && sid.as_str() < bsid) {
                        best = Some((max_d, sid.as_str()));
                    }
                }
            }
        }
    }
    best.map(|(_, sid)| sid.to_string())
}

/// Full Phase 5/8 zero-I/O, zero-recursion repository contract vetting using a precomputed
/// (or freshly extracted) typed local import graph (`src_file -> Vec<ImportEdge>`).
///
/// Enables warm cache reuse on the host side while preserving byte-identical parity with
/// `--no-cache` and keeping `praxis-kernel` 100% I/O-free.
#[allow(clippy::too_many_arguments)]
pub fn vet_program_deep_with_graph(
    prog: &Program,
    hist: &ResolvedHistory,
    repo_source_files: &BTreeSet<String>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    git_churn_counts: &BTreeMap<String, usize>,
    obs_log: Option<&[ObservationRecord]>,
    import_graph: &BTreeMap<String, Vec<ImportEdge>>,
    cochange_commits: &[BTreeSet<String>],
    raw_px_sources: &BTreeMap<String, String>,
    step_limit: Option<usize>,
) -> VetReport {
    let mut budget = step_limit.map(crate::ir::StepBudget::new);
    let mut step_budget_exceeded = false;
    let estimated_steps = prog
        .subjects
        .len()
        .saturating_add(prog.relations.len())
        .saturating_add(prog.claims.len())
        .saturating_add(repo_source_files.len())
        .saturating_add(import_graph.len())
        .saturating_add(cochange_commits.len())
        .saturating_add(raw_px_sources.len());
    if let Some(b) = budget.as_mut() {
        if b.tick(estimated_steps).is_err() {
            step_budget_exceeded = true;
        }
    }

    let active_claims: Vec<_> = prog
        .claims
        .iter()
        .filter(|c| !hist.retracted_claims.contains_key(&c.id))
        .collect();

    // Subjects referenced by at least one active claim.
    let mut referenced_subjects: BTreeSet<&str> = BTreeSet::new();
    for c in &active_claims {
        if let Some(sid) = c.subject.as_deref() {
            referenced_subjects.insert(sid);
        }
    }

    // 1. Orphan subjects (declared in .px but never referenced by any active claim).
    let mut orphan_subjects: Vec<String> = prog
        .subjects
        .iter()
        .filter(|s| !referenced_subjects.contains(s.id.as_str()))
        .map(|s| s.id.clone())
        .collect();
    orphan_subjects.sort();

    // 2. Covered source file set (union of resolved scopes across active referenced subjects),
    //    per-file active subject ownership map, empty scope detection, and duplicate grouping.
    let mut covered_set: BTreeSet<String> = BTreeSet::new();
    let mut subjects_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut subject_sample_dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut empty_scope_subjects: Vec<String> = Vec::new();
    let mut by_sig: BTreeMap<(String, Vec<String>), Vec<String>> = BTreeMap::new();

    for s in &prog.subjects {
        let files = scope_files_by_subject.get(&s.id);
        if !s.scope.is_empty() && files.map(|f| f.is_empty()).unwrap_or(true) {
            empty_scope_subjects.push(s.id.clone());
        }
        if referenced_subjects.contains(s.id.as_str()) {
            if let Some(fset) = files {
                let dir_rep = subject_sample_dirs.entry(s.id.clone()).or_default();
                let mut seen_dirs: BTreeSet<String> = BTreeSet::new();
                for f in fset {
                    covered_set.insert(f.clone());
                    subjects_by_file
                        .entry(f.clone())
                        .or_default()
                        .insert(s.id.clone());
                    let d = parent_dir(f);
                    if seen_dirs.insert(d) {
                        dir_rep.insert(f.clone());
                    }
                }
            }
        }
        let run_norm = s.run.as_deref().unwrap_or("").trim().to_string();
        if !run_norm.is_empty() {
            let scope_vec: Vec<String> = files
                .map(|fset| fset.iter().cloned().collect())
                .unwrap_or_default();
            by_sig
                .entry((run_norm, scope_vec))
                .or_default()
                .push(s.id.clone());
        }
    }
    empty_scope_subjects.sort();

    let mut duplicate_subjects: Vec<DuplicateSubjectGroup> = Vec::new();
    for ((run, scope_files), mut ids) in by_sig {
        if ids.len() > 1 {
            ids.sort();
            duplicate_subjects.push(DuplicateSubjectGroup {
                run,
                scope_files,
                subject_ids: ids,
            });
        }
    }

    // Build reverse import adjacency once for ownership hints & compute module cohesion.
    let mut reverse_imports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut intra_import_edges = 0usize;
    let mut cross_import_edges = 0usize;
    for (src, edges) in import_graph {
        let src_subjs = subjects_by_file.get(src);
        for edge in edges {
            reverse_imports
                .entry(edge.target.clone())
                .or_default()
                .push(src.clone());
            if let (Some(ss), Some(ds)) = (src_subjs, subjects_by_file.get(&edge.target)) {
                if ss.is_disjoint(ds) {
                    cross_import_edges = cross_import_edges.saturating_add(1);
                } else {
                    intra_import_edges = intra_import_edges.saturating_add(1);
                }
            }
        }
    }
    let total_covered_edges = intra_import_edges.saturating_add(cross_import_edges);
    let cohesion_pct = if total_covered_edges == 0 {
        100
    } else {
        intra_import_edges.saturating_mul(100) / total_covered_edges
    };

    // 3. Uncovered source blind spots ranked descending by Git churn, then ascending by path,
    //    enriched with deterministic ownership hints (`suggested_subject`).
    let mut uncovered_files: Vec<UncoveredFile> = Vec::new();
    let mut covered_source_files = 0usize;
    for path in repo_source_files {
        if !covered_set.contains(path) {
            let churn = git_churn_counts.get(path).copied().unwrap_or(0);
            let suggested_subject = suggest_subject_for_uncovered(
                path,
                &subjects_by_file,
                import_graph,
                &reverse_imports,
                &subject_sample_dirs,
            );
            uncovered_files.push(UncoveredFile {
                path: path.clone(),
                churn,
                suggested_subject,
            });
        } else {
            covered_source_files += 1;
        }
    }
    uncovered_files.sort_by(|a, b| b.churn.cmp(&a.churn).then_with(|| a.path.cmp(&b.path)));

    let total_source_files = repo_source_files.len();
    let scope_coverage_pct = if total_source_files == 0 {
        100
    } else {
        covered_source_files.saturating_mul(100) / total_source_files
    };

    // 4. Dormant / unobserved relations (Deletion Test candidates).
    let observed_subjects: BTreeSet<&str> = obs_log
        .map(|recs| recs.iter().map(|r| r.subject_id.as_str()).collect())
        .unwrap_or_default();

    let mut dormant_relations: Vec<String> = Vec::new();
    for rel in &prog.relations {
        let rel_claims: Vec<_> = active_claims
            .iter()
            .copied()
            .filter(|c| c.relation == rel.id)
            .collect();
        let is_explicit_gap = rel.determinacy == Determinacy::Vague
            || rel_claims
                .iter()
                .any(|c| matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole));
        if is_explicit_gap {
            continue;
        }
        let has_subject = rel_claims.iter().any(|c| c.subject.is_some());
        if !has_subject {
            dormant_relations.push(rel.id.clone());
            continue;
        }
        if obs_log.is_some() {
            let any_observed = rel_claims.iter().any(|c| {
                c.subject
                    .as_deref()
                    .map(|sid| observed_subjects.contains(sid))
                    .unwrap_or(false)
            });
            if !any_observed {
                dormant_relations.push(rel.id.clone());
            }
        }
    }
    dormant_relations.sort();

    // 5. Iterative BFS unscoped transitive import closure over `import_graph`.
    let mut depth_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut parents_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for cov in &covered_set {
        depth_map.insert(cov.clone(), 0);
        queue.push_back((cov.clone(), 0));
    }
    while let Some((node, d)) = queue.pop_front() {
        if let Some(edges) = import_graph.get(&node) {
            for edge in edges {
                let dep = &edge.target;
                let next_d = d.saturating_add(1);
                if !covered_set.contains(dep) {
                    parents_map
                        .entry(dep.clone())
                        .or_default()
                        .insert(node.clone());
                }
                if !depth_map.contains_key(dep) {
                    depth_map.insert(dep.clone(), next_d);
                    queue.push_back((dep.clone(), next_d));
                }
            }
        }
    }
    let mut unscoped_imports: Vec<UnscopedImport> = Vec::new();
    for (dep, parents) in parents_map {
        if !covered_set.contains(&dep) {
            let depth = depth_map.get(&dep).copied().unwrap_or(1);
            let churn = git_churn_counts.get(&dep).copied().unwrap_or(0);
            unscoped_imports.push(UnscopedImport {
                path: dep,
                imported_by: parents.into_iter().collect(),
                depth,
                churn,
            });
        }
    }
    unscoped_imports.sort_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| b.churn.cmp(&a.churn))
            .then_with(|| a.path.cmp(&b.path))
    });

    // 6. Git cochange blindspot ranking (ignore mega-commits touching >50 files).
    let mut cochange_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cochange_partners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for commit_files in cochange_commits {
        if commit_files.len() < 2 || commit_files.len() > 50 {
            continue;
        }
        let cov_in_commit: Vec<&String> = commit_files
            .iter()
            .filter(|f| covered_set.contains(f.as_str()))
            .collect();
        if cov_in_commit.is_empty() {
            continue;
        }
        for f in commit_files {
            if repo_source_files.contains(f) && !covered_set.contains(f) {
                *cochange_counts.entry(f.clone()).or_insert(0) += 1;
                let partners = cochange_partners.entry(f.clone()).or_default();
                for c in &cov_in_commit {
                    partners.insert((*c).clone());
                }
            }
        }
    }
    let mut cochange_blindspots: Vec<CochangeBlindspot> = cochange_counts
        .into_iter()
        .map(|(path, cochange_count)| {
            let cochanged_with: Vec<String> = cochange_partners
                .remove(&path)
                .unwrap_or_default()
                .into_iter()
                .take(5)
                .collect();
            let churn = git_churn_counts.get(&path).copied().unwrap_or(0);
            CochangeBlindspot {
                path,
                cochange_count,
                cochanged_with,
                churn,
            }
        })
        .collect();
    cochange_blindspots.sort_by(|a, b| {
        b.cochange_count
            .cmp(&a.cochange_count)
            .then_with(|| b.churn.cmp(&a.churn))
            .then_with(|| a.path.cmp(&b.path))
    });

    // 7. Architectural `forbids` boundary rule enforcement across all local import edges
    //    (respecting per-rule `allow_type_imports` for TS `import type` / Python `TYPE_CHECKING`).
    let mut forbid_violations: Vec<ForbidViolation> = Vec::new();
    for rule in &prog.forbids {
        for (src, edges) in import_graph {
            let matches_from = rule.from.iter().any(|p| path_matches_rule_pattern(src, p));
            if !matches_from {
                continue;
            }
            for edge in edges {
                if edge.type_only && rule.allow_type_imports {
                    continue;
                }
                let dst = &edge.target;
                let matches_to = rule.to.iter().any(|p| path_matches_rule_pattern(dst, p));
                if matches_to {
                    forbid_violations.push(ForbidViolation {
                        rule_id: rule.id.clone(),
                        reason: rule.reason.clone(),
                        from_file: src.clone(),
                        to_file: dst.clone(),
                        line: rule.line,
                    });
                }
            }
        }
    }
    forbid_violations.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.from_file.cmp(&b.from_file))
            .then_with(|| a.to_file.cmp(&b.to_file))
    });

    let deception_findings = audit_program_deception_pure(prog, hist, raw_px_sources);

    VetReport {
        total_source_files,
        covered_source_files,
        scope_coverage_pct,
        intra_import_edges,
        cross_import_edges,
        cohesion_pct,
        uncovered_files,
        orphan_subjects,
        empty_scope_subjects,
        duplicate_subjects,
        dormant_relations,
        unscoped_imports,
        cochange_blindspots,
        forbid_violations,
        deception_findings,
        step_budget_exceeded,
    }
}

/// Full Phase 5/8 zero-I/O, zero-recursion repository contract vetting from in-memory file contents.
#[allow(clippy::too_many_arguments)]
pub fn vet_program_deep_pure(
    prog: &Program,
    hist: &ResolvedHistory,
    repo_source_files: &BTreeSet<String>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    git_churn_counts: &BTreeMap<String, usize>,
    obs_log: Option<&[ObservationRecord]>,
    file_contents: &BTreeMap<String, String>,
    cochange_commits: &[BTreeSet<String>],
) -> VetReport {
    let import_graph = extract_local_import_edges_pure(repo_source_files, file_contents);
    vet_program_deep_with_graph(
        prog,
        hist,
        repo_source_files,
        scope_files_by_subject,
        git_churn_counts,
        obs_log,
        &import_graph,
        cochange_commits,
        &BTreeMap::new(),
        None,
    )
}

/// Budgeted + raw-source-aware variant of `vet_program_deep_pure` (Stage A/C).
#[allow(clippy::too_many_arguments)]
pub fn vet_program_deep_budgeted(
    prog: &Program,
    hist: &ResolvedHistory,
    repo_source_files: &BTreeSet<String>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
    git_churn_counts: &BTreeMap<String, usize>,
    obs_log: Option<&[ObservationRecord]>,
    file_contents: &BTreeMap<String, String>,
    cochange_commits: &[BTreeSet<String>],
    raw_px_sources: &BTreeMap<String, String>,
    step_limit: Option<usize>,
) -> VetReport {
    let import_graph = extract_local_import_edges_pure(repo_source_files, file_contents);
    vet_program_deep_with_graph(
        prog,
        hist,
        repo_source_files,
        scope_files_by_subject,
        git_churn_counts,
        obs_log,
        &import_graph,
        cochange_commits,
        raw_px_sources,
        step_limit,
    )
}

/// Human-readable findings-first summary of a `VetReport`.
pub fn vet_to_text(r: &VetReport, max_uncovered: usize) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "PRAXIS VET — scope coverage: {}/{} ({}%) | cohesion: {}% ({}/{}) | uncovered: {} | unscoped_imports: {} | cochange_blindspots: {} | forbid_violations: {} | deception: {} | orphans: {} | empty_scopes: {} | duplicates: {} | dormant_relations: {}{}\n",
        r.covered_source_files,
        r.total_source_files,
        r.scope_coverage_pct,
        r.cohesion_pct,
        r.intra_import_edges,
        r.intra_import_edges.saturating_add(r.cross_import_edges),
        r.uncovered_files.len(),
        r.unscoped_imports.len(),
        r.cochange_blindspots.len(),
        r.forbid_violations.len(),
        r.deception_findings.len(),
        r.orphan_subjects.len(),
        r.empty_scope_subjects.len(),
        r.duplicate_subjects.len(),
        r.dormant_relations.len(),
        if r.step_budget_exceeded {
            " | STEP_BUDGET_EXCEEDED"
        } else {
            ""
        }
    ));
    if !r.deception_findings.is_empty() {
        out.push_str("Contract deception / readability findings:\n");
        for df in &r.deception_findings {
            let sev = if df.blocking { "BLOCK" } else { "WARN" };
            out.push_str(&format!(
                "  - [{}|{}] {} (line {}): {}\n",
                sev, df.code, df.entity, df.line, df.message
            ));
        }
    }
    if !r.forbid_violations.is_empty() {
        out.push_str("Architectural `forbids` violations:\n");
        for fv in &r.forbid_violations {
            out.push_str(&format!(
                "  - [{}] {} -> {} ({})\n",
                fv.rule_id, fv.from_file, fv.to_file, fv.reason
            ));
        }
    }
    if !r.unscoped_imports.is_empty() {
        out.push_str("Unscoped local imports (transitive closure blind spots):\n");
        for ui in &r.unscoped_imports {
            out.push_str(&format!(
                "  - {} (depth={}, churn={}, imported_by=[{}])\n",
                ui.path,
                ui.depth,
                ui.churn,
                ui.imported_by.join(", ")
            ));
        }
    }
    if !r.cochange_blindspots.is_empty() {
        out.push_str("Git cochange blind spots (frequently edited alongside covered files):\n");
        let limit = if max_uncovered == 0 {
            r.cochange_blindspots.len()
        } else {
            max_uncovered.min(r.cochange_blindspots.len())
        };
        for cb in &r.cochange_blindspots[..limit] {
            out.push_str(&format!(
                "  - {} (cochanges={}, churn={}, with=[{}])\n",
                cb.path,
                cb.cochange_count,
                cb.churn,
                cb.cochanged_with.join(", ")
            ));
        }
    }
    if !r.uncovered_files.is_empty() {
        out.push_str("Uncovered source blind spots (ranked by Git churn):\n");
        let limit = if max_uncovered == 0 {
            r.uncovered_files.len()
        } else {
            max_uncovered.min(r.uncovered_files.len())
        };
        for uf in &r.uncovered_files[..limit] {
            if let Some(hint) = &uf.suggested_subject {
                out.push_str(&format!(
                    "  - {} (churn={}, suggest_subject={})\n",
                    uf.path, uf.churn, hint
                ));
            } else {
                out.push_str(&format!("  - {} (churn={})\n", uf.path, uf.churn));
            }
        }
        if r.uncovered_files.len() > limit {
            out.push_str(&format!(
                "  ... and {} more uncovered file(s)\n",
                r.uncovered_files.len() - limit
            ));
        }
    }
    if !r.orphan_subjects.is_empty() {
        out.push_str(&format!(
            "Orphan subjects (0 active claims): {}\n",
            r.orphan_subjects.join(", ")
        ));
    }
    if !r.empty_scope_subjects.is_empty() {
        out.push_str(&format!(
            "Empty-scope subjects: {}\n",
            r.empty_scope_subjects.join(", ")
        ));
    }
    if !r.duplicate_subjects.is_empty() {
        out.push_str("Duplicate (run, scope) subjects:\n");
        for dg in &r.duplicate_subjects {
            out.push_str(&format!(
                "  - [{}] run=\"{}\" (scope_files={})\n",
                dg.subject_ids.join(", "),
                dg.run,
                dg.scope_files.len()
            ));
        }
    }
    if !r.dormant_relations.is_empty() {
        out.push_str(&format!(
            "Dormant / unobserved relations (Deletion-Test candidates): {}\n",
            r.dormant_relations.join(", ")
        ));
    }
    out.trim_end().to_string()
}

/// Deterministic zero-dependency JSON serialization of a `VetReport`.
pub fn vet_to_json(r: &VetReport) -> String {
    let unc: Vec<String> = r
        .uncovered_files
        .iter()
        .map(|u| {
            let hint_json = match &u.suggested_subject {
                Some(h) => format!("\"{}\"", escape_str(h)),
                None => "null".to_string(),
            };
            format!(
                "{{\"path\":\"{}\",\"churn\":{},\"suggested_subject\":{}}}",
                escape_str(&u.path),
                u.churn,
                hint_json
            )
        })
        .collect();
    let uimp: Vec<String> = r
        .unscoped_imports
        .iter()
        .map(|u| {
            let parents: Vec<String> = u
                .imported_by
                .iter()
                .map(|p| format!("\"{}\"", escape_str(p)))
                .collect();
            format!(
                "{{\"path\":\"{}\",\"depth\":{},\"churn\":{},\"imported_by\":[{}]}}",
                escape_str(&u.path),
                u.depth,
                u.churn,
                parents.join(",")
            )
        })
        .collect();
    let coch: Vec<String> = r
        .cochange_blindspots
        .iter()
        .map(|c| {
            let withs: Vec<String> = c
                .cochanged_with
                .iter()
                .map(|p| format!("\"{}\"", escape_str(p)))
                .collect();
            format!(
                "{{\"path\":\"{}\",\"cochange_count\":{},\"churn\":{},\"cochanged_with\":[{}]}}",
                escape_str(&c.path),
                c.cochange_count,
                c.churn,
                withs.join(",")
            )
        })
        .collect();
    let forb: Vec<String> = r
        .forbid_violations
        .iter()
        .map(|f| {
            format!(
                "{{\"rule_id\":\"{}\",\"reason\":\"{}\",\"from_file\":\"{}\",\"to_file\":\"{}\",\"line\":{}}}",
                escape_str(&f.rule_id),
                escape_str(&f.reason),
                escape_str(&f.from_file),
                escape_str(&f.to_file),
                f.line
            )
        })
        .collect();
    let dec: Vec<String> = r
        .deception_findings
        .iter()
        .map(|d| {
            format!(
                "{{\"code\":\"{}\",\"blocking\":{},\"entity\":\"{}\",\"line\":{},\"message\":\"{}\"}}",
                escape_str(d.code),
                d.blocking,
                escape_str(&d.entity),
                d.line,
                escape_str(&d.message)
            )
        })
        .collect();
    let orphans: Vec<String> = r
        .orphan_subjects
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    let empty: Vec<String> = r
        .empty_scope_subjects
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    let dups: Vec<String> = r
        .duplicate_subjects
        .iter()
        .map(|d| {
            let sids: Vec<String> = d
                .subject_ids
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            let sfiles: Vec<String> = d
                .scope_files
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            format!(
                "{{\"run\":\"{}\",\"scope_files\":[{}],\"subject_ids\":[{}]}}",
                escape_str(&d.run),
                sfiles.join(","),
                sids.join(",")
            )
        })
        .collect();
    let dorm: Vec<String> = r
        .dormant_relations
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    format!(
        "{{\"total_source_files\":{},\"covered_source_files\":{},\"scope_coverage_pct\":{},\"intra_import_edges\":{},\"cross_import_edges\":{},\"cohesion_pct\":{},\"has_blindspots\":{},\"step_budget_exceeded\":{},\"uncovered_files\":[{}],\"unscoped_imports\":[{}],\"cochange_blindspots\":[{}],\"forbid_violations\":[{}],\"deception_findings\":[{}],\"orphan_subjects\":[{}],\"empty_scope_subjects\":[{}],\"duplicate_subjects\":[{}],\"dormant_relations\":[{}]}}",
        r.total_source_files,
        r.covered_source_files,
        r.scope_coverage_pct,
        r.intra_import_edges,
        r.cross_import_edges,
        r.cohesion_pct,
        r.has_blindspots(),
        r.step_budget_exceeded,
        unc.join(","),
        uimp.join(","),
        coch.join(","),
        forb.join(","),
        dec.join(","),
        orphans.join(","),
        empty.join(","),
        dups.join(","),
        dorm.join(",")
    )
}
