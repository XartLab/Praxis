//! Pure zero-I/O deterministic selective 5-operator source mutation engine with pre-mutagenesis
//! arid-node suppression and clone deduplication.
//!
//! Grounded in empirical mutation-testing literature:
//! - Selective 5-operator core (Offutt et al. / Petrović & Ivanković Google 5-operator practice):
//!   `ROR` (Relational), `LCR` (Logical), `AOR` (Arithmetic), `BCR` (Boolean), `CBR` (Boundary constant).
//! - Pre-mutagenesis arid-node suppression (Petrović et al. 2021): skips comments, string literals,
//!   test blocks (`#[cfg(test)]`/`#[test]`/`def test_`), logging/print macros, imports, and declarations
//!   before generating mutants.
//! - Source-level clone deduplication (lightweight TCE analog) and deterministic `BTreeMap` + seeded
//!   ranking so `--jobs 1` and `--jobs N` always enumerate the exact same mutant list.

use praxis_kernel::history::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

/// Selective 5-operator mutation set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MutOperator {
    /// Relational Operator Replacement (`==`↔`!=`, `<=`↔`>`, `>=`↔`<`, ` < `→` >= `, ` > `→` <= `).
    Ror,
    /// Logical Connector Replacement (`&&`↔`||`, Python `and`↔`or`).
    Lcr,
    /// Arithmetic Operator Replacement (` + `↔` - `, ` * `↔` / `).
    Aor,
    /// Boolean Constant Replacement (`true`↔`false`, Python `True`↔`False`).
    Bcr,
    /// Conditional Boundary Constant Replacement (`0`↔`1` in comparison or return contexts).
    Cbr,
}

impl MutOperator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ror => "ROR",
            Self::Lcr => "LCR",
            Self::Aor => "AOR",
            Self::Bcr => "BCR",
            Self::Cbr => "CBR",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ROR" => Some(Self::Ror),
            "LCR" => Some(Self::Lcr),
            "AOR" => Some(Self::Aor),
            "BCR" => Some(Self::Bcr),
            "CBR" => Some(Self::Cbr),
            _ => None,
        }
    }

    pub fn all() -> Vec<Self> {
        vec![Self::Ror, Self::Lcr, Self::Aor, Self::Bcr, Self::Cbr]
    }
}

/// Five mutually exclusive mutant execution outcomes (prevents compile-error & timeout inflation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MutantOutcome {
    /// Clean-compiling mutant caught by a genuine non-zero failure of `subject.run`.
    Killed,
    /// Clean-compiling mutant where `subject.run` still exited 0 (test gap or equivalent mutant).
    Survived,
    /// Mutant failed compilation or syntax check (NEVER counted as killed).
    CompileError,
    /// Mutant timed out (e.g. infinite loop; NEVER counted as killed per Alsolami et al. 2019).
    Timeout,
    /// Unreadable command/environment error (exit 126/127/spawn failure; NEVER counted as killed).
    Unreadable,
}

impl MutantOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Killed => "killed",
            Self::Survived => "survived",
            Self::CompileError => "compile_error",
            Self::Timeout => "timeout",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Configuration for deterministic pure-kernel mutant candidate generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutateConfig {
    pub operators: Vec<MutOperator>,
    pub arid_filter: bool,
    pub max_mutants: usize,
    pub max_per_line: usize,
    pub seed: u64,
    /// Optional incremental Git-diff filter (`normalized_rel_path -> set of 1-based changed line numbers`).
    pub changed_lines: Option<BTreeMap<String, BTreeSet<usize>>>,
}

impl Default for MutateConfig {
    fn default() -> Self {
        Self {
            operators: MutOperator::all(),
            arid_filter: true,
            max_mutants: 8,
            max_per_line: 2,
            seed: 0,
            changed_lines: None,
        }
    }
}

/// One deterministic single-point source mutation candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantCandidate {
    pub id: String,
    pub rel_path: String,
    pub line: usize,
    pub col: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub operator: MutOperator,
    pub original: String,
    pub replacement: String,
    pub mutated_bytes: Vec<u8>,
    pub mutated_file_sha256: String,
}

/// Pre-mutagenesis arid-node suppression, diff-scoping & deduplication statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AridStats {
    pub total_files: usize,
    pub total_lines: usize,
    pub skipped_unchanged_lines: usize,
    pub skipped_arid_lines: usize,
    pub skipped_test_block_lines: usize,
    pub skipped_duplicate_clones: usize,
    pub total_raw_candidates: usize,
    pub selected_candidates: usize,
}

/// Pure zero-I/O, zero-recursion parser for `git diff -U0` unified diff output.
/// Maps each modified/added normalized relative path (`+++ b/<path>`) to the exact set of
/// 1-based added/modified line numbers from `@@ -a[,b] +c[,d] @@` hunk headers.
/// Pure-deletion hunks (`d == 0`) and `/dev/null` deletions produce zero lines.
pub fn parse_unified_diff_changed_lines(diff_text: &str) -> BTreeMap<String, BTreeSet<usize>> {
    let mut out: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current_file: Option<String> = None;

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
                continue;
            }
            let cleaned = trimmed
                .strip_prefix("b/")
                .unwrap_or(trimmed)
                .replace('\\', "/");
            let norm = cleaned.strip_prefix("./").unwrap_or(&cleaned).to_string();
            current_file = if norm.is_empty() { None } else { Some(norm) };
            continue;
        }
        if raw_line.starts_with("@@ ") {
            let Some(ref path) = current_file else {
                continue;
            };
            let rest = &raw_line[3..];
            let hunk_part = rest.split(" @@").next().unwrap_or("");
            if let Some(after_plus) = hunk_part.split('+').nth(1) {
                let spec = after_plus.split_whitespace().next().unwrap_or("");
                let (start_s, count_s) = match spec.split_once(',') {
                    Some((s, c)) => (s, Some(c)),
                    None => (spec, None),
                };
                if let Ok(start) = start_s.parse::<usize>() {
                    let count = match count_s {
                        Some(cs) => cs.parse::<usize>().unwrap_or(0),
                        None => 1,
                    };
                    if start >= 1 && count >= 1 {
                        let entry = out.entry(path.clone()).or_default();
                        for ln in start..start.saturating_add(count) {
                            entry.insert(ln);
                        }
                    }
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceLang {
    Rust,
    Python,
    TypeScriptJs,
    Go,
    CStyle,
    Shell,
}

fn detect_lang(rel_path: &str) -> Option<SourceLang> {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".rs") {
        Some(SourceLang::Rust)
    } else if lower.ends_with(".py") {
        Some(SourceLang::Python)
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        Some(SourceLang::TypeScriptJs)
    } else if lower.ends_with(".go") {
        Some(SourceLang::Go)
    } else if lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".cc")
        || lower.ends_with(".cpp")
        || lower.ends_with(".java")
    {
        Some(SourceLang::CStyle)
    } else if lower.ends_with(".sh") {
        Some(SourceLang::Shell)
    } else {
        None
    }
}

fn is_test_source_path(rel_path: &str, lang: SourceLang) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    match lang {
        SourceLang::Go => lower.ends_with("_test.go"),
        SourceLang::TypeScriptJs => {
            lower.ends_with(".test.ts")
                || lower.ends_with(".spec.ts")
                || lower.ends_with(".test.tsx")
                || lower.ends_with(".spec.tsx")
                || lower.ends_with(".test.js")
                || lower.ends_with(".spec.js")
                || lower.ends_with(".test.jsx")
                || lower.ends_with(".spec.jsx")
                || lower.ends_with(".test.mjs")
                || lower.ends_with(".spec.mjs")
        }
        _ => false,
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Returns `true` if `trimmed` is a language-level arid line (logging, imports, declarations, attributes).
fn is_arid_line(trimmed: &str, lang: SourceLang) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    match lang {
        SourceLang::Rust => {
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("#[")
                || trimmed.starts_with("#![")
                || trimmed.starts_with("use ")
                || trimmed.starts_with("pub use ")
                || trimmed.starts_with("mod ")
                || trimmed.starts_with("pub mod ")
                || trimmed.starts_with("extern ")
                || trimmed.starts_with("struct ")
                || trimmed.starts_with("pub struct ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("pub enum ")
                || trimmed.starts_with("trait ")
                || trimmed.starts_with("pub trait ")
                || trimmed.starts_with("impl ")
                || trimmed.starts_with("impl<")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("pub type ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("pub(crate) fn ")
                || trimmed.starts_with("async fn ")
                || trimmed.starts_with("pub async fn ")
                || trimmed.starts_with("const ")
                || trimmed.starts_with("pub const ")
                || trimmed.starts_with("static ")
                || trimmed.starts_with("pub static ")
            {
                return true;
            }
            for arid_call in [
                "println!(",
                "eprintln!(",
                "print!(",
                "eprint!(",
                "dbg!(",
                "debug_assert",
                "log::",
                "tracing::",
                "format!(",
                "write!(",
                "writeln!(",
            ] {
                if trimmed.contains(arid_call) {
                    return true;
                }
            }
            false
        }
        SourceLang::Python => {
            if trimmed.starts_with('#')
                || trimmed.starts_with("import ")
                || trimmed.starts_with("from ")
                || trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with("class ")
                || trimmed.starts_with('@')
            {
                return true;
            }
            for arid_call in ["print(", "logging.", "logger.", "warnings.warn("] {
                if trimmed.contains(arid_call) {
                    return true;
                }
            }
            false
        }
        SourceLang::TypeScriptJs => {
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("import ")
                || trimmed.starts_with("export type ")
                || trimmed.starts_with("export interface ")
                || trimmed.starts_with("interface ")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("declare ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("export enum ")
                || trimmed.starts_with("readonly ")
            {
                return true;
            }
            for arid_call in [
                "console.log(",
                "console.debug(",
                "console.warn(",
                "console.error(",
                "console.info(",
                "console.trace(",
            ] {
                if trimmed.contains(arid_call) {
                    return true;
                }
            }
            false
        }
        SourceLang::Go => {
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("package ")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("func ")
            {
                return true;
            }
            for arid_call in [
                "fmt.Print",
                "fmt.Sprint",
                "fmt.Fprint",
                "fmt.Errorf(",
                "log.Print",
                "log.Fatal",
                "log.Panic",
                "slog.",
            ] {
                if trimmed.contains(arid_call) {
                    return true;
                }
            }
            false
        }
        SourceLang::CStyle => {
            if trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("#include")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("package ")
                || trimmed.starts_with("export interface ")
                || trimmed.starts_with("interface ")
                || trimmed.starts_with("type ")
            {
                return true;
            }
            for arid_call in [
                "console.log(",
                "console.debug(",
                "fmt.Print",
                "printf(",
                "fprintf(stderr",
            ] {
                if trimmed.contains(arid_call) {
                    return true;
                }
            }
            false
        }
        SourceLang::Shell => {
            trimmed.starts_with('#')
                || trimmed.starts_with("echo ")
                || trimmed.starts_with("printf ")
                || trimmed.starts_with("set ")
        }
    }
}

/// Compute a per-byte mask of which bytes in `src` are active code (NOT inside comments or strings).
fn compute_code_mask(src: &str, lang: SourceLang) -> Vec<bool> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut mask = vec![true; n];
    let mut i = 0usize;

    match lang {
        SourceLang::Rust | SourceLang::TypeScriptJs | SourceLang::Go | SourceLang::CStyle => {
            let mut block_comment_depth = 0usize;
            while i < n {
                if block_comment_depth > 0 {
                    mask[i] = false;
                    if lang == SourceLang::Rust
                        && i + 1 < n
                        && bytes[i] == b'/'
                        && bytes[i + 1] == b'*'
                    {
                        mask[i + 1] = false;
                        block_comment_depth += 1;
                        i += 2;
                    } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        mask[i + 1] = false;
                        block_comment_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                // Line comment `//`
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    while i < n && bytes[i] != b'\n' {
                        mask[i] = false;
                        i += 1;
                    }
                    continue;
                }
                // Block comment `/*`
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    mask[i] = false;
                    mask[i + 1] = false;
                    block_comment_depth = 1;
                    i += 2;
                    continue;
                }
                // Rust raw string r#"..."#
                if lang == SourceLang::Rust
                    && bytes[i] == b'r'
                    && (i == 0 || !is_ident_byte(bytes[i - 1]))
                {
                    let mut j = i + 1;
                    let mut hashes = 0usize;
                    while j < n && bytes[j] == b'#' {
                        hashes += 1;
                        j += 1;
                    }
                    if j < n && bytes[j] == b'"' {
                        for slot in &mut mask[i..=j] {
                            *slot = false;
                        }
                        i = j + 1;
                        while i < n {
                            mask[i] = false;
                            if bytes[i] == b'"' {
                                let mut k = 0usize;
                                while k < hashes && i + 1 + k < n && bytes[i + 1 + k] == b'#' {
                                    k += 1;
                                }
                                if k == hashes {
                                    for slot in &mut mask[i..=(i + hashes)] {
                                        *slot = false;
                                    }
                                    i += hashes + 1;
                                    break;
                                }
                            }
                            i += 1;
                        }
                        continue;
                    }
                }
                // Backtick template literals (TS/JS, with backslash escapes) and raw strings (Go, no escapes)
                if matches!(lang, SourceLang::TypeScriptJs | SourceLang::Go) && bytes[i] == b'`' {
                    mask[i] = false;
                    i += 1;
                    while i < n {
                        mask[i] = false;
                        if lang == SourceLang::TypeScriptJs && bytes[i] == b'\\' && i + 1 < n {
                            mask[i + 1] = false;
                            i += 2;
                        } else if bytes[i] == b'`' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                // Double-quoted string
                if bytes[i] == b'"' {
                    mask[i] = false;
                    i += 1;
                    while i < n {
                        mask[i] = false;
                        if bytes[i] == b'\\' && i + 1 < n {
                            mask[i + 1] = false;
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                // Character / single-quoted string literal (in Rust distinguish `'a'` from lifetime `'a`)
                if bytes[i] == b'\'' {
                    if lang == SourceLang::Rust {
                        if i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                            mask[i] = false;
                            mask[i + 1] = false;
                            mask[i + 2] = false;
                            i += 3;
                            continue;
                        } else if i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                            for slot in &mut mask[i..=i + 3] {
                                *slot = false;
                            }
                            i += 4;
                            continue;
                        }
                    } else {
                        mask[i] = false;
                        i += 1;
                        while i < n {
                            mask[i] = false;
                            if bytes[i] == b'\\' && i + 1 < n {
                                mask[i + 1] = false;
                                i += 2;
                            } else if bytes[i] == b'\'' {
                                i += 1;
                                break;
                            } else {
                                i += 1;
                            }
                        }
                        continue;
                    }
                }
                i += 1;
            }
        }
        SourceLang::Python => {
            while i < n {
                if bytes[i] == b'#' {
                    while i < n && bytes[i] != b'\n' {
                        mask[i] = false;
                        i += 1;
                    }
                    continue;
                }
                // Triple-quoted strings
                if i + 2 < n
                    && ((bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"')
                        || (bytes[i] == b'\'' && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\''))
                {
                    let q = bytes[i];
                    mask[i] = false;
                    mask[i + 1] = false;
                    mask[i + 2] = false;
                    i += 3;
                    while i < n {
                        mask[i] = false;
                        if bytes[i] == b'\\' && i + 1 < n {
                            mask[i + 1] = false;
                            i += 2;
                        } else if i + 2 < n
                            && bytes[i] == q
                            && bytes[i + 1] == q
                            && bytes[i + 2] == q
                        {
                            mask[i + 1] = false;
                            mask[i + 2] = false;
                            i += 3;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let q = bytes[i];
                    mask[i] = false;
                    i += 1;
                    while i < n {
                        mask[i] = false;
                        if bytes[i] == b'\\' && i + 1 < n {
                            mask[i + 1] = false;
                            i += 2;
                        } else if bytes[i] == q || bytes[i] == b'\n' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                i += 1;
            }
        }
        SourceLang::Shell => {
            while i < n {
                if bytes[i] == b'#' {
                    while i < n && bytes[i] != b'\n' {
                        mask[i] = false;
                        i += 1;
                    }
                    continue;
                }
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    let q = bytes[i];
                    mask[i] = false;
                    i += 1;
                    while i < n {
                        mask[i] = false;
                        if q == b'"' && bytes[i] == b'\\' && i + 1 < n {
                            mask[i + 1] = false;
                            i += 2;
                        } else if bytes[i] == q {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                i += 1;
            }
        }
    }
    mask
}

/// Identify lines belonging to inline unit test blocks (e.g. Rust `#[cfg(test)]` / `#[test]` or Python `def test_`).
fn compute_test_block_lines(lines: &[&str], lang: SourceLang) -> Vec<bool> {
    let mut in_test = vec![false; lines.len()];
    match lang {
        SourceLang::Rust => {
            let mut pending_test_attr = false;
            let mut brace_depth: i32 = 0;
            let mut active = false;
            let mut seen_open_brace = false;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if !active && (t.starts_with("#[cfg(test)]") || t.starts_with("#[test]")) {
                    pending_test_attr = true;
                    in_test[idx] = true;
                    continue;
                }
                if pending_test_attr {
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        active = true;
                        pending_test_attr = false;
                        seen_open_brace = true;
                        brace_depth = opens - closes;
                        if brace_depth <= 0 {
                            active = false;
                        }
                    }
                    continue;
                }
                if active {
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        seen_open_brace = true;
                    }
                    brace_depth += opens - closes;
                    if seen_open_brace && brace_depth <= 0 {
                        active = false;
                        seen_open_brace = false;
                    }
                }
            }
        }
        SourceLang::Python => {
            let mut test_indent: Option<usize> = None;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if t.is_empty() {
                    if test_indent.is_some() {
                        in_test[idx] = true;
                    }
                    continue;
                }
                let indent = line.len() - line.trim_start().len();
                if let Some(base) = test_indent {
                    if indent > base {
                        in_test[idx] = true;
                        continue;
                    } else {
                        test_indent = None;
                    }
                }
                if t.starts_with("def test_")
                    || t.starts_with("class Test")
                    || t.starts_with("if __name__")
                {
                    test_indent = Some(indent);
                    in_test[idx] = true;
                }
            }
        }
        SourceLang::TypeScriptJs => {
            let mut brace_depth: i32 = 0;
            let mut active = false;
            let mut seen_open = false;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if !active
                    && (t.starts_with("describe(")
                        || t.starts_with("describe.each(")
                        || t.starts_with("it(")
                        || t.starts_with("it.each(")
                        || t.starts_with("test(")
                        || t.starts_with("test.each("))
                {
                    active = true;
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        seen_open = true;
                    }
                    brace_depth = opens - closes;
                    if seen_open && brace_depth <= 0 {
                        active = false;
                        seen_open = false;
                    }
                    continue;
                }
                if active {
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        seen_open = true;
                    }
                    brace_depth += opens - closes;
                    if seen_open && brace_depth <= 0 {
                        active = false;
                        seen_open = false;
                    }
                }
            }
        }
        SourceLang::Go => {
            let mut brace_depth: i32 = 0;
            let mut in_test_func = false;
            let mut seen_open = false;
            let mut in_import_block = false;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if !in_import_block && t.starts_with("import (") {
                    in_test[idx] = true;
                    if !t.contains(')') {
                        in_import_block = true;
                    }
                    continue;
                }
                if in_import_block {
                    in_test[idx] = true;
                    if t.contains(')') {
                        in_import_block = false;
                    }
                    continue;
                }
                if !in_test_func
                    && (t.starts_with("func Test")
                        || t.starts_with("func Benchmark")
                        || t.starts_with("func Fuzz")
                        || t.starts_with("func Example"))
                {
                    in_test_func = true;
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        seen_open = true;
                    }
                    brace_depth = opens - closes;
                    if seen_open && brace_depth <= 0 {
                        in_test_func = false;
                        seen_open = false;
                    }
                    continue;
                }
                if in_test_func {
                    in_test[idx] = true;
                    let opens = t.chars().filter(|&c| c == '{').count() as i32;
                    let closes = t.chars().filter(|&c| c == '}').count() as i32;
                    if opens > 0 {
                        seen_open = true;
                    }
                    brace_depth += opens - closes;
                    if seen_open && brace_depth <= 0 {
                        in_test_func = false;
                        seen_open = false;
                    }
                }
            }
        }
        _ => {}
    }
    in_test
}

fn deterministic_rank(seed: u64, rel_path: &str, line: usize, col: usize, op: MutOperator) -> u64 {
    let key = format!("mut|{seed}|{rel_path}|{line}|{col}|{}", op.as_str());
    let h = sha256_hex(key.as_bytes());
    u64::from_str_radix(&h[..16], 16).unwrap_or(0)
}

/// Deterministically enumerate and select single-point source mutations over a sorted file snapshot.
///
/// Zero I/O: accepts immutable in-memory `(rel_path -> raw_bytes)` from `scope_snapshots`.
pub fn generate_mutants_pure(
    files: &BTreeMap<String, Vec<u8>>,
    cfg: &MutateConfig,
) -> (Vec<MutantCandidate>, AridStats) {
    let ops: BTreeSet<MutOperator> = cfg.operators.iter().copied().collect();
    let mut stats = AridStats {
        total_files: files.len(),
        ..AridStats::default()
    };

    let mut raw_candidates: Vec<MutantCandidate> = Vec::new();
    let mut seen_file_hashes: BTreeSet<(String, String)> = BTreeSet::new();

    for (rel_path, raw_bytes) in files {
        let Some(lang) = detect_lang(rel_path) else {
            continue;
        };
        let Ok(src) = std::str::from_utf8(raw_bytes) else {
            continue;
        };
        let lines: Vec<&str> = src.split('\n').collect();
        stats.total_lines += lines.len();
        if cfg.arid_filter && is_test_source_path(rel_path, lang) {
            stats.skipped_test_block_lines += lines.len();
            continue;
        }
        let code_mask = compute_code_mask(src, lang);
        let test_lines = if cfg.arid_filter {
            compute_test_block_lines(&lines, lang)
        } else {
            vec![false; lines.len()]
        };

        let mut line_start_byte = 0usize;
        for (line_idx, line_str) in lines.iter().enumerate() {
            let line_no = line_idx + 1;
            let line_len = line_str.len();
            let this_start = line_start_byte;
            line_start_byte += line_len + 1; // +1 for '\n'

            if let Some(ref changed_map) = cfg.changed_lines {
                let is_changed = changed_map
                    .get(rel_path)
                    .map(|set| set.contains(&line_no))
                    .unwrap_or(false);
                if !is_changed {
                    stats.skipped_unchanged_lines += 1;
                    continue;
                }
            }

            if cfg.arid_filter && test_lines[line_idx] {
                stats.skipped_test_block_lines += 1;
                continue;
            }
            let trimmed = line_str.trim();
            if cfg.arid_filter && is_arid_line(trimmed, lang) {
                stats.skipped_arid_lines += 1;
                continue;
            }

            let line_bytes = line_str.as_bytes();
            let mut per_line_hits = 0usize;

            let mut try_push = |local_start: usize,
                                local_end: usize,
                                op: MutOperator,
                                replacement: &str| {
                if !ops.contains(&op) || per_line_hits >= cfg.max_per_line {
                    return;
                }
                let abs_start = this_start + local_start;
                let abs_end = this_start + local_end;
                if abs_end > raw_bytes.len() || abs_start >= abs_end {
                    return;
                }
                // Ensure every byte of the target token is active code (not comment/string).
                if cfg.arid_filter && !code_mask[abs_start..abs_end].iter().all(|&m| m) {
                    return;
                }
                let orig = &line_str[local_start..local_end];
                if orig == replacement {
                    return;
                }
                let mut mutated = Vec::with_capacity(
                    raw_bytes.len() - (abs_end - abs_start) + replacement.len(),
                );
                mutated.extend_from_slice(&raw_bytes[..abs_start]);
                mutated.extend_from_slice(replacement.as_bytes());
                mutated.extend_from_slice(&raw_bytes[abs_end..]);
                let mhash = sha256_hex(&mutated);
                if !seen_file_hashes.insert((rel_path.clone(), mhash.clone())) {
                    stats.skipped_duplicate_clones += 1;
                    return;
                }
                per_line_hits += 1;
                raw_candidates.push(MutantCandidate {
                    id: format!(
                        "{}:{}:{}:{}",
                        op.as_str(),
                        rel_path,
                        line_no,
                        local_start + 1
                    ),
                    rel_path: rel_path.clone(),
                    line: line_no,
                    col: local_start + 1,
                    byte_start: abs_start,
                    byte_end: abs_end,
                    operator: op,
                    original: orig.to_string(),
                    replacement: replacement.to_string(),
                    mutated_bytes: mutated,
                    mutated_file_sha256: mhash,
                });
            };

            let mut j = 0usize;
            while j < line_bytes.len() {
                // 0. Three-char strict equality operators in TypeScript/JavaScript (`===` <-> `!==`)
                if lang == SourceLang::TypeScriptJs && j + 2 < line_bytes.len() {
                    let three = &line_bytes[j..j + 3];
                    if three == b"===" {
                        try_push(j, j + 3, MutOperator::Ror, "!==");
                        j += 3;
                        continue;
                    }
                    if three == b"!==" {
                        try_push(j, j + 3, MutOperator::Ror, "===");
                        j += 3;
                        continue;
                    }
                }

                // 1. Two-char relational & logical operators
                if j + 1 < line_bytes.len() {
                    let two = &line_bytes[j..j + 2];
                    let prev_b = if j > 0 { Some(line_bytes[j - 1]) } else { None };
                    let next_b = if j + 2 < line_bytes.len() {
                        Some(line_bytes[j + 2])
                    } else {
                        None
                    };
                    match two {
                        b"==" if prev_b != Some(b'=') && next_b != Some(b'=') => {
                            try_push(j, j + 2, MutOperator::Ror, "!=");
                            j += 2;
                            continue;
                        }
                        b"!=" if next_b != Some(b'=') => {
                            try_push(j, j + 2, MutOperator::Ror, "==");
                            j += 2;
                            continue;
                        }
                        b"<=" => {
                            try_push(j, j + 2, MutOperator::Ror, ">");
                            j += 2;
                            continue;
                        }
                        b">=" => {
                            try_push(j, j + 2, MutOperator::Ror, "<");
                            j += 2;
                            continue;
                        }
                        b"&&" => {
                            try_push(j, j + 2, MutOperator::Lcr, "||");
                            j += 2;
                            continue;
                        }
                        b"||" => {
                            try_push(j, j + 2, MutOperator::Lcr, "&&");
                            j += 2;
                            continue;
                        }
                        _ => {}
                    }
                }

                // 2. Spaced single-char relational (` < `, ` > `) and arithmetic (` + `, ` - `, ` * `, ` / `)
                // Requiring surrounding whitespace prevents breaking Rust/C++/TS generics `<T>`, arrows `->`/`=>`,
                // Go channels `<-` / short decl `:=`, dereference `*x`, unary `-x`, and paths `a/b`.
                if j > 0 && j + 1 < line_bytes.len() && line_bytes[j - 1] == b' ' && line_bytes[j + 1] == b' ' {
                    match line_bytes[j] {
                        b'<' => {
                            try_push(j, j + 1, MutOperator::Ror, ">=");
                            j += 1;
                            continue;
                        }
                        b'>' => {
                            try_push(j, j + 1, MutOperator::Ror, "<=");
                            j += 1;
                            continue;
                        }
                        b'+' => {
                            try_push(j, j + 1, MutOperator::Aor, "-");
                            j += 1;
                            continue;
                        }
                        b'-' => {
                            try_push(j, j + 1, MutOperator::Aor, "+");
                            j += 1;
                            continue;
                        }
                        b'*' => {
                            try_push(j, j + 1, MutOperator::Aor, "/");
                            j += 1;
                            continue;
                        }
                        b'/' => {
                            try_push(j, j + 1, MutOperator::Aor, "*");
                            j += 1;
                            continue;
                        }
                        _ => {}
                    }
                }

                // 3. Word-level tokens: boolean literals (`BCR`) & Python `and`/`or` (`LCR`)
                if is_ident_byte(line_bytes[j]) && (j == 0 || !is_ident_byte(line_bytes[j - 1])) {
                    let start = j;
                    while j < line_bytes.len() && is_ident_byte(line_bytes[j]) {
                        j += 1;
                    }
                    let word = &line_str[start..j];
                    let prev_char = if start > 0 { Some(line_bytes[start - 1]) } else { None };
                    let next_char = if j < line_bytes.len() { Some(line_bytes[j]) } else { None };
                    let is_standalone = prev_char != Some(b'.') && next_char != Some(b':');
                    if is_standalone {
                        match (lang, word) {
                            (SourceLang::Python, "True") => {
                                try_push(start, j, MutOperator::Bcr, "False");
                            }
                            (SourceLang::Python, "False") => {
                                try_push(start, j, MutOperator::Bcr, "True");
                            }
                            (SourceLang::Python, "and") => {
                                try_push(start, j, MutOperator::Lcr, "or");
                            }
                            (SourceLang::Python, "or") => {
                                try_push(start, j, MutOperator::Lcr, "and");
                            }
                            (
                                SourceLang::Rust
                                | SourceLang::TypeScriptJs
                                | SourceLang::Go
                                | SourceLang::CStyle,
                                "true",
                            ) => {
                                try_push(start, j, MutOperator::Bcr, "false");
                            }
                            (
                                SourceLang::Rust
                                | SourceLang::TypeScriptJs
                                | SourceLang::Go
                                | SourceLang::CStyle,
                                "false",
                            ) => {
                                try_push(start, j, MutOperator::Bcr, "true");
                            }
                            _ => {}
                        }
                    }

                    // 4. Boundary integer literal `0` <-> `1` (`CBR`) in comparison/return context
                    if (word == "0" || word == "1")
                        && prev_char != Some(b'.')
                        && next_char != Some(b'.')
                        && next_char != Some(b'x')
                        && next_char != Some(b'b')
                    {
                        let before = line_str[..start].trim_end();
                        let in_boundary_ctx = before.ends_with("===")
                            || before.ends_with("!==")
                            || before.ends_with("==")
                            || before.ends_with("!=")
                            || before.ends_with("<=")
                            || before.ends_with(">=")
                            || before.ends_with('<')
                            || before.ends_with('>')
                            || before.ends_with("return");
                        if in_boundary_ctx {
                            let repl = if word == "0" { "1" } else { "0" };
                            try_push(start, j, MutOperator::Cbr, repl);
                        }
                    }
                    continue;
                }

                j += 1;
            }
        }
    }

    stats.total_raw_candidates = raw_candidates.len();

    // Deterministic seeded ranking (guarantees schedule invariance across `--jobs 1` vs `--jobs N`).
    raw_candidates.sort_by(|a, b| {
        let ra = deterministic_rank(cfg.seed, &a.rel_path, a.line, a.col, a.operator);
        let rb = deterministic_rank(cfg.seed, &b.rel_path, b.line, b.col, b.operator);
        ra.cmp(&rb)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.operator.cmp(&b.operator))
    });

    if cfg.max_mutants > 0 && raw_candidates.len() > cfg.max_mutants {
        raw_candidates.truncate(cfg.max_mutants);
    }
    stats.selected_candidates = raw_candidates.len();
    (raw_candidates, stats)
}
