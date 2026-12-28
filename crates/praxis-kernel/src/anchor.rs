//! Pure zero-I/O, zero-recursion fine-grained code anchor engine (`@px-label` & symbol signatures)
//! and 3-level `SignatureCompat` classifier (`Compatible` / `Review` / `Breaking`).
//!
//! Supports Rust (`.rs`), Python (`.py`), TypeScript/JavaScript (`.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/`.cjs`),
//! and Go (`.go`) with zero external crates and strictly iterative scanning (O(1) call-stack depth).

use crate::history::sha256_hex;
use crate::ir::Program;
use crate::obs::compute_scope_sha256;
use std::collections::{BTreeMap, BTreeSet};

/// Supported anchor selector syntax after `<rel_path>::`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnchorKind {
    /// `@px-label:<name>` matching `// @px-label:start <name>` .. `// @px-label:end <name>`
    /// (or `# @px-label:start <name>` .. `# @px-label:end <name>`).
    PxLabel(String),
    /// `<kind> <ident>` (e.g., `fn online_softmax_f32`, `def compute`, `function solve`, `func Run`).
    Symbol { kind: String, name: String },
}

/// Validated parsed representation of a single `subject.anchors` entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ParsedAnchor {
    pub raw: String,
    pub rel_path: String,
    pub kind: AnchorKind,
}

/// Extracted code anchor block and normalized signature from source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedAnchor {
    pub raw: String,
    pub rel_path: String,
    pub selector: String,
    pub signature: String,
    pub body: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Structured fail-closed anchor error carrying an official Praxis `E_*` code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorError {
    pub code: &'static str,
    pub anchor: String,
    pub message: String,
}

impl std::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} ({})", self.code, self.message, self.anchor)
    }
}

/// 3-level signature compatibility verdict inspired by AEL's symbol diff engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureCompat {
    /// Anchor signature and body are unchanged.
    Compatible,
    /// Non-breaking change (body-only edit, parameter rename, or visibility widening).
    Review,
    /// Breaking contract surface change (removed symbol/label, arity/type/return change, or visibility narrowing).
    Breaking,
}

impl SignatureCompat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "Compatible",
            Self::Review => "Review",
            Self::Breaking => "Breaking",
        }
    }

    pub fn is_breaking(self) -> bool {
        matches!(self, Self::Breaking)
    }

    pub fn needs_review(self) -> bool {
        matches!(self, Self::Review)
    }
}

/// Per-anchor diff classification across two repository snapshots (`base` -> `head`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorDiffEntry {
    pub subject_id: String,
    pub anchor: String,
    pub compat: SignatureCompat,
    pub old_signature: Option<String>,
    pub new_signature: Option<String>,
    pub reason: String,
}

fn is_valid_symbol_kind(kind: &str) -> bool {
    matches!(
        kind,
        "fn" | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "def"
            | "class"
            | "function"
            | "interface"
            | "type"
            | "func"
    )
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_label_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn validate_rel_path(path: &str, raw: &str) -> Result<String, AnchorError> {
    let norm = path.trim().replace('\\', "/");
    if norm.is_empty() || norm.contains('\0') {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: "anchor file path cannot be empty or contain NUL".to_string(),
        });
    }
    if norm.starts_with('/') {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: format!("anchor path '{norm}' must be workspace-relative (no leading '/')"),
        });
    }
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: format!("anchor path '{norm}' must not contain Windows drive letter"),
        });
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(AnchorError {
                code: "E_ANCHOR_MALFORMED",
                anchor: raw.to_string(),
                message: format!("anchor path '{norm}' forbids parent traversal '..'"),
            });
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: "anchor path resolves to empty".to_string(),
        });
    }
    Ok(segs.join("/"))
}

/// Validate and parse a single `subject.anchors` specification.
///
/// Legal forms:
/// - `<rel_path>::@px-label:<name>`
/// - `<rel_path>::<kind> <ident>` (where `<kind>` is a supported Rust/Python/TS/JS/Go declaration keyword)
pub fn parse_anchor_spec(raw: &str) -> Result<ParsedAnchor, AnchorError> {
    let trimmed = raw.trim();
    let Some((path_part, selector_part)) = trimmed.split_once("::") else {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: "anchor must follow '<rel_path>::@px-label:<name>' or '<rel_path>::<kind> <ident>'".to_string(),
        });
    };
    let rel_path = validate_rel_path(path_part, raw)?;
    let sel = selector_part.trim();
    if sel.is_empty() {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: "anchor selector after '::' cannot be empty".to_string(),
        });
    }
    if let Some(label_name) = sel.strip_prefix("@px-label:") {
        let name = label_name.trim();
        if !is_valid_label_name(name) {
            return Err(AnchorError {
                code: "E_ANCHOR_MALFORMED",
                anchor: raw.to_string(),
                message: format!("invalid @px-label name '{name}'"),
            });
        }
        return Ok(ParsedAnchor {
            raw: format!("{rel_path}::@px-label:{name}"),
            rel_path,
            kind: AnchorKind::PxLabel(name.to_string()),
        });
    }

    let parts: Vec<&str> = sel.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: format!(
                "symbol anchor selector '{sel}' must be '<kind> <ident>' (or '@px-label:<name>')"
            ),
        });
    }
    let sym_kind = parts[0];
    let sym_name = parts[1];
    if !is_valid_symbol_kind(sym_kind) {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: format!(
                "unsupported symbol kind '{sym_kind}' (expected fn|struct|enum|trait|impl|def|class|function|interface|type|func)"
            ),
        });
    }
    if !is_valid_ident(sym_name) {
        return Err(AnchorError {
            code: "E_ANCHOR_MALFORMED",
            anchor: raw.to_string(),
            message: format!("invalid symbol identifier '{sym_name}'"),
        });
    }
    Ok(ParsedAnchor {
        raw: format!("{rel_path}::{sym_kind} {sym_name}"),
        rel_path,
        kind: AnchorKind::Symbol {
            kind: sym_kind.to_string(),
            name: sym_name.to_string(),
        },
    })
}

/// Return unique sorted workspace-relative file paths referenced by `anchors` (ignoring malformed entries).
pub fn anchor_referenced_files(anchors: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for a in anchors {
        if let Ok(parsed) = parse_anchor_spec(a) {
            set.insert(parsed.rel_path);
        }
    }
    set.into_iter().collect()
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Extract `@px-label:<name>` comment-bounded region iteratively.
fn extract_px_label(
    parsed: &ParsedAnchor,
    label_name: &str,
    source: &str,
) -> Result<ExtractedAnchor, AnchorError> {
    let norm = normalize_newlines(source);
    let lines: Vec<&str> = norm.lines().collect();
    let mut found_range: Option<(usize, usize)> = None;
    let mut open_start: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let comment_body = if let Some(rest) = trimmed.strip_prefix("//") {
            Some(rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('#') {
            Some(rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("--") {
            Some(rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix("/*") {
            Some(rest.trim_end_matches("*/").trim())
        } else {
            None
        };

        let Some(body) = comment_body else {
            continue;
        };

        if let Some(after_start) = body.strip_prefix("@px-label:start") {
            let tok = after_start.split_whitespace().next().unwrap_or("");
            if tok == label_name {
                if open_start.is_some() || found_range.is_some() {
                    return Err(AnchorError {
                        code: "E_ANCHOR_UNCLOSED",
                        anchor: parsed.raw.clone(),
                        message: format!(
                            "duplicate or nested '@px-label:start {label_name}' at line {}",
                            idx + 1
                        ),
                    });
                }
                open_start = Some(idx);
            }
        } else if let Some(after_end) = body.strip_prefix("@px-label:end") {
            let tok = after_end.split_whitespace().next().unwrap_or("");
            if tok == label_name {
                match open_start {
                    Some(st) => {
                        found_range = Some((st, idx));
                        open_start = None;
                    }
                    None => {
                        return Err(AnchorError {
                            code: "E_ANCHOR_UNCLOSED",
                            anchor: parsed.raw.clone(),
                            message: format!(
                                "unmatched '@px-label:end {label_name}' at line {} without start",
                                idx + 1
                            ),
                        });
                    }
                }
            }
        }
    }

    if let Some(st) = open_start {
        return Err(AnchorError {
            code: "E_ANCHOR_UNCLOSED",
            anchor: parsed.raw.clone(),
            message: format!(
                "unclosed '@px-label:start {label_name}' opened at line {}",
                st + 1
            ),
        });
    }

    let Some((st, en)) = found_range else {
        return Err(AnchorError {
            code: "E_ANCHOR_NOT_FOUND",
            anchor: parsed.raw.clone(),
            message: format!(
                "'@px-label:start {label_name}' .. '@px-label:end {label_name}' not found in '{}'",
                parsed.rel_path
            ),
        });
    };

    let body_slice = if st + 1 < en {
        lines[st + 1..en].join("\n")
    } else {
        String::new()
    };

    Ok(ExtractedAnchor {
        raw: parsed.raw.clone(),
        rel_path: parsed.rel_path.clone(),
        selector: format!("@px-label:{label_name}"),
        signature: format!("@px-label:{label_name}"),
        body: body_slice,
        start_line: st + 1,
        end_line: en + 1,
    })
}

fn lang_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".rs") {
        "rust"
    } else if lower.ends_with(".py") {
        "python"
    } else if lower.ends_with(".go") {
        "go"
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        "tsjs"
    } else {
        "generic"
    }
}

fn line_number_at_byte(src: &str, byte_idx: usize) -> usize {
    let clamped = byte_idx.min(src.len());
    src[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Extract Python `def` / `class` declaration and indentation-scoped body iteratively.
fn extract_python_symbol(
    parsed: &ParsedAnchor,
    sym_kind: &str,
    sym_name: &str,
    source: &str,
) -> Result<ExtractedAnchor, AnchorError> {
    let norm = normalize_newlines(source);
    let lines: Vec<&str> = norm.lines().collect();

    let mut found_idx: Option<(usize, usize)> = None;
    for (idx, line) in lines.iter().enumerate() {
        let indent = line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        let trimmed = line[indent..].trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let after_async = trimmed.strip_prefix("async ").unwrap_or(trimmed).trim_start();
        let Some(after_kw) = after_async.strip_prefix(sym_kind) else {
            continue;
        };
        if !after_kw
            .chars()
            .next()
            .map(|c| c.is_whitespace())
            .unwrap_or(false)
        {
            continue;
        }
        let rest = after_kw.trim_start();
        let ident: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if ident == sym_name {
            let after_ident = &rest[ident.len()..];
            let next_ok = after_ident
                .chars()
                .next()
                .map(|c| matches!(c, '(' | ':' | ' ' | '\t'))
                .unwrap_or(true);
            if next_ok {
                found_idx = Some((idx, indent));
                break;
            }
        }
    }

    let Some((start_idx, base_indent)) = found_idx else {
        return Err(AnchorError {
            code: "E_ANCHOR_NOT_FOUND",
            anchor: parsed.raw.clone(),
            message: format!(
                "Python symbol '{sym_kind} {sym_name}' not found in '{}'",
                parsed.rel_path
            ),
        });
    };

    // Header may span multiple lines until ':' outside parens/brackets.
    let mut header_end = start_idx;
    let mut paren_depth: i32 = 0;
    let mut header_buf = String::new();
    let mut found_colon = false;
    let mut i = start_idx;
    while i < lines.len() {
        let l = lines[i];
        header_buf.push_str(l.trim());
        header_buf.push(' ');
        let bytes = l.as_bytes();
        let mut j = 0usize;
        let mut in_sq = false;
        let mut in_dq = false;
        while j < bytes.len() {
            let b = bytes[j];
            if !in_sq && !in_dq && b == b'#' {
                break;
            }
            if b == b'\\' && (in_sq || in_dq) {
                j += 2;
                continue;
            }
            if b == b'\'' && !in_dq {
                in_sq = !in_sq;
            } else if b == b'"' && !in_sq {
                in_dq = !in_dq;
            } else if !in_sq && !in_dq {
                match b {
                    b'(' | b'[' | b'{' => paren_depth += 1,
                    b')' | b']' | b'}' => paren_depth -= 1,
                    b':' if paren_depth <= 0 => {
                        header_end = i;
                        found_colon = true;
                        break;
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        if found_colon {
            break;
        }
        i += 1;
    }

    if !found_colon {
        return Err(AnchorError {
            code: "E_ANCHOR_UNCLOSED",
            anchor: parsed.raw.clone(),
            message: format!(
                "Python symbol '{sym_kind} {sym_name}' header missing ':' at line {}",
                start_idx + 1
            ),
        });
    }

    let mut end_idx = header_end;
    let mut k = header_end + 1;
    while k < lines.len() {
        let l = lines[k];
        if l.trim().is_empty() {
            k += 1;
            continue;
        }
        let ind = l.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        if ind > base_indent {
            end_idx = k;
            k += 1;
        } else {
            break;
        }
    }

    // Trim trailing ':' from signature for cleaner comparison.
    let sig_raw = header_buf.trim();
    let sig_clean = normalize_ws(sig_raw.strip_suffix(':').unwrap_or(sig_raw));
    let body = lines[start_idx..=end_idx].join("\n");

    Ok(ExtractedAnchor {
        raw: parsed.raw.clone(),
        rel_path: parsed.rel_path.clone(),
        selector: format!("{sym_kind} {sym_name}"),
        signature: sig_clean,
        body,
        start_line: start_idx + 1,
        end_line: end_idx + 1,
    })
}

/// Scan brace-delimited languages (Rust, TS/JS, Go) iteratively with comment/string awareness.
fn extract_brace_symbol(
    parsed: &ParsedAnchor,
    lang: &str,
    sym_kind: &str,
    sym_name: &str,
    source: &str,
) -> Result<ExtractedAnchor, AnchorError> {
    let norm = normalize_newlines(source);
    let lines: Vec<&str> = norm.lines().collect();

    // Compute line byte offsets so we can map line index -> byte offset in O(1).
    let mut line_offsets: Vec<usize> = Vec::with_capacity(lines.len() + 1);
    let mut off = 0usize;
    for l in &lines {
        line_offsets.push(off);
        off += l.len() + 1;
    }

    // Track block comment depth iteratively across lines so commented-out declarations are ignored.
    let mut found_line_idx: Option<usize> = None;
    let mut block_comment_depth: usize = 0;

    for (idx, line) in lines.iter().enumerate() {
        let stripped = strip_line_comments_stateful(line, lang == "rust", &mut block_comment_depth);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        if line_declares_brace_symbol(lang, trimmed, sym_kind, sym_name) {
            found_line_idx = Some(idx);
            break;
        }
    }

    let Some(start_line_idx) = found_line_idx else {
        return Err(AnchorError {
            code: "E_ANCHOR_NOT_FOUND",
            anchor: parsed.raw.clone(),
            message: format!(
                "symbol '{sym_kind} {sym_name}' not found in '{}'",
                parsed.rel_path
            ),
        });
    };

    let start_byte = line_offsets[start_line_idx];
    let bytes = norm.as_bytes();
    let n = bytes.len();
    let mut i = start_byte;
    let mut brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut angle_depth: usize = 0;
    let mut seen_open_brace = false;
    let mut sig_end_byte: Option<usize> = None;
    let mut block_end_byte: Option<usize> = None;
    let mut bc_depth: usize = 0;
    let mut in_line_comment = false;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut in_bt = false;

    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if bc_depth > 0 {
            if lang == "rust" && i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
                bc_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && b == b'*' && bytes[i + 1] == b'/' {
                bc_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        if in_sq {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_bt {
            if b == b'\\' && lang == "tsjs" {
                i += 2;
                continue;
            }
            if b == b'`' {
                in_bt = false;
            }
            i += 1;
            continue;
        }

        // Start of comment?
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
            bc_depth = 1;
            i += 2;
            continue;
        }

        // Start of string/char literal?
        if b == b'"' {
            in_dq = true;
            i += 1;
            continue;
        }
        if b == b'`' && (lang == "tsjs" || lang == "go") {
            in_bt = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            if lang == "rust" {
                // Distinguish Rust char literal ('a', '\n') from lifetime ('a, 'static).
                if i + 2 < n && bytes[i + 1] == b'\\' {
                    // Escaped char literal like '\n' or '\x7f'
                    if let Some(close_rel) = bytes[i + 2..n.min(i + 8)].iter().position(|&c| c == b'\'') {
                        i = i + 2 + close_rel + 1;
                        continue;
                    }
                } else if i + 2 < n && bytes[i + 2] == b'\'' {
                    i += 3;
                    continue;
                }
                // Otherwise it's a Rust lifetime: advance past `'`.
                i += 1;
                continue;
            } else {
                in_sq = true;
                i += 1;
                continue;
            }
        }

        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'<' if !seen_open_brace => angle_depth += 1,
            b'>' if !seen_open_brace => angle_depth = angle_depth.saturating_sub(1),
            b'{' => {
                if !seen_open_brace && paren_depth == 0 {
                    seen_open_brace = true;
                    sig_end_byte = Some(i);
                }
                brace_depth += 1;
            }
            b'}' => {
                if brace_depth > 0 {
                    brace_depth -= 1;
                    if seen_open_brace && brace_depth == 0 {
                        block_end_byte = Some(i + 1);
                        break;
                    }
                }
            }
            b';' if !seen_open_brace && paren_depth == 0 && angle_depth == 0 => {
                // Single-statement item (e.g., `struct Unit;`, `type Alias = Foo;`, trait fn decl).
                sig_end_byte = Some(i);
                block_end_byte = Some(i + 1);
                break;
            }
            b'\n' if !seen_open_brace
                && paren_depth == 0
                && angle_depth == 0
                && lang == "go"
                && sym_kind == "type" =>
            {
                // Go single-line `type MyId string` without braces or semicolon.
                sig_end_byte = Some(i);
                block_end_byte = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }

    if seen_open_brace && brace_depth > 0 {
        return Err(AnchorError {
            code: "E_ANCHOR_UNCLOSED",
            anchor: parsed.raw.clone(),
            message: format!(
                "unclosed '{{' block for symbol '{sym_kind} {sym_name}' starting at line {}",
                start_line_idx + 1
            ),
        });
    }

    let final_end = block_end_byte.unwrap_or_else(|| {
        // Handle EOF without trailing newline for single-line Go/TS type alias.
        if !seen_open_brace && (sym_kind == "type" || sym_kind == "struct") {
            n
        } else {
            start_byte
        }
    });
    if final_end <= start_byte {
        return Err(AnchorError {
            code: "E_ANCHOR_UNCLOSED",
            anchor: parsed.raw.clone(),
            message: format!(
                "could not locate end of symbol '{sym_kind} {sym_name}' starting at line {}",
                start_line_idx + 1
            ),
        });
    }

    let sig_end = sig_end_byte.unwrap_or(final_end).min(final_end);
    let raw_sig = &norm[start_byte..sig_end];
    let signature = normalize_ws(&strip_comments_for_signature(raw_sig, lang == "rust"));
    let body = norm[start_byte..final_end].trim_end().to_string();
    let end_line = line_number_at_byte(&norm, final_end.saturating_sub(1));

    Ok(ExtractedAnchor {
        raw: parsed.raw.clone(),
        rel_path: parsed.rel_path.clone(),
        selector: format!("{sym_kind} {sym_name}"),
        signature,
        body,
        start_line: start_line_idx + 1,
        end_line,
    })
}

fn strip_line_comments_stateful(line: &str, nested_block: bool, block_depth: &mut usize) -> String {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::with_capacity(n);
    while i < n {
        if *block_depth > 0 {
            if nested_block && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_depth += 1;
                i += 2;
                continue;
            }
            if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *block_depth = 1;
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_comments_for_signature(s: &str, nested_block: bool) -> String {
    let mut depth = 0usize;
    let mut parts = Vec::new();
    for line in s.lines() {
        parts.push(strip_line_comments_stateful(line, nested_block, &mut depth));
    }
    parts.join(" ")
}

fn strip_rust_vis_prefix(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub") {
            let next = rest.chars().next();
            if next == Some('(') {
                if let Some(close) = rest.find(')') {
                    s = &rest[close + 1..];
                    continue;
                }
            } else if next.map(|c| c.is_whitespace()).unwrap_or(false) {
                s = rest;
                continue;
            }
        }
        for qual in ["default ", "const ", "async ", concat!("un", "safe ")] {
            if let Some(rest) = s.strip_prefix(qual) {
                s = rest;
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("extern ") {
            let r = rest.trim_start();
            if let Some(after_q) = r.strip_prefix('"') {
                if let Some(end_q) = after_q.find('"') {
                    s = &after_q[end_q + 1..];
                    continue;
                }
            } else {
                s = r;
                continue;
            }
        }
        break;
    }
    s.trim_start()
}

fn strip_tsjs_prefix(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        let mut advanced = false;
        for qual in [
            "export ",
            "default ",
            "declare ",
            "async ",
            "abstract ",
            "public ",
            "private ",
            "protected ",
        ] {
            if let Some(rest) = s.strip_prefix(qual) {
                s = rest;
                advanced = true;
                break;
            }
        }
        if !advanced {
            break;
        }
    }
    s.trim_start()
}

fn match_kw_and_ident(s: &str, sym_kind: &str, sym_name: &str) -> bool {
    let Some(after_kw) = s.strip_prefix(sym_kind) else {
        return false;
    };
    if !after_kw
        .chars()
        .next()
        .map(|c| c.is_whitespace())
        .unwrap_or(false)
    {
        return false;
    }
    let rest = after_kw.trim_start();
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident != sym_name {
        return false;
    }
    let after_ident = &rest[ident.len()..];
    after_ident
        .chars()
        .next()
        .map(|c| matches!(c, '(' | '<' | '{' | ';' | ':' | '=' | ' ' | '\t'))
        .unwrap_or(true)
}

fn line_declares_brace_symbol(lang: &str, trimmed: &str, sym_kind: &str, sym_name: &str) -> bool {
    match lang {
        "rust" => {
            let body = strip_rust_vis_prefix(trimmed);
            if sym_kind == "impl" {
                if let Some(after_impl) = body.strip_prefix("impl") {
                    if after_impl
                        .chars()
                        .next()
                        .map(|c| c.is_whitespace() || c == '<')
                        .unwrap_or(false)
                    {
                        return after_impl
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .any(|tok| tok == sym_name);
                    }
                }
                false
            } else {
                match_kw_and_ident(body, sym_kind, sym_name)
            }
        }
        "tsjs" => {
            let body = strip_tsjs_prefix(trimmed);
            match_kw_and_ident(body, sym_kind, sym_name)
        }
        "go" => {
            if sym_kind == "func" {
                let Some(after_func) = trimmed.strip_prefix("func") else {
                    return false;
                };
                if !after_func
                    .chars()
                    .next()
                    .map(|c| c.is_whitespace())
                    .unwrap_or(false)
                {
                    return false;
                }
                let mut rest = after_func.trim_start();
                // Skip optional Go method receiver: `func (r *Recv) Name(...)`
                if rest.starts_with('(') {
                    if let Some(close) = rest.find(')') {
                        rest = rest[close + 1..].trim_start();
                    }
                }
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ident != sym_name {
                    return false;
                }
                let after = &rest[ident.len()..];
                after
                    .chars()
                    .next()
                    .map(|c| matches!(c, '(' | '[' | ' ' | '\t'))
                    .unwrap_or(true)
            } else {
                match_kw_and_ident(trimmed, sym_kind, sym_name)
            }
        }
        _ => {
            let body = strip_tsjs_prefix(strip_rust_vis_prefix(trimmed));
            match_kw_and_ident(body, sym_kind, sym_name)
        }
    }
}

/// Extract a single validated anchor from in-memory source text.
pub fn extract_anchor_from_source(
    parsed: &ParsedAnchor,
    source: &str,
) -> Result<ExtractedAnchor, AnchorError> {
    match &parsed.kind {
        AnchorKind::PxLabel(name) => extract_px_label(parsed, name, source),
        AnchorKind::Symbol { kind, name } => {
            let lang = lang_for_path(&parsed.rel_path);
            if lang == "python" || matches!(kind.as_str(), "def") {
                extract_python_symbol(parsed, kind, name, source)
            } else {
                extract_brace_symbol(parsed, lang, kind, name, source)
            }
        }
    }
}

/// Pure zero-I/O anchored scope SHA-256 computation.
///
/// - When `anchors` is empty: delegates identically to `compute_scope_sha256(files)`.
/// - When `anchors` is non-empty: validates & extracts every anchor from `files` and hashes
///   only the canonically resolved anchor `(raw, signature, sha256(body))` entries, so edits
///   outside anchored code blocks in the same file do NOT trigger false `E_STALE_OBSERVATION`.
pub fn compute_anchored_scope_sha256(
    anchors: &[String],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<String, AnchorError> {
    if anchors.is_empty() {
        return Ok(compute_scope_sha256(files));
    }
    let mut parsed_list: Vec<ParsedAnchor> = Vec::with_capacity(anchors.len());
    for raw in anchors {
        parsed_list.push(parse_anchor_spec(raw)?);
    }
    parsed_list.sort();
    parsed_list.dedup();

    let mut manifest = String::from("praxis-anchors-v1\n");
    for parsed in &parsed_list {
        let Some(bytes) = files.get(&parsed.rel_path) else {
            return Err(AnchorError {
                code: "E_ANCHOR_NOT_FOUND",
                anchor: parsed.raw.clone(),
                message: format!("anchored file '{}' not found in scope snapshot", parsed.rel_path),
            });
        };
        let src = String::from_utf8_lossy(bytes);
        let extracted = extract_anchor_from_source(parsed, &src)?;
        let body_sha = sha256_hex(extracted.body.as_bytes());
        manifest.push_str(&format!(
            "anchor|{}|sig={}|body={}\n",
            extracted.raw, extracted.signature, body_sha
        ));
    }
    Ok(sha256_hex(manifest.as_bytes()))
}

// ============================================================================
// 3-Level Signature Compatibility Classifier (`Compatible` / `Review` / `Breaking`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamSurface {
    name: String,
    ty: String,
    has_default: bool,
    is_variadic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSigSurface {
    lang: &'static str,
    visibility: u8, // 0 = private, 1 = crate/internal, 2 = public/exported
    params: Vec<ParamSurface>,
    return_type: String,
    is_callable: bool,
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    for ch in s.chars() {
        match ch {
            '(' => {
                depth_paren += 1;
                cur.push(ch);
            }
            ')' => {
                depth_paren = depth_paren.saturating_sub(1);
                cur.push(ch);
            }
            '<' => {
                depth_angle += 1;
                cur.push(ch);
            }
            '>' => {
                depth_angle = depth_angle.saturating_sub(1);
                cur.push(ch);
            }
            '[' => {
                depth_brack += 1;
                cur.push(ch);
            }
            ']' => {
                depth_brack = depth_brack.saturating_sub(1);
                cur.push(ch);
            }
            '{' => {
                depth_brace += 1;
                cur.push(ch);
            }
            '}' => {
                depth_brace = depth_brace.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth_paren == 0
                && depth_angle == 0
                && depth_brack == 0
                && depth_brace == 0 =>
            {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_eq(s: &str) -> Option<(&str, &str)> {
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth_paren += 1,
            b')' => depth_paren = depth_paren.saturating_sub(1),
            b'<' => depth_angle += 1,
            b'>' => depth_angle = depth_angle.saturating_sub(1),
            b'[' => depth_brack += 1,
            b']' => depth_brack = depth_brack.saturating_sub(1),
            b'{' => depth_brace += 1,
            b'}' => depth_brace = depth_brace.saturating_sub(1),
            b'=' if depth_paren == 0
                && depth_angle == 0
                && depth_brack == 0
                && depth_brace == 0 =>
            {
                let prev_is_eq = i > 0 && matches!(bytes[i - 1], b'=' | b'!' | b'<' | b'>');
                let next_is_eq = i + 1 < bytes.len() && matches!(bytes[i + 1], b'=' | b'>');
                if !prev_is_eq && !next_is_eq {
                    return Some((&s[..i], &s[i + 1..]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_sig_surface(rel_path: &str, sig: &str) -> ParsedSigSurface {
    let lang = lang_for_path(rel_path);
    let trimmed = sig.trim();

    // Visibility rank: 0 = private, 1 = crate/package-restricted, 2 = public/exported.
    let visibility = match lang {
        "rust" => {
            if trimmed.starts_with("pub(") {
                1
            } else if trimmed.starts_with("pub ") {
                2
            } else {
                0
            }
        }
        "tsjs" => {
            if trimmed.starts_with("export ") {
                2
            } else if trimmed.starts_with("private ") {
                0
            } else {
                1
            }
        }
        "go" => {
            // Exported in Go if identifier starts with uppercase ASCII letter.
            let name_first = trimmed
                .split_whitespace()
                .nth(1)
                .and_then(|w| w.chars().next());
            if name_first.map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                2
            } else {
                0
            }
        }
        "python" => {
            let is_priv = trimmed.contains(" _");
            if is_priv {
                0
            } else {
                2
            }
        }
        _ => 1,
    };

    // Locate parameter list `(...)` — for Go methods skip leading receiver `(r *T)`.
    let mut search_from = 0usize;
    if lang == "go" && trimmed.starts_with("func (") {
        if let Some(first_open) = trimmed.find('(') {
            if let Some(first_close) = find_matching_paren(trimmed, first_open) {
                search_from = first_close + 1;
            }
        }
    }

    let Some(rel_open) = trimmed[search_from..].find('(') else {
        return ParsedSigSurface {
            lang,
            visibility,
            params: Vec::new(),
            return_type: String::new(),
            is_callable: false,
        };
    };
    let open_idx = search_from + rel_open;
    let Some(close_idx) = find_matching_paren(trimmed, open_idx) else {
        return ParsedSigSurface {
            lang,
            visibility,
            params: Vec::new(),
            return_type: String::new(),
            is_callable: false,
        };
    };

    let raw_params = &trimmed[open_idx + 1..close_idx];
    let raw_ret = trimmed[close_idx + 1..].trim();
    let return_type = normalize_ws(
        raw_ret
            .strip_prefix("->")
            .or_else(|| raw_ret.strip_prefix(':'))
            .unwrap_or(raw_ret)
            .trim(),
    );

    let mut params = Vec::new();
    for item in split_top_level_commas(raw_params) {
        let p = item.trim();
        if p.is_empty() || p == "/" || p == "*" {
            continue;
        }
        let (p_no_default, has_eq_default) = if matches!(lang, "python" | "tsjs") {
            match split_top_level_eq(p) {
                Some((lhs, _)) => (lhs.trim(), true),
                None => (p, false),
            }
        } else {
            (p, false)
        };
        let is_variadic = (lang == "python" && p_no_default.starts_with('*'))
            || (lang == "tsjs" && p_no_default.starts_with("..."))
            || (lang == "go" && p_no_default.contains("..."));
        if lang == "go" {
            let parts: Vec<&str> = p_no_default.split_whitespace().collect();
            if parts.len() >= 2 {
                params.push(ParamSurface {
                    name: parts[0].to_string(),
                    ty: normalize_ws(&parts[1..].join(" ")),
                    has_default: false,
                    is_variadic,
                });
            } else {
                params.push(ParamSurface {
                    name: String::new(),
                    ty: normalize_ws(p_no_default),
                    has_default: false,
                    is_variadic,
                });
            }
        } else if let Some((lhs, rhs)) = p_no_default.split_once(':') {
            let raw_name = lhs.trim().trim_start_matches("mut ").trim();
            let has_ts_opt = lang == "tsjs" && raw_name.ends_with('?');
            let pname = raw_name.trim_end_matches('?').trim().to_string();
            let ptype = normalize_ws(rhs);
            params.push(ParamSurface {
                name: pname,
                ty: ptype,
                has_default: has_eq_default || has_ts_opt || is_variadic,
                is_variadic,
            });
        } else {
            let norm_p = normalize_ws(p_no_default);
            let has_ts_opt = lang == "tsjs" && norm_p.ends_with('?');
            let clean_name = norm_p.trim_end_matches('?').trim().to_string();
            if clean_name == "self" || clean_name == "&self" || clean_name == "&mut self" {
                params.push(ParamSurface {
                    name: "self".to_string(),
                    ty: clean_name,
                    has_default: false,
                    is_variadic: false,
                });
            } else {
                params.push(ParamSurface {
                    name: clean_name,
                    ty: String::new(),
                    has_default: has_eq_default || has_ts_opt || is_variadic,
                    is_variadic,
                });
            }
        }
    }

    ParsedSigSurface {
        lang,
        visibility,
        params,
        return_type,
        is_callable: true,
    }
}

/// Classify compatibility between an old and new extracted anchor (`Compatible` / `Review` / `Breaking`).
pub fn classify_signature_compat(
    old: Option<&ExtractedAnchor>,
    new: Option<&ExtractedAnchor>,
) -> (SignatureCompat, String) {
    match (old, new) {
        (Some(_), None) => (
            SignatureCompat::Breaking,
            "breaks existing callers: anchored symbol or @px-label removed".to_string(),
        ),
        (None, Some(_)) => (SignatureCompat::Review, "new anchor added".to_string()),
        (None, None) => (
            SignatureCompat::Compatible,
            "anchor absent in both revisions".to_string(),
        ),
        (Some(o), Some(n)) => {
            if o.signature == n.signature && o.body == n.body {
                return (
                    SignatureCompat::Compatible,
                    "anchored signature and body unchanged".to_string(),
                );
            }
            if o.signature == n.signature {
                return (
                    SignatureCompat::Review,
                    "anchored implementation body modified while signature stayed identical"
                        .to_string(),
                );
            }
            // Signature text changed — inspect structured surface!
            let os = parse_sig_surface(&o.rel_path, &o.signature);
            let ns = parse_sig_surface(&n.rel_path, &n.signature);

            if ns.visibility < os.visibility {
                return (
                    SignatureCompat::Breaking,
                    format!(
                        "breaks existing callers: symbol visibility narrowed ({} -> {})",
                        o.signature, n.signature
                    ),
                );
            }

            if os.is_callable && ns.is_callable {
                if os.return_type != ns.return_type {
                    return (
                        SignatureCompat::Breaking,
                        format!(
                            "breaks existing callers: return type changed ('{}' -> '{}')",
                            os.return_type, ns.return_type
                        ),
                    );
                }

                let supports_optional_params = matches!(ns.lang, "python" | "tsjs");
                let shared = os.params.len().min(ns.params.len());
                for idx in 0..shared {
                    let op = &os.params[idx];
                    let np = &ns.params[idx];
                    if op.ty != np.ty {
                        return (
                            SignatureCompat::Breaking,
                            format!(
                                "breaks existing callers: parameter #{} ('{}') type changed ('{}' -> '{}')",
                                idx + 1,
                                np.name,
                                op.ty,
                                np.ty
                            ),
                        );
                    }
                    if supports_optional_params && op.has_default && !np.has_default {
                        return (
                            SignatureCompat::Breaking,
                            format!(
                                "breaks existing callers: optional parameter #{} ('{}') became required",
                                idx + 1,
                                np.name
                            ),
                        );
                    }
                }

                if ns.params.len() < os.params.len() {
                    let removed: Vec<&str> = os.params[ns.params.len()..]
                        .iter()
                        .map(|p| p.name.as_str())
                        .filter(|n| !n.is_empty())
                        .collect();
                    let rem_note = if removed.is_empty() {
                        String::new()
                    } else {
                        format!(" (removed: {})", removed.join(", "))
                    };
                    return (
                        SignatureCompat::Breaking,
                        format!(
                            "breaks existing callers: parameter arity decreased ({} -> {}){rem_note}",
                            os.params.len(),
                            ns.params.len()
                        ),
                    );
                }

                if ns.params.len() > os.params.len() {
                    let added = &ns.params[os.params.len()..];
                    if supports_optional_params && added.iter().all(|p| p.has_default || p.is_variadic)
                    {
                        let names: Vec<&str> = added
                            .iter()
                            .map(|p| p.name.as_str())
                            .filter(|n| !n.is_empty())
                            .collect();
                        return (
                            SignatureCompat::Review,
                            format!(
                                "caller-compatible addition: appended optional parameter(s) [{}] with default/variadic (arity {} -> {}); verify keyword callers",
                                names.join(", "),
                                os.params.len(),
                                ns.params.len()
                            ),
                        );
                    }
                    let req_added: Vec<&str> = added
                        .iter()
                        .filter(|p| !p.has_default && !p.is_variadic)
                        .map(|p| p.name.as_str())
                        .filter(|n| !n.is_empty())
                        .collect();
                    let req_note = if req_added.is_empty() {
                        String::new()
                    } else {
                        format!(" (new required: {})", req_added.join(", "))
                    };
                    return (
                        SignatureCompat::Breaking,
                        format!(
                            "breaks existing callers: parameter arity changed ({} -> {}){req_note}",
                            os.params.len(),
                            ns.params.len()
                        ),
                    );
                }

                // Same arity, parameter types, return type, and visibility >= old:
                // parameter rename, default-value addition, or visibility widening -> Review.
                if ns.lang == "python" {
                    let renamed: Vec<String> = os
                        .params
                        .iter()
                        .zip(ns.params.iter())
                        .filter(|(a, b)| a.name != b.name)
                        .map(|(a, b)| format!("'{}'->'{}'", a.name, b.name))
                        .collect();
                    if !renamed.is_empty() {
                        return (
                            SignatureCompat::Review,
                            format!(
                                "Python parameter renamed ({}); positional callers stay compatible but keyword callers may break",
                                renamed.join(", ")
                            ),
                        );
                    }
                }
                return (
                    SignatureCompat::Review,
                    "non-breaking signature update (parameter rename, default addition, or visibility widening)"
                        .to_string(),
                );
            }

            // Non-callable declarations (struct/enum/trait/interface/type): signature header change is Breaking
            // unless strictly visibility widening with identical remainder.
            if ns.visibility > os.visibility {
                let o_core = strip_tsjs_prefix(strip_rust_vis_prefix(&o.signature));
                let n_core = strip_tsjs_prefix(strip_rust_vis_prefix(&n.signature));
                if o_core == n_core {
                    return (
                        SignatureCompat::Review,
                        "declaration visibility widened".to_string(),
                    );
                }
            }
            (
                SignatureCompat::Breaking,
                format!(
                    "breaks existing callers: declaration signature changed ('{}' -> '{}')",
                    o.signature, n.signature
                ),
            )
        }
    }
}

/// Compute `AnchorDiffEntry` list for all anchored subjects in `prog` between two snapshots.
pub fn diff_subject_anchors(
    prog: &Program,
    old_files: &BTreeMap<String, Vec<u8>>,
    new_files: &BTreeMap<String, Vec<u8>>,
) -> Vec<AnchorDiffEntry> {
    let mut out = Vec::new();
    for s in &prog.subjects {
        for raw_anchor in &s.anchors {
            let Ok(parsed) = parse_anchor_spec(raw_anchor) else {
                continue;
            };
            let old_ext = old_files
                .get(&parsed.rel_path)
                .and_then(|b| extract_anchor_from_source(&parsed, &String::from_utf8_lossy(b)).ok());
            let new_ext = new_files
                .get(&parsed.rel_path)
                .and_then(|b| extract_anchor_from_source(&parsed, &String::from_utf8_lossy(b)).ok());
            let (compat, reason) = classify_signature_compat(old_ext.as_ref(), new_ext.as_ref());
            out.push(AnchorDiffEntry {
                subject_id: s.id.clone(),
                anchor: parsed.raw,
                compat,
                old_signature: old_ext.map(|e| e.signature),
                new_signature: new_ext.map(|e| e.signature),
                reason,
            });
        }
    }
    out
}

/// Extract up to `limit` top-level symbol anchors (`<rel_path>::<kind> <ident>`) from a source file
/// for `praxis onboard` starter generation (strictly iterative, public/exported symbols first).
pub fn extract_candidate_anchors_for_file(
    rel_path: &str,
    source: &str,
    limit: usize,
) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let lang = lang_for_path(rel_path);
    let mut bc_depth = 0usize;
    let mut seen = BTreeSet::new();
    let mut public_out = Vec::new();
    let mut private_out = Vec::new();

    for line in normalize_newlines(source).lines() {
        if public_out.len() >= limit {
            break;
        }
        let candidate: Option<(bool, &str, String)> = match lang {
            "python" => {
                if line.starts_with(' ') || line.starts_with('\t') {
                    None
                } else {
                    let t = line.trim_start();
                    let t = t.strip_prefix("async ").unwrap_or(t).trim_start();
                    if let Some(r) = t.strip_prefix("def ") {
                        let name: String = r
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if is_valid_ident(&name) {
                            Some((!name.starts_with('_'), "def", name))
                        } else {
                            None
                        }
                    } else if let Some(r) = t.strip_prefix("class ") {
                        let name: String = r
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if is_valid_ident(&name) {
                            Some((!name.starts_with('_'), "class", name))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            }
            "rust" => {
                let stripped = strip_line_comments_stateful(line, true, &mut bc_depth);
                if line.starts_with(' ') || line.starts_with('\t') {
                    None
                } else {
                    let t = stripped.trim();
                    let is_pub = t.starts_with("pub ") || t.starts_with("pub(");
                    let body = strip_rust_vis_prefix(t);
                    let mut found = None;
                    for kw in ["fn", "struct", "enum", "trait"] {
                        if let Some(after) = body.strip_prefix(kw) {
                            if after
                                .chars()
                                .next()
                                .map(|c| c.is_whitespace())
                                .unwrap_or(false)
                            {
                                let name: String = after
                                    .trim_start()
                                    .chars()
                                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                    .collect();
                                if is_valid_ident(&name) {
                                    found = Some((is_pub, kw, name));
                                    break;
                                }
                            }
                        }
                    }
                    found
                }
            }
            "tsjs" => {
                let stripped = strip_line_comments_stateful(line, false, &mut bc_depth);
                if line.starts_with(' ') || line.starts_with('\t') {
                    None
                } else {
                    let t = stripped.trim();
                    let is_pub = t.starts_with("export ");
                    let body = strip_tsjs_prefix(t);
                    let mut found = None;
                    for kw in ["function", "class", "interface", "type"] {
                        if let Some(after) = body.strip_prefix(kw) {
                            if after
                                .chars()
                                .next()
                                .map(|c| c.is_whitespace())
                                .unwrap_or(false)
                            {
                                let name: String = after
                                    .trim_start()
                                    .chars()
                                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                    .collect();
                                if is_valid_ident(&name) {
                                    found = Some((is_pub, kw, name));
                                    break;
                                }
                            }
                        }
                    }
                    found
                }
            }
            "go" => {
                let stripped = strip_line_comments_stateful(line, false, &mut bc_depth);
                if line.starts_with(' ') || line.starts_with('\t') {
                    None
                } else {
                    let t = stripped.trim();
                    if let Some(after) = t.strip_prefix("func ") {
                        let mut rest = after.trim_start();
                        if rest.starts_with('(') {
                            if let Some(close) = rest.find(')') {
                                rest = rest[close + 1..].trim_start();
                            }
                        }
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if is_valid_ident(&name) {
                            let is_pub = name
                                .chars()
                                .next()
                                .map(|c| c.is_ascii_uppercase())
                                .unwrap_or(false);
                            Some((is_pub, "func", name))
                        } else {
                            None
                        }
                    } else if let Some(after) = t.strip_prefix("type ") {
                        let name: String = after
                            .trim_start()
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if is_valid_ident(&name) {
                            let is_pub = name
                                .chars()
                                .next()
                                .map(|c| c.is_ascii_uppercase())
                                .unwrap_or(false);
                            Some((is_pub, "type", name))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            }
            _ => None,
        };

        if let Some((is_pub, kw, name)) = candidate {
            let spec = format!("{rel_path}::{kw} {name}");
            if seen.insert(spec.clone()) {
                if is_pub {
                    public_out.push(spec);
                } else if private_out.len() < limit {
                    private_out.push(spec);
                }
            }
        }
    }

    let mut out = public_out;
    for priv_spec in private_out {
        if out.len() >= limit {
            break;
        }
        out.push(priv_spec);
    }
    out
}
