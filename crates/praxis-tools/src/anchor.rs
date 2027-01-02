//! Fine-grained code anchor diffing, 3-level `SignatureCompat` classification, and candidate
//! anchor extraction (`praxis-tools::anchor`), built atop `praxis_kernel::anchor_core`.

pub use praxis_kernel::anchor_core::{
    anchor_referenced_files, compute_anchored_scope_sha256, extract_anchor_from_source,
    parse_anchor_spec, AnchorError, AnchorKind, ExtractedAnchor, ParsedAnchor,
};

use praxis_kernel::anchor_core::{
    is_valid_ident, lang_for_path, normalize_newlines, normalize_ws, strip_line_comments_stateful,
    strip_rust_vis_prefix, strip_tsjs_prefix,
};
use praxis_kernel::ir::Program;
use std::collections::{BTreeMap, BTreeSet};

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
