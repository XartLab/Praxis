//! Pure zero-I/O, zero-recursion controlled claim observation sync (`--sync-claims`).
//!
//! Eliminates manual 12-hex-char `obs_hash` / `seen_red` copy-paste friction while enforcing
//! fail-closed contract protection:
//! - Updates ONLY `obs_hash`, optional `seen_red`, and optional `rev` on existing `outcome=green`
//!   claims whose `subject` matches `subject_id`.
//! - NEVER converts `modality=sorry`, `verdict=sorry`, or `verdict=hole` into `outcome=green`.
//! - NEVER edits `tobe`, `relation`, `subject`, `situation`, `forbids`, `change`, `glossary`,
//!   `ask`, `decide`, or `.pins`.
//! - `verify_sync_pin_invariance` verifies `compute_spec_pins_pure(&old) == compute_spec_pins_pure(&new)`,
//!   aborting with `E_SYNC_CLAIMS_PIN_DRIFT` on any 1-bit drift.

use praxis_kernel::ir::{escape_str, ClaimVerdict, Modality, Outcome, Program};
use praxis_kernel::parser::parse_program;
use praxis_kernel::pin::compute_spec_pins_pure;

/// Summary of one claim block patched by `--sync-claims`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncClaimUpdate {
    pub claim_id: String,
    pub relation_id: String,
    pub old_obs_hash: Option<String>,
    pub new_obs_hash: String,
    pub old_seen_red: Option<String>,
    pub new_seen_red: Option<String>,
    pub old_rev: Option<String>,
    pub new_rev: Option<String>,
}

/// Output of patching a single `.px` source file in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPatchResult {
    pub patched_source: String,
    pub updates: Vec<SyncClaimUpdate>,
    pub skipped_sorry_claims: Vec<String>,
}

/// Byte span of a `claim <id> for <rel> { ... }` block in raw `.px` source.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimSpan {
    stmt_start: usize,
    lbrace: usize,
    rbrace: usize,
}

/// Find all top-level `claim ... { ... }` byte spans iteratively while respecting `#` comments and strings.
fn find_claim_spans(raw: &str) -> Vec<ClaimSpan> {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut in_str = false;
    let mut in_comment = false;
    let mut spans = Vec::new();

    while i < n {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            in_comment = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        // At top-level (brace_depth == 0), check for `claim` keyword on a word boundary.
        if brace_depth == 0 && i + 5 <= n && &bytes[i..i + 5] == b"claim" {
            let prev_ok = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || bytes[i - 1] == b';';
            let next_ok = i + 5 < n && bytes[i + 5].is_ascii_whitespace();
            if prev_ok && next_ok {
                let stmt_start = i;
                // Scan forward to opening `{` and matching `}` (skipping strings/comments).
                let mut j = i + 5;
                let mut lbrace = None;
                let mut rbrace = None;
                let mut d = 0usize;
                let mut s_str = false;
                let mut s_cmt = false;
                while j < n {
                    let c = bytes[j];
                    if s_cmt {
                        if c == b'\n' {
                            s_cmt = false;
                        }
                        j += 1;
                        continue;
                    }
                    if s_str {
                        if c == b'\\' {
                            j += 2;
                            continue;
                        }
                        if c == b'"' {
                            s_str = false;
                        }
                        j += 1;
                        continue;
                    }
                    if c == b'#' {
                        s_cmt = true;
                        j += 1;
                        continue;
                    }
                    if c == b'"' {
                        s_str = true;
                        j += 1;
                        continue;
                    }
                    if c == b'{' {
                        if d == 0 {
                            lbrace = Some(j);
                        }
                        d += 1;
                    } else if c == b'}' {
                        if d > 0 {
                            d -= 1;
                            if d == 0 {
                                rbrace = Some(j);
                                break;
                            }
                        }
                    }
                    j += 1;
                }
                if let (Some(lb), Some(rb)) = (lbrace, rbrace) {
                    spans.push(ClaimSpan {
                        stmt_start,
                        lbrace: lb,
                        rbrace: rb,
                    });
                    i = rb + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    spans
}

/// Replace an existing `key = <val>` field inside a `{ ... }` claim body, or insert it cleanly
/// before the closing brace while preserving surrounding whitespace and formatting.
fn upsert_claim_field(body: &str, key: &str, new_val: &str) -> String {
    let formatted_val = format!("\"{}\"", escape_str(new_val));
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_str = false;
    let mut in_cmt = false;

    while i < n {
        let b = bytes[i];
        if in_cmt {
            if b == b'\n' {
                in_cmt = false;
            }
            i += 1;
            continue;
        }
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            in_cmt = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }

        // Check word boundary for `key` (byte comparison avoids UTF-8 char-boundary panic on multi-byte text).
        if i + key.len() <= n && &bytes[i..i + key.len()] == key.as_bytes() {
            let prev_ok = i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || matches!(bytes[i - 1], b',' | b';' | b'{');
            if prev_ok {
                let mut k = i + key.len();
                while k < n && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < n && bytes[k] == b'=' {
                    k += 1;
                    while k < n && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let val_start = k;
                    let val_end = if k < n && bytes[k] == b'"' {
                        let mut m = k + 1;
                        while m < n {
                            if bytes[m] == b'\\' {
                                m += 2;
                                continue;
                            }
                            if bytes[m] == b'"' {
                                m += 1;
                                break;
                            }
                            m += 1;
                        }
                        m
                    } else {
                        let mut m = k;
                        while m < n
                            && !bytes[m].is_ascii_whitespace()
                            && !matches!(bytes[m], b',' | b';' | b'}' | b'#')
                        {
                            m += 1;
                        }
                        m
                    };
                    let mut out = String::with_capacity(body.len() + 32);
                    out.push_str(&body[..val_start]);
                    out.push_str(&formatted_val);
                    out.push_str(&body[val_end..]);
                    return out;
                }
            }
        }
        i += 1;
    }

    // Key not found: insert cleanly according to multiline vs single-line style.
    if body.contains('\n') {
        // Detect indentation of existing field lines.
        let indent = body
            .lines()
            .filter_map(|l| {
                let t = l.trim();
                if t.is_empty() || t.starts_with('#') {
                    None
                } else {
                    let ws: String = l.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
                    Some(ws)
                }
            })
            .next()
            .unwrap_or_else(|| "  ".to_string());
        let trimmed_end = body.trim_end();
        let needs_comma = !trimmed_end.is_empty() && !trimmed_end.ends_with(',');
        let trailing_ws = &body[trimmed_end.len()..];
        let mut out = String::with_capacity(body.len() + key.len() + formatted_val.len() + 16);
        out.push_str(trimmed_end);
        if needs_comma {
            out.push(',');
        }
        out.push('\n');
        out.push_str(&indent);
        out.push_str(key);
        out.push('=');
        out.push_str(&formatted_val);
        if trailing_ws.contains('\n') {
            out.push_str(trailing_ws);
        } else {
            out.push('\n');
        }
        out
    } else {
        let trimmed_end = body.trim_end();
        let needs_comma = !trimmed_end.is_empty() && !trimmed_end.ends_with(',');
        let mut out = String::with_capacity(body.len() + key.len() + formatted_val.len() + 8);
        out.push_str(trimmed_end);
        if needs_comma {
            out.push_str(", ");
        } else if !trimmed_end.is_empty() {
            out.push(' ');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(&formatted_val);
        out.push(' ');
        out
    }
}

/// Patch matching `outcome=green` claims for `subject_id` inside `raw_px` purely in memory.
///
/// Never upgrades `sorry`/`hole` claims and never edits non-claim declarations.
pub fn sync_claim_observations_in_source(
    raw_px: &str,
    subject_id: &str,
    green_hash: &str,
    red_hash: Option<&str>,
    rev: Option<&str>,
) -> Result<SyncPatchResult, String> {
    if green_hash.trim().is_empty() {
        return Err("green observation hash cannot be empty".to_string());
    }
    let spans = find_claim_spans(raw_px);
    let mut updates = Vec::new();
    let mut skipped_sorry_claims = Vec::new();
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();

    for sp in &spans {
        let slice = &raw_px[sp.stmt_start..=sp.rbrace];
        let Ok(mini_prog) = parse_program(slice) else {
            continue;
        };
        let Some(claim) = mini_prog.claims.first() else {
            continue;
        };
        if claim.subject.as_deref() != Some(subject_id) {
            continue;
        }
        // Fail-closed: NEVER upgrade sorry or hole claims!
        if claim.modality == Modality::Sorry
            || claim.verdict == ClaimVerdict::Sorry
            || claim.verdict == ClaimVerdict::Hole
        {
            skipped_sorry_claims.push(claim.id.clone());
            continue;
        }
        // Only patch supporting claims already declaring `outcome=green`.
        if claim.outcome != Some(Outcome::Green) || !claim.verdict.is_supporting() {
            continue;
        }

        let orig_body = &raw_px[sp.lbrace + 1..sp.rbrace];
        let mut patched_body = upsert_claim_field(orig_body, "obs_hash", green_hash);
        if let Some(rh) = red_hash {
            if !rh.trim().is_empty() {
                patched_body = upsert_claim_field(&patched_body, "seen_red", rh);
            }
        }
        if let Some(rv) = rev {
            if !rv.trim().is_empty() {
                patched_body = upsert_claim_field(&patched_body, "rev", rv);
            }
        }

        replacements.push((sp.lbrace + 1, sp.rbrace, patched_body));
        updates.push(SyncClaimUpdate {
            claim_id: claim.id.clone(),
            relation_id: claim.relation.clone(),
            old_obs_hash: claim.obs_hash.clone(),
            new_obs_hash: green_hash.to_string(),
            old_seen_red: claim.seen_red.clone(),
            new_seen_red: red_hash.map(|s| s.to_string()),
            old_rev: claim.rev.clone(),
            new_rev: rev.map(|s| s.to_string()),
        });
    }

    if replacements.is_empty() {
        return Ok(SyncPatchResult {
            patched_source: raw_px.to_string(),
            updates,
            skipped_sorry_claims,
        });
    }

    // Apply replacements in ascending byte order.
    let mut patched = String::with_capacity(raw_px.len() + 128);
    let mut cursor = 0usize;
    for (start, end, body) in replacements {
        patched.push_str(&raw_px[cursor..start]);
        patched.push_str(&body);
        cursor = end;
    }
    patched.push_str(&raw_px[cursor..]);

    Ok(SyncPatchResult {
        patched_source: patched,
        updates,
        skipped_sorry_claims,
    })
}

/// Cryptographic read-back guard (`E_SYNC_CLAIMS_PIN_DRIFT`): guarantees that syncing claim
/// observation hashes caused ZERO 1-bit drift in any pinned specification entity.
pub fn verify_sync_pin_invariance(old_prog: &Program, new_prog: &Program) -> Result<(), String> {
    let old_pins = compute_spec_pins_pure(old_prog);
    let new_pins = compute_spec_pins_pure(new_prog);
    if old_pins == new_pins {
        return Ok(());
    }
    let mut diffs = Vec::new();
    for (k, ov) in &old_pins {
        match new_pins.get(k) {
            None => diffs.push(format!("deleted pin '{k}'")),
            Some(nv) if nv != ov => diffs.push(format!("modified pin '{k}'")),
            _ => {}
        }
    }
    for k in new_pins.keys() {
        if !old_pins.contains_key(k) {
            diffs.push(format!("added pin '{k}'"));
        }
    }
    Err(format!(
        "E_SYNC_CLAIMS_PIN_DRIFT: --sync-claims aborted because pinned specification changed ({})",
        diffs.join(", ")
    ))
}
