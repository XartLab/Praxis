//! Pure zero-I/O, zero-recursion TCB security guards shared by `praxis-kernel`, `praxis-core`,
//! and `praxis-tools`:
//! - Unicode deception & homoglyph detection (`E_CONTRACT_DECEPTION_UNICODE`)
//! - Vacuous / error-swallowing shell command detection (`E_CONTRACT_VACUOUS_RUN`)
//! - Iterative glob/prefix rule path matching for `forbids` / `scope`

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


pub fn normalize_rel_path(p: &str) -> String {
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

