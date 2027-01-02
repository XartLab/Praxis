//! Pure zero-I/O, zero-recursion unified PR review synthesizer (`praxis review`).
//!
//! Combines into a single human-scannable review sheet (text / JSON / standalone offline HTML):
//! - Changed repository files (`git diff --name-only <base>..HEAD`)
//! - Semantic contract diff (`diff_programs`)
//! - Fine-grained anchored symbol compatibility (`SignatureCompat`: `Compatible`/`Review`/`Breaking`)
//! - Architecture & scope coverage audit (`VetReport`)
//! - Live verification summary (`PraxisReport`: 4-state `HonestTier`, hard violations, open asks)
//! - Active audited `change` windows
//! - Touched `rejected_alternatives` from affected relations & human decisions

use crate::anchor::{AnchorDiffEntry, SignatureCompat};
use crate::diff::DiffReport;
use praxis_kernel::ir::{escape_str, ChangeWindow, Program};
use praxis_kernel::praxis::{HonestTier, PraxisReport};
use crate::vet::VetReport;
use std::collections::{BTreeMap, BTreeSet};

/// Overall human PR review verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewVerdict {
    /// No breaking changes, no hard violations, no forbid violations, no open human asks.
    ApproveReady,
    /// Structurally valid, but requires explicit human sign-off (open asks, `Review` anchor edits, or weakening).
    NeedsHumanDecision,
    /// Hard violations, confirmed relation breakdowns, or architecture `forbids` violations detected.
    ChangesRequested,
    /// Breaking contract/signature change outside any approved `change` window or tamper detected.
    BlockedBreaking,
}

impl ReviewVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApproveReady => "APPROVE_READY",
            Self::NeedsHumanDecision => "NEEDS_HUMAN_DECISION",
            Self::ChangesRequested => "CHANGES_REQUESTED",
            Self::BlockedBreaking => "BLOCKED_BREAKING",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::ApproveReady => "可放行（无破坏性契约变更、无违背项）",
            Self::NeedsHumanDecision => "需人工确认（存在待拍板项或签名/实现复核）",
            Self::ChangesRequested => "建议打回修改（存在硬性违背、破损或越界依赖）",
            Self::BlockedBreaking => "阻断合入（检测到破坏性契约或符号签名变更）",
        }
    }
}

/// A historical rejected alternative touched by the files modified in this PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchedRejectedAlternative {
    pub source_kind: &'static str,
    pub entity_id: String,
    pub relation_id: String,
    pub alternatives: Vec<String>,
}

/// Complete unified PR review report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrReviewReport {
    pub base_rev: String,
    pub spec_path: String,
    pub verdict: ReviewVerdict,
    pub changed_files: Vec<String>,
    pub semantic_diff: DiffReport,
    pub anchor_diffs: Vec<AnchorDiffEntry>,
    pub vet_coverage_pct: Option<usize>,
    pub vet_blindspot_count: usize,
    pub vet_forbid_violations: usize,
    pub verified_held: usize,
    pub bounded_or_attention: usize,
    pub confirmed_violation: usize,
    pub unverified_or_blocked: usize,
    pub hard_violation_count: usize,
    pub open_asks_count: usize,
    pub active_changes: Vec<ChangeWindow>,
    pub touched_rejected_alternatives: Vec<TouchedRejectedAlternative>,
    pub summary_lines: Vec<String>,
}

/// Build a unified `PrReviewReport` purely from in-memory verified data.
#[allow(clippy::too_many_arguments)]
pub fn build_pr_review(
    base_rev: &str,
    spec_path: &str,
    changed_files: &[String],
    prog: &Program,
    report: &PraxisReport,
    semantic_diff: DiffReport,
    anchor_diffs: Vec<AnchorDiffEntry>,
    vet: Option<&VetReport>,
    scope_files_by_subject: &BTreeMap<String, BTreeSet<String>>,
) -> PrReviewReport {
    let changed_set: BTreeSet<String> = changed_files
        .iter()
        .map(|s| s.trim().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .collect();

    let mut verified_held = 0usize;
    let mut bounded_or_attention = 0usize;
    let mut confirmed_violation = 0usize;
    let mut unverified_or_blocked = 0usize;
    for r in &report.relations {
        match r.honest_tier {
            HonestTier::VerifiedHeld => verified_held += 1,
            HonestTier::BoundedOrAttention => bounded_or_attention += 1,
            HonestTier::ConfirmedViolation => confirmed_violation += 1,
            HonestTier::UnverifiedOrBlocked => unverified_or_blocked += 1,
        }
    }

    // Determine which subjects/relations are touched by `changed_files`.
    let mut touched_subjects: BTreeSet<&str> = BTreeSet::new();
    for s in &prog.subjects {
        let scope_hits = scope_files_by_subject
            .get(&s.id)
            .map(|files| files.iter().any(|f| changed_set.contains(f)))
            .unwrap_or(false);
        let anchor_hits = s.anchors.iter().any(|a| {
            a.split_once("::")
                .map(|(p, _)| changed_set.contains(&p.trim().replace('\\', "/")))
                .unwrap_or(false)
        });
        if scope_hits || anchor_hits {
            touched_subjects.insert(s.id.as_str());
        }
    }
    let mut touched_relations: BTreeSet<&str> = BTreeSet::new();
    for c in &prog.claims {
        if let Some(sid) = &c.subject {
            if touched_subjects.contains(sid.as_str()) {
                touched_relations.insert(c.relation.as_str());
            }
        }
    }
    for e in &semantic_diff.entries {
        if e.entity_kind == "relation"
            && e.kind != crate::diff::SemanticChangeKind::Equivalent
            && e.kind != crate::diff::SemanticChangeKind::SampledEquivalent
        {
            touched_relations.insert(e.id.as_str());
        }
    }

    // Collect touched `rejected_alternatives` from both relations and decisions.
    let mut touched_rejected = Vec::new();
    let include_all = changed_set.is_empty();
    for r in &prog.relations {
        if !r.rejected_alternatives.is_empty()
            && (include_all || touched_relations.contains(r.id.as_str()))
        {
            touched_rejected.push(TouchedRejectedAlternative {
                source_kind: "relation",
                entity_id: r.id.clone(),
                relation_id: r.id.clone(),
                alternatives: r.rejected_alternatives.clone(),
            });
        }
    }
    let ask_to_rel: BTreeMap<&str, &str> = prog
        .asks
        .iter()
        .filter_map(|a| a.relation.as_deref().map(|r| (a.id.as_str(), r)))
        .collect();
    for d in &prog.decisions {
        if d.rejected_alternatives.is_empty() {
            continue;
        }
        let rel_id = ask_to_rel.get(d.ask_id.as_str()).copied().unwrap_or("");
        if include_all || rel_id.is_empty() || touched_relations.contains(rel_id) {
            touched_rejected.push(TouchedRejectedAlternative {
                source_kind: "decide",
                entity_id: d.id.clone(),
                relation_id: rel_id.to_string(),
                alternatives: d.rejected_alternatives.clone(),
            });
        }
    }

    let vet_coverage_pct = vet.map(|v| v.scope_coverage_pct);
    let vet_blindspot_count = vet
        .map(|v| v.uncovered_files.len() + v.unscoped_imports.len())
        .unwrap_or(0);
    let vet_forbid_violations = vet.map(|v| v.forbid_violations.len()).unwrap_or(0);
    let hard_violation_count = report.hard_violations.len();
    let open_asks_count = report.open_asks().len();

    let has_breaking_anchor = anchor_diffs
        .iter()
        .any(|a| a.compat == SignatureCompat::Breaking);
    let has_review_anchor = anchor_diffs
        .iter()
        .any(|a| a.compat == SignatureCompat::Review);

    // Check if every breaking relation change is covered by an explicit `change` window.
    let allowed_by_change: BTreeSet<&str> = prog
        .changes
        .iter()
        .flat_map(|ch| ch.allows.iter().map(|a| a.as_str()))
        .collect();
    let has_unapproved_breaking_semantic = semantic_diff.entries.iter().any(|e| {
        e.kind.is_breaking() && !allowed_by_change.contains(e.id.as_str())
    });

    let verdict = if has_breaking_anchor || has_unapproved_breaking_semantic {
        ReviewVerdict::BlockedBreaking
    } else if hard_violation_count > 0 || confirmed_violation > 0 || vet_forbid_violations > 0 {
        ReviewVerdict::ChangesRequested
    } else if open_asks_count > 0
        || semantic_diff.has_weakening
        || has_review_anchor
        || !prog.changes.is_empty()
    {
        ReviewVerdict::NeedsHumanDecision
    } else {
        ReviewVerdict::ApproveReady
    };

    let mut summary_lines = Vec::new();
    summary_lines.push(format!(
        "Verdict: {} — {}",
        verdict.as_str(),
        verdict.label_zh()
    ));
    summary_lines.push(format!(
        "Changed files vs {}: {} | Active change windows: {}",
        base_rev,
        changed_set.len(),
        prog.changes.len()
    ));
    summary_lines.push(format!(
        "Relations: verified_held={}, bounded_or_attention={}, confirmed_violation={}, unverified_or_blocked={}",
        verified_held, bounded_or_attention, confirmed_violation, unverified_or_blocked
    ));
    let breaking_anchors = anchor_diffs
        .iter()
        .filter(|a| a.compat == SignatureCompat::Breaking)
        .count();
    let review_anchors = anchor_diffs
        .iter()
        .filter(|a| a.compat == SignatureCompat::Review)
        .count();
    summary_lines.push(format!(
        "Anchored symbols: total={}, Breaking={}, Review={}, Compatible={}",
        anchor_diffs.len(),
        breaking_anchors,
        review_anchors,
        anchor_diffs
            .len()
            .saturating_sub(breaking_anchors + review_anchors)
    ));
    if let Some(cov) = vet_coverage_pct {
        summary_lines.push(format!(
            "Architecture vet: scope_coverage={}%, blindspots={}, forbid_violations={}",
            cov, vet_blindspot_count, vet_forbid_violations
        ));
    }

    PrReviewReport {
        base_rev: base_rev.to_string(),
        spec_path: spec_path.to_string(),
        verdict,
        changed_files: changed_set.into_iter().collect(),
        semantic_diff,
        anchor_diffs,
        vet_coverage_pct,
        vet_blindspot_count,
        vet_forbid_violations,
        verified_held,
        bounded_or_attention,
        confirmed_violation,
        unverified_or_blocked,
        hard_violation_count,
        open_asks_count,
        active_changes: prog.changes.clone(),
        touched_rejected_alternatives: touched_rejected,
        summary_lines,
    }
}

/// Render human-readable single-screen PR review sheet in plain text.
pub fn render_pr_review_text(rep: &PrReviewReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== PRAXIS PR REVIEW SHEET (base={} | spec={}) ===\n",
        rep.base_rev, rep.spec_path
    ));
    for line in &rep.summary_lines {
        out.push_str(&format!("  {line}\n"));
    }

    if !rep.changed_files.is_empty() {
        out.push_str("\nChanged Files:\n");
        for f in &rep.changed_files {
            out.push_str(&format!("  - {f}\n"));
        }
    }

    let non_equiv: Vec<_> = rep
        .semantic_diff
        .entries
        .iter()
        .filter(|e| {
            e.kind != crate::diff::SemanticChangeKind::Equivalent
                && e.kind != crate::diff::SemanticChangeKind::SampledEquivalent
        })
        .collect();
    out.push_str(&format!("\nSemantic Contract Diff ({} non-equivalent):\n", non_equiv.len()));
    if non_equiv.is_empty() {
        out.push_str("  (all contract entities semantically equivalent)\n");
    } else {
        for e in non_equiv {
            out.push_str(&format!(
                "  - [{}] {} `{}`: {}\n",
                e.kind.as_str(),
                e.entity_kind,
                e.id,
                e.reason
            ));
        }
    }

    if !rep.anchor_diffs.is_empty() {
        out.push_str("\nAnchored Symbol Compatibility (SignatureCompat):\n");
        for a in &rep.anchor_diffs {
            out.push_str(&format!(
                "  - [{}] {} (subject={}): {}\n",
                a.compat.as_str(),
                a.anchor,
                a.subject_id,
                a.reason
            ));
        }
    }

    if !rep.active_changes.is_empty() {
        out.push_str("\nActive Audited Change Windows:\n");
        for ch in &rep.active_changes {
            out.push_str(&format!(
                "  - {} (expires={}, by={}): allows=[{}] — {}\n",
                ch.id,
                ch.expires,
                ch.by.as_deref().unwrap_or("unspecified"),
                ch.allows.join(", "),
                ch.reason
            ));
        }
    }

    if !rep.touched_rejected_alternatives.is_empty() {
        out.push_str("\nHistorical Rejected Alternatives (Do Not Re-Introduce):\n");
        for tr in &rep.touched_rejected_alternatives {
            out.push_str(&format!(
                "  - {} `{}` (relation={}): {}\n",
                tr.source_kind,
                tr.entity_id,
                if tr.relation_id.is_empty() {
                    "-"
                } else {
                    &tr.relation_id
                },
                tr.alternatives.join(" | ")
            ));
        }
    }

    out
}

/// Render deterministic JSON PR review sheet.
pub fn render_pr_review_json(rep: &PrReviewReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!(
        "  \"base_rev\": \"{}\",\n  \"spec_path\": \"{}\",\n  \"verdict\": \"{}\",\n",
        escape_str(&rep.base_rev),
        escape_str(&rep.spec_path),
        rep.verdict.as_str()
    ));
    let cf: Vec<String> = rep
        .changed_files
        .iter()
        .map(|f| format!("\"{}\"", escape_str(f)))
        .collect();
    out.push_str(&format!("  \"changed_files\": [{}],\n", cf.join(", ")));
    out.push_str(&format!(
        "  \"counts\": {{\"verified_held\": {}, \"bounded_or_attention\": {}, \"confirmed_violation\": {}, \"unverified_or_blocked\": {}, \"hard_violations\": {}, \"open_asks\": {}, \"vet_blindspots\": {}, \"vet_forbid_violations\": {}}},\n",
        rep.verified_held,
        rep.bounded_or_attention,
        rep.confirmed_violation,
        rep.unverified_or_blocked,
        rep.hard_violation_count,
        rep.open_asks_count,
        rep.vet_blindspot_count,
        rep.vet_forbid_violations
    ));
    out.push_str("  \"anchor_diffs\": [\n");
    for (i, a) in rep.anchor_diffs.iter().enumerate() {
        let comma = if i + 1 < rep.anchor_diffs.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"subject_id\": \"{}\", \"anchor\": \"{}\", \"compat\": \"{}\", \"reason\": \"{}\"}}{}\n",
            escape_str(&a.subject_id),
            escape_str(&a.anchor),
            a.compat.as_str(),
            escape_str(&a.reason),
            comma
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"active_changes\": [\n");
    for (i, ch) in rep.active_changes.iter().enumerate() {
        let comma = if i + 1 < rep.active_changes.len() { "," } else { "" };
        let allows: Vec<String> = ch
            .allows
            .iter()
            .map(|x| format!("\"{}\"", escape_str(x)))
            .collect();
        out.push_str(&format!(
            "    {{\"id\": \"{}\", \"reason\": \"{}\", \"allows\": [{}], \"expires\": \"{}\", \"by\": \"{}\"}}{}\n",
            escape_str(&ch.id),
            escape_str(&ch.reason),
            allows.join(", "),
            escape_str(&ch.expires),
            escape_str(ch.by.as_deref().unwrap_or("")),
            comma
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"touched_rejected_alternatives\": [\n");
    for (i, tr) in rep.touched_rejected_alternatives.iter().enumerate() {
        let comma = if i + 1 < rep.touched_rejected_alternatives.len() {
            ","
        } else {
            ""
        };
        let alts: Vec<String> = tr
            .alternatives
            .iter()
            .map(|x| format!("\"{}\"", escape_str(x)))
            .collect();
        out.push_str(&format!(
            "    {{\"source_kind\": \"{}\", \"entity_id\": \"{}\", \"relation_id\": \"{}\", \"alternatives\": [{}]}}{}\n",
            tr.source_kind,
            escape_str(&tr.entity_id),
            escape_str(&tr.relation_id),
            alts.join(", "),
            comma
        ));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn html_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render standalone offline HTML PR review sheet (zero external CDN dependencies).
pub fn render_pr_review_html(rep: &PrReviewReport) -> String {
    let badge_cls = match rep.verdict {
        ReviewVerdict::ApproveReady => "ok",
        ReviewVerdict::NeedsHumanDecision => "warn",
        ReviewVerdict::ChangesRequested | ReviewVerdict::BlockedBreaking => "bad",
    };

    let mut out = String::new();
    out.push_str("<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(&format!(
        "<title>Praxis PR Review — {}</title>\n",
        html_esc(&rep.spec_path)
    ));
    out.push_str(
        "<style>\
        :root{--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#475569;--bd:#e2e8f0;--ok:#15803d;--ok-bg:#dcfce7;--warn:#a16207;--warn-bg:#fef9c3;--bad:#b91c1c;--bad-bg:#fee2e2;--accent:#4f46e5;}\
        @media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;--fg:#f1f5f9;--muted:#94a3b8;--bd:#334155;--ok:#4ade80;--ok-bg:#14532d;--warn:#facc15;--warn-bg:#422006;--bad:#f87171;--bad-bg:#450a0a;--accent:#818cf8;}}\
        body{margin:0;padding:24px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--fg);line-height:1.55;}\
        .wrap{max-width:1080px;margin:0 auto;}\
        .card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:18px 20px;margin-bottom:16px;}\
        h1{margin:0 0 8px 0;font-size:22px;}h2{margin:0 0 10px 0;font-size:16px;color:var(--accent);}\
        .badge{display:inline-block;padding:4px 10px;border-radius:999px;font-weight:600;font-size:13px;}\
        .badge.ok{background:var(--ok-bg);color:var(--ok);}.badge.warn{background:var(--warn-bg);color:var(--warn);}.badge.bad{background:var(--bad-bg);color:var(--bad);}\
        .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:12px;}\
        .kpi{border:1px solid var(--bd);border-radius:8px;padding:10px 12px;}.kpi .num{font-size:22px;font-weight:700;}.kpi .lbl{font-size:12px;color:var(--muted);}\
        table{width:100%;border-collapse:collapse;font-size:13px;}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--bd);vertical-align:top;}\
        th{color:var(--muted);font-weight:600;}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;}\
        .muted{color:var(--muted);font-size:13px;}\
        </style>\n</head>\n<body>\n<div class=\"wrap\">\n",
    );

    out.push_str("<div class=\"card\">\n");
    out.push_str(&format!(
        "<h1>Praxis PR Review Sheet</h1>\n<div class=\"muted\">Spec: <code>{}</code> &nbsp;|&nbsp; Base: <code>{}</code></div>\n",
        html_esc(&rep.spec_path),
        html_esc(&rep.base_rev)
    ));
    out.push_str(&format!(
        "<p style=\"margin-top:10px\"><span class=\"badge {badge_cls}\">{} — {}</span></p>\n",
        rep.verdict.as_str(),
        html_esc(rep.verdict.label_zh())
    ));
    out.push_str("<div class=\"grid\">\n");
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}</div><div class=\"lbl\">Verified Held</div></div>", rep.verified_held));
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}</div><div class=\"lbl\">Bounded / Attention</div></div>", rep.bounded_or_attention));
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}</div><div class=\"lbl\">Violations / Hard Errs</div></div>", rep.confirmed_violation + rep.hard_violation_count));
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}</div><div class=\"lbl\">Open Human Asks</div></div>", rep.open_asks_count));
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}%</div><div class=\"lbl\">Scope Coverage</div></div>", rep.vet_coverage_pct.unwrap_or(0)));
    out.push_str(&format!("<div class=\"kpi\"><div class=\"num\">{}</div><div class=\"lbl\">Changed Files</div></div>", rep.changed_files.len()));
    out.push_str("</div>\n</div>\n");

    // Anchored symbols table
    out.push_str("<div class=\"card\">\n<h2>Anchored Symbol Compatibility (SignatureCompat)</h2>\n");
    if rep.anchor_diffs.is_empty() {
        out.push_str("<p class=\"muted\">No anchored symbols declared in this contract.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Compat</th><th>Subject</th><th>Anchor</th><th>Reason</th></tr></thead><tbody>\n");
        for a in &rep.anchor_diffs {
            let cls = match a.compat {
                SignatureCompat::Compatible => "ok",
                SignatureCompat::Review => "warn",
                SignatureCompat::Breaking => "bad",
            };
            out.push_str(&format!(
                "<tr><td><span class=\"badge {cls}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
                a.compat.as_str(),
                html_esc(&a.subject_id),
                html_esc(&a.anchor),
                html_esc(&a.reason)
            ));
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</div>\n");

    // Semantic diff table
    let non_equiv: Vec<_> = rep
        .semantic_diff
        .entries
        .iter()
        .filter(|e| {
            e.kind != crate::diff::SemanticChangeKind::Equivalent
                && e.kind != crate::diff::SemanticChangeKind::SampledEquivalent
        })
        .collect();
    out.push_str("<div class=\"card\">\n<h2>Semantic Contract Diff</h2>\n");
    if non_equiv.is_empty() {
        out.push_str("<p class=\"muted\">All contract entities are semantically equivalent to base.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Change</th><th>Entity</th><th>ID</th><th>Reason</th></tr></thead><tbody>\n");
        for e in non_equiv {
            let cls = if e.kind.is_breaking() {
                "bad"
            } else if e.kind.is_weakening() {
                "warn"
            } else {
                "ok"
            };
            out.push_str(&format!(
                "<tr><td><span class=\"badge {cls}\">{}</span></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                e.kind.as_str(),
                html_esc(e.entity_kind),
                html_esc(&e.id),
                html_esc(&e.reason)
            ));
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</div>\n");

    // Active change windows
    if !rep.active_changes.is_empty() {
        out.push_str("<div class=\"card\">\n<h2>Active Audited Change Windows</h2>\n");
        out.push_str("<table><thead><tr><th>ID</th><th>Allows</th><th>Expires</th><th>By</th><th>Reason</th></tr></thead><tbody>\n");
        for ch in &rep.active_changes {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
                html_esc(&ch.id),
                html_esc(&ch.allows.join(", ")),
                html_esc(&ch.expires),
                html_esc(ch.by.as_deref().unwrap_or("-")),
                html_esc(&ch.reason)
            ));
        }
        out.push_str("</tbody></table>\n</div>\n");
    }

    // Touched rejected alternatives
    if !rep.touched_rejected_alternatives.is_empty() {
        out.push_str("<div class=\"card\">\n<h2>Historical Rejected Alternatives (Do Not Re-Introduce)</h2>\n");
        out.push_str("<table><thead><tr><th>Source</th><th>Entity</th><th>Relation</th><th>Rejected Alternatives</th></tr></thead><tbody>\n");
        for tr in &rep.touched_rejected_alternatives {
            out.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
                html_esc(tr.source_kind),
                html_esc(&tr.entity_id),
                html_esc(&tr.relation_id),
                html_esc(&tr.alternatives.join(" · "))
            ));
        }
        out.push_str("</tbody></table>\n</div>\n");
    }

    // Changed files list
    out.push_str("<div class=\"card\">\n<h2>Changed Files</h2>\n");
    if rep.changed_files.is_empty() {
        out.push_str("<p class=\"muted\">No changed files reported relative to base.</p>\n");
    } else {
        out.push_str("<ul>\n");
        for f in &rep.changed_files {
            out.push_str(&format!("<li><code>{}</code></li>\n", html_esc(f)));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");

    out.push_str("</div>\n</body>\n</html>\n");
    out
}
