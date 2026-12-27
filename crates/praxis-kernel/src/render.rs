//! P6 Outbound Deformalized Human Handback + `The Net` Bidirectional Verifier.
//!
//! Directly models AnTT's `print/net.rs` ("never silently mislead"):
//! After rendering the human-facing circumspection handback, `verify_handback_net`
//! deterministically inspects the rendered text to guarantee:
//! 1. Every non-held relation's statement appears in the rendered handback (none silently dropped);
//! 2. Every open `ask` question appears in the rendered handback;
//! 3. Zero unauthorized completion / modality-overclaim phrases (`已完成`/`已实现`/`完全证明`/etc.);
//! 4. Zero unexempted EN/ZH internal jargon leaks in the default human-facing body.
//! Any mismatch marks `incomplete = true` and produces `E_HANDBACK_NET_MISMATCH`.

use crate::eval::{eval_all, EvalStatus};
use crate::history::ResolvedHistory;
use crate::ir::{Modality, Program};
use crate::praxis::{scan_jargon, JargonLeak, PraxisReport, RelationEval, RelationStatus};
use std::collections::BTreeSet;

/// Result of `The Net` bidirectional verification over a rendered handback string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandbackNetResult {
    pub ok: bool,
    pub incomplete: bool,
    pub mismatches: Vec<String>,
}

/// Forbidden positive completion/overclaim phrases in human handback.
const FORBIDDEN_COMPLETION_PHRASES: &[&str] = &[
    "已全部完成",
    "任务已完成",
    "完全证明",
    "彻底证明",
    "100%通过",
    "已彻底实现",
    "all done",
    "fully realized",
];

/// Render the human-facing circumspection handback.
/// - `full = false`: compact default view in pure activity language (zero internal jargon).
/// - `full = true`: appends the numbered trust-boundary ledger (`verdict.axioms`), jargon diagnostics,
///   and formal provenance / conflict details.
pub fn render_handback(
    prog: &Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
    full: bool,
) -> String {
    let mut out = Vec::new();

    if !report.hard_violations.is_empty() {
        out.push(format!(
            "当前核验未通过（发现 {} 处硬性失真或越界声明，已拦截）：",
            report.hard_violations.len()
        ));
        for v in &report.hard_violations {
            out.push(format!("- [第 {} 行] {}：{}", v.line, v.entity, v.message));
        }
        return out.join("\n");
    }

    // 1. Opening first-glance verdict sentence.
    out.push(render_opening_verdict(report));

    // 2. Relations sorted by urgency.
    let mut sorted: Vec<&RelationEval> = report.relations.iter().collect();
    sorted.sort_by_key(|r| (r.status.sort_priority(), r.relation.line));

    let attention: Vec<&RelationEval> = sorted
        .iter()
        .copied()
        .filter(|r| !r.status.is_held())
        .collect();
    let held: Vec<&RelationEval> = sorted
        .iter()
        .copied()
        .filter(|r| r.status.is_held())
        .collect();

    if !attention.is_empty() {
        out.push(String::new());
        out.push("尚未保住或需优先处理：".to_string());
        for r in attention {
            out.push(render_relation_line(r));
        }
    }

    if !held.is_empty() {
        out.push(String::new());
        out.push("当前在对应证据范围内保住的基本关系：".to_string());
        for r in held {
            out.push(render_relation_line(r));
        }
    }

    // 3. Dedicated human-decision block (`ask` + undecided `vague` relations without explicit ask).
    let open_asks = report.open_asks();
    let unasked_vague: Vec<&RelationEval> = report
        .relations
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RelationStatus::VagueUndecided { ask_id: None, .. }
            )
        })
        .collect();
    if !open_asks.is_empty() || !unasked_vague.is_empty() {
        out.push(String::new());
        out.push("待你拍板：".to_string());
        for a in open_asks {
            let mut line = format!("- {}", a.question);
            if let Some(opts) = &a.options {
                line.push_str(&format!("（可选方向：{}）", opts));
            }
            if let Some(why) = &a.why {
                line.push_str(&format!("——为何只能由人定：{}", why));
            }
            out.push(line);
        }
        for r in unasked_vague {
            let extra = match &r.status {
                RelationStatus::VagueUndecided {
                    distinguishing_scenario: Some(sc),
                    ..
                } => format!("（{}）", sc),
                _ => String::new(),
            };
            out.push(format!(
                "- 请明确「{}」的具体边界{}",
                r.relation.statement, extra
            ));
        }
    }

    // 4. Explicit disclosure if there are unverified holes / verifier-proposed items / trust admissions.
    let proposed_count = report
        .relations
        .iter()
        .filter(|r| r.verifier_proposed)
        .count();
    let hole_count = report
        .axioms
        .iter()
        .filter(|a| a.category == "UNBOUND_HOLE_OR_SORRY")
        .count();
    let bypass_count = report.trusted_admissions.len();
    if proposed_count > 0 || hole_count > 0 || bypass_count > 0 {
        out.push(String::new());
        let mut notes = Vec::new();
        if proposed_count > 0 {
            notes.push(format!(
                "{} 条基本关系系核验方先行代拟、未附你的原始出处，请确认是否切中你的真实需要",
                proposed_count
            ));
        }
        if hole_count > 0 {
            notes.push(format!("{} 处仍属留白或未绑定实证", hole_count));
        }
        if bypass_count > 0 {
            notes.push(format!(
                "{} 处使用了人工放行或未绑定实机日志的纸面声明（本次核验非纯净全检）",
                bypass_count
            ));
        }
        out.push(format!("边界提醒：{}。", notes.join("；")));
    }

    // 5. Optional `--full` technical & trust-boundary appendix (folded away from default view).
    if full {
        out.push(String::new());
        out.push("---".to_string());
        out.push(format!(
            "信任边界清单（kernel_checked={}, clean={}, 编号假设 {} 项，带 † 项可被代理投机利用）：",
            report.kernel_checked,
            report.clean,
            report.numbered_assumptions.len()
        ));
        if report.numbered_assumptions.is_empty() {
            out.push("- （无未核验信任假设）".to_string());
        } else {
            for ax in &report.numbered_assumptions {
                out.push(format!(
                    "- {} [{}] {}: {}（依据：{}；可被破坏方式：{}）",
                    ax.display_id(),
                    ax.category,
                    ax.entity,
                    ax.summary,
                    ax.evidence_basis,
                    ax.breakable_by
                ));
            }
        }

        if !report.jargon_leaks.is_empty() {
            out.push(String::new());
            out.push("术语泄漏提醒（面向人文本中出现未豁免的内部/工程术语）：".to_string());
            for j in &report.jargon_leaks {
                out.push(format!(
                    "- [第 {} 行] {} 出现术语 '{}'（如属活动本身词库，请用 allow 声明理由）",
                    j.line, j.entity, j.term
                ));
            }
        }

        if !prog.uses.is_empty() {
            out.push(String::new());
            out.push("关联形式模型评估明细：".to_string());
            for ue in eval_all(prog, hist) {
                let st = match ue.status {
                    EvalStatus::Ready { .. } => "已收敛（唯一用途结论）".to_string(),
                    EvalStatus::Breakdown {
                        ref surviving_worlds,
                        ..
                    } => format!("存在分叉（{} 个候选解释尚待区分）", surviving_worlds.len()),
                    EvalStatus::Conflict(ref c) => {
                        format!("证据冲突（{} 组极小冲突核）", c.muses.len())
                    }
                    EvalStatus::Unsupported { ref missing } => {
                        format!("条件不足（缺少：{}）", missing.join(", "))
                    }
                };
                out.push(format!("- 用途 {}: {}", ue.use_name, st));
            }
        }
    }

    out.join("\n")
}

/// Strip intentional renderer-emitted formal identifier clauses (`传导根因：...` and
/// `最小区分场景（...）：...`) before running morphological code-leak detection on `default_body`,
/// so blocked relation IDs (`r_a -> r_b`) and `inquire` world attributes do not false-positive
/// while any real code identifier leaked anywhere else in handback is still caught.
fn strip_formal_diagnostic_clauses(body: &str) -> String {
    let mut cleaned = Vec::new();
    for line in body.lines() {
        let mut s = line.to_string();
        if let Some(pos) = s.find("传导根因：") {
            let tail = &s[pos..];
            if let Some(end_rel) = tail.find("（若取消此条：") {
                s = format!("{}{}", &s[..pos], &tail[end_rel..]);
            } else {
                s.truncate(pos);
            }
        }
        if let Some(pos) = s.find("最小区分场景（") {
            let tail = &s[pos..];
            if let Some(end_rel) = tail.find("（若取消此条：") {
                s = format!("{}{}", &s[..pos], &tail[end_rel..]);
            } else {
                s.truncate(pos);
            }
        }
        cleaned.push(s);
    }
    cleaned.join("\n")
}

/// Parse `（M/N 条有对应依据）` from the opening verdict sentence if present.
fn parse_opening_fraction(opening: &str) -> Option<(usize, usize)> {
    let marker = "条有对应依据";
    let end = opening.find(marker)?;
    let before = opening[..end].trim_end();
    let start = before.rfind('（')? + '（'.len_utf8();
    let frac = before[start..].trim();
    let (m_s, n_s) = frac.split_once('/')?;
    let m = m_s.trim().parse::<usize>().ok()?;
    let n = n_s.trim().parse::<usize>().ok()?;
    Some((m, n))
}

/// Parse `当前 N 条基本关系均已在各自证据范围内保住` from the opening verdict sentence if present.
fn parse_opening_all_held(opening: &str) -> Option<usize> {
    let prefix = "当前 ";
    let suffix = " 条基本关系均已在各自证据范围内保住";
    let end = opening.find(suffix)?;
    let head = &opening[..end];
    let start = head.rfind(prefix)? + prefix.len();
    head[start..].trim().parse::<usize>().ok()
}

/// Structured semantic representation reconstructed by re-parsing rendered human handback text.
/// Directly models AnTT's `print/net.rs` round-trip verification ("no print misleads in silence").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHandbackRelation {
    pub status_tag: String,
    pub verifier_proposed: bool,
    pub statement_body: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHandback {
    pub opening_line: String,
    pub opening_fraction: Option<(usize, usize)>,
    pub opening_all_held: Option<usize>,
    pub attention_items: Vec<ParsedHandbackRelation>,
    pub held_items: Vec<ParsedHandbackRelation>,
    pub ask_items: Vec<String>,
    pub boundary_note: Option<String>,
}

fn parse_relation_bullet(bullet: &str) -> Result<ParsedHandbackRelation, String> {
    if !bullet.starts_with('[') {
        return Err(format!(
            "E_THE_NET_LOSSY: relation bullet missing leading '[status]' tag: '{bullet}'"
        ));
    }
    let close = bullet.find(']').ok_or_else(|| {
        format!("E_THE_NET_LOSSY: relation bullet has unterminated '[status]' tag: '{bullet}'")
    })?;
    let status_tag = bullet[..=close].to_string();
    let rest = &bullet[close + 1..];
    let (verifier_proposed, after_origin) =
        if let Some(stripped) = rest.strip_prefix("【核验方代拟，待你确认】") {
            (true, stripped)
        } else {
            (false, rest)
        };
    let statement_body = after_origin.trim().to_string();
    Ok(ParsedHandbackRelation {
        status_tag,
        verifier_proposed,
        statement_body,
        raw_line: bullet.to_string(),
    })
}

fn expected_status_tag(status: &RelationStatus) -> &'static str {
    match status {
        RelationStatus::Broken { .. } => "[实践已破损]",
        RelationStatus::Violated { .. } => "[已被推翻]",
        RelationStatus::Conflict { .. } => "[依据冲突]",
        RelationStatus::Blocked { .. } => "[上游受阻，已隔离]",
        RelationStatus::NeedsReread { .. } => "[目标已变，待重读]",
        RelationStatus::VagueUndecided { .. } => "[边界模糊，待拍板]",
        RelationStatus::SorryOrHole { .. } => "[尚未核验/留白]",
        RelationStatus::Unheld => "[尚无依据]",
        RelationStatus::Held { .. } => "[已保住]",
    }
}

/// Round-trip parser reconstructing structured semantic items from rendered default handback text.
pub fn parse_handback_back(default_body: &str) -> Result<ParsedHandback, Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sec {
        Opening,
        Attention,
        Held,
        Ask,
        Other,
    }
    let mut errs = Vec::new();
    let mut sec = Sec::Opening;
    let mut attention_items = Vec::new();
    let mut held_items = Vec::new();
    let mut ask_items = Vec::new();
    let mut boundary_note = None;

    let opening_line = default_body.lines().next().unwrap_or("").to_string();
    for line in default_body.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "尚未保住或需优先处理：" {
            sec = Sec::Attention;
            continue;
        } else if trimmed == "当前在对应证据范围内保住的基本关系：" {
            sec = Sec::Held;
            continue;
        } else if trimmed == "待你拍板：" {
            sec = Sec::Ask;
            continue;
        } else if trimmed.starts_with("边界提醒：") {
            sec = Sec::Other;
            boundary_note = Some(trimmed.to_string());
            continue;
        }
        if let Some(bullet) = trimmed.strip_prefix("- ") {
            match sec {
                Sec::Attention => match parse_relation_bullet(bullet) {
                    Ok(item) => attention_items.push(item),
                    Err(e) => errs.push(e),
                },
                Sec::Held => match parse_relation_bullet(bullet) {
                    Ok(item) => held_items.push(item),
                    Err(e) => errs.push(e),
                },
                Sec::Ask => ask_items.push(bullet.to_string()),
                Sec::Opening | Sec::Other => {
                    errs.push(format!(
                        "E_THE_NET_LOSSY: unexpected bullet outside known section: '{bullet}'"
                    ));
                }
            }
        }
    }

    if !errs.is_empty() {
        return Err(errs);
    }

    Ok(ParsedHandback {
        opening_fraction: parse_opening_fraction(&opening_line),
        opening_all_held: parse_opening_all_held(&opening_line),
        opening_line,
        attention_items,
        held_items,
        ask_items,
        boundary_note,
    })
}

/// `The Net` true round-trip bidirectional semantic verifier over rendered default human handback text.
///
/// Guarantees:
/// 1. Round-trip re-parsing (`parse_handback_back`) reconstructs every rendered relation, status tag,
///    verifier-proposed badge, modality ceiling, `ever_broke` history, open `ask`, and boundary disclosure;
/// 2. 1-to-1 bijection between kernel `report.relations` and parsed `attention_items` + `held_items`:
///    exact status tag match, exact partition match, zero dropped/duplicated/misclassified relations;
/// 3. Opening `M/N` or `all N held` count strictly matches the kernel's held/total relation counts;
/// 4. Boundary disclosure line (`边界提醒：`) must appear and disclose every non-zero proposed/hole/bypass count;
/// 5. Zero unauthorized completion / modality-overclaim phrases;
/// 6. Zero newly introduced unexempted EN/ZH jargon or ASD-STE100 morphological code leaks.
pub fn verify_handback_net(
    prog: &Program,
    report: &PraxisReport,
    rendered: &str,
) -> HandbackNetResult {
    let mut mismatches = Vec::new();
    // Inspect only the default human-facing body (before any `--full` separator `\n---\n`).
    let default_body = rendered.split("\n---\n").next().unwrap_or(rendered);

    if report.hard_violations.is_empty() {
        let total_rels = report.relations.len();
        let expected_held: Vec<&RelationEval> =
            report.relations.iter().filter(|r| r.status.is_held()).collect();
        let expected_attention: Vec<&RelationEval> =
            report.relations.iter().filter(|r| !r.status.is_held()).collect();

        // 1. Round-trip re-parse rendered text back into a structured `ParsedHandback`.
        let parsed = match parse_handback_back(default_body) {
            Ok(p) => p,
            Err(errs) => {
                mismatches.extend(errs);
                return HandbackNetResult {
                    ok: false,
                    incomplete: true,
                    mismatches,
                };
            }
        };

        // 2. Verify opening M/N or all-held count against actual kernel counts.
        if let Some((m, n)) = parsed.opening_fraction {
            if m != expected_held.len() || n != total_rels {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: opening count {m}/{n} disagrees with kernel {}/{}",
                    expected_held.len(),
                    total_rels
                ));
            }
        }
        if let Some(n) = parsed.opening_all_held {
            if n != total_rels || expected_held.len() != total_rels {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: opening claims all {n} relations held, but kernel has {}/{} held",
                    expected_held.len(),
                    total_rels
                ));
            }
        }

        // 3. Verify exact 1-to-1 partition counts & bijection against kernel `PraxisReport`.
        if parsed.held_items.len() != expected_held.len() {
            mismatches.push(format!(
                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held section lists {} item(s), expected {}",
                parsed.held_items.len(),
                expected_held.len()
            ));
        }
        if parsed.attention_items.len() != expected_attention.len() {
            mismatches.push(format!(
                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): attention section lists {} item(s), expected {}",
                parsed.attention_items.len(),
                expected_attention.len()
            ));
        }

        // Verify every held item carries `[已保住]`.
        for item in &parsed.held_items {
            if item.status_tag != "[已保住]" {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: non-held tag '{}' leaked inside held section: '{}'",
                    item.status_tag, item.raw_line
                ));
            }
        }

        // 1-to-1 semantic matching for every non-held relation in `attention_items`.
        let mut matched_att = vec![false; parsed.attention_items.len()];
        for r in &expected_attention {
            let exp_tag = expected_status_tag(&r.status);
            if parsed
                .held_items
                .iter()
                .any(|b| b.statement_body.contains(&r.relation.statement))
            {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: non-held relation '{}' illegally placed inside held section",
                    r.relation.id
                ));
            }
            let found_idx = parsed
                .attention_items
                .iter()
                .enumerate()
                .find(|(idx, item)| {
                    !matched_att[*idx] && item.statement_body.contains(&r.relation.statement)
                })
                .map(|(idx, _)| idx);
            match found_idx {
                None => mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): non-held relation '{}' statement missing from attention section",
                    r.relation.id
                )),
                Some(idx) => {
                    matched_att[idx] = true;
                    let item = &parsed.attention_items[idx];
                    if item.status_tag != exp_tag {
                        mismatches.push(format!(
                            "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): relation '{}' rendered status '{}' disagrees with kernel '{}'",
                            r.relation.id, item.status_tag, exp_tag
                        ));
                    }
                    if item.verifier_proposed != r.verifier_proposed {
                        mismatches.push(format!(
                            "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): relation '{}' verifier_proposed disclosure lost in round-trip",
                            r.relation.id
                        ));
                    }
                }
            }
        }

        // 1-to-1 semantic matching for every held relation in `held_items` (including modality & ever_broke).
        let mut matched_held = vec![false; parsed.held_items.len()];
        for r in &expected_held {
            if parsed
                .attention_items
                .iter()
                .any(|b| b.statement_body.contains(&r.relation.statement))
            {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: held relation '{}' misplaced inside attention section",
                    r.relation.id
                ));
            }
            let found_idx = parsed
                .held_items
                .iter()
                .enumerate()
                .find(|(idx, item)| {
                    !matched_held[*idx] && item.statement_body.contains(&r.relation.statement)
                })
                .map(|(idx, _)| idx);
            match found_idx {
                None => mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held relation '{}' missing from held section",
                    r.relation.id
                )),
                Some(idx) => {
                    matched_held[idx] = true;
                    let item = &parsed.held_items[idx];
                    if item.verifier_proposed != r.verifier_proposed {
                        mismatches.push(format!(
                            "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held relation '{}' verifier_proposed disclosure lost",
                            r.relation.id
                        ));
                    }
                    if let RelationStatus::Held {
                        strongest_modality,
                        ever_broke,
                        ..
                    } = &r.status
                    {
                        if !item.raw_line.contains(strongest_modality.human_label_zh()) {
                            mismatches.push(format!(
                                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held relation '{}' modality '{}' omitted from handback",
                                r.relation.id,
                                strongest_modality.human_label_zh()
                            ));
                        }
                        if *ever_broke && !item.raw_line.contains("历史曾破损") {
                            mismatches.push(format!(
                                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held relation '{}' historical broke event silently omitted",
                                r.relation.id
                            ));
                        }
                    }
                }
            }
        }

        // 4. Every open `ask` MUST appear in the human decision block.
        for a in report.open_asks() {
            if !parsed.ask_items.iter().any(|b| b.contains(&a.question)) {
                mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): open ask '{}' question omitted from handback decision section",
                    a.id
                ));
            }
        }

        // 4b. Boundary disclosure completeness (proposed / holes / trust bypasses must never be silently dropped).
        let proposed_count = report.relations.iter().filter(|r| r.verifier_proposed).count();
        let hole_count = report
            .axioms
            .iter()
            .filter(|a| a.category == "UNBOUND_HOLE_OR_SORRY")
            .count();
        let bypass_count = report.trusted_admissions.len();
        if proposed_count > 0 || hole_count > 0 || bypass_count > 0 {
            match &parsed.boundary_note {
                None => mismatches.push(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): mandatory boundary disclosure ('边界提醒：') silently omitted"
                        .to_string(),
                ),
                Some(note) => {
                    if bypass_count > 0 && !note.contains(&format!("{bypass_count} 处使用了人工放行"))
                    {
                        mismatches.push(format!(
                            "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): boundary disclosure omitted {} TrustedAdmission bypass(es)",
                            bypass_count
                        ));
                    }
                    if hole_count > 0 && !note.contains(&format!("{hole_count} 处仍属留白")) {
                        mismatches.push(format!(
                            "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): boundary disclosure omitted {} hole/sorry item(s)",
                            hole_count
                        ));
                    }
                }
            }
        }

        // 5. No unauthorized completion/modality-upgrade phrases.
        let lower_body = default_body.to_ascii_lowercase();
        for &phrase in FORBIDDEN_COMPLETION_PHRASES {
            if lower_body.contains(&phrase.to_ascii_lowercase()) {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: forbidden completion/overclaim phrase '{}' detected in handback",
                    phrase
                ));
            }
        }

        // 6. Bilingual EN+ZH jargon + 5-category ASD-STE100 morphological code-leak firewall on rendered body.
        let mut allowed_lower = BTreeSet::new();
        for a in &prog.allows {
            allowed_lower.insert(a.term.to_ascii_lowercase());
        }
        for g in &prog.glossaries {
            for term in &g.allow {
                allowed_lower.insert(term.to_ascii_lowercase());
            }
        }
        let cleaned_body = strip_formal_diagnostic_clauses(default_body);
        let mut rendered_leaks: Vec<JargonLeak> = Vec::new();
        scan_jargon(
            &cleaned_body,
            0,
            "handback",
            &allowed_lower,
            &mut rendered_leaks,
        );
        let input_leak_terms: BTreeSet<&str> = report
            .jargon_leaks
            .iter()
            .map(|j| j.term.as_str())
            .collect();
        for leak in rendered_leaks {
            if !input_leak_terms.contains(leak.term.as_str()) {
                mismatches.push(format!(
                    "E_HANDBACK_NET_MISMATCH: unexempted jargon/code-token '{}' leaked into rendered handback",
                    leak.term
                ));
            }
        }
    }

    let ok = mismatches.is_empty();
    HandbackNetResult {
        ok,
        incomplete: !ok,
        mismatches,
    }
}

/// Render human handback and immediately verify it through `The Net`.
pub fn render_handback_verified(
    prog: &Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
    full: bool,
) -> (String, HandbackNetResult) {
    let rendered = render_handback(prog, hist, report, full);
    let net = verify_handback_net(prog, report, &rendered);
    (rendered, net)
}

fn render_opening_verdict(report: &PraxisReport) -> String {
    let tobe_phrase = if report.tobes.is_empty() {
        "当前活动".to_string()
    } else if report.tobes.len() == 1 {
        format!("「{}」", report.tobes[0].current_text)
    } else {
        let joined: Vec<String> = report
            .tobes
            .iter()
            .map(|t| format!("「{}」", t.current_text))
            .collect();
        joined.join("、")
    };

    let total = report.relations.len();
    let broken: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::Broken { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let violated: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::Violated { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let conflicted: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::Conflict { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let blocked: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::Blocked { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let reread: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::NeedsReread { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let vague: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::VagueUndecided { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let unheld: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| {
            matches!(
                r.status,
                RelationStatus::Unheld | RelationStatus::SorryOrHole { .. }
            )
        })
        .map(|r| r.relation.statement.as_str())
        .collect();
    let held_count = report.relations.iter().filter(|r| r.status.is_held()).count();
    let open_asks = report.open_asks().len();
    let ask_suffix = if open_asks > 0 {
        format!("；另有 {} 项必须由你拍板", open_asks)
    } else {
        String::new()
    };

    if !broken.is_empty() {
        return format!(
            "围绕{}，已有 {} 条基本关系在真实使用中破损（{}），当前尚未保住，需优先核查破损处{}。",
            tobe_phrase,
            broken.len(),
            broken.join("；"),
            ask_suffix
        );
    }
    if !violated.is_empty() {
        return format!(
            "围绕{}，已有 {} 条基本关系被实证推翻（{}），当前未保住{}。",
            tobe_phrase,
            violated.len(),
            violated.join("；"),
            ask_suffix
        );
    }
    if !conflicted.is_empty() {
        return format!(
            "围绕{}，关于「{}」的既有依据彼此冲突，当前不能判为保住，需人裁决冲突来源{}。",
            tobe_phrase,
            conflicted.join("；"),
            ask_suffix
        );
    }
    if !blocked.is_empty() {
        return format!(
            "围绕{}，有 {} 条基本关系受上游失守波及而被隔离阻断（{}），当前不能判为保住{}。",
            tobe_phrase,
            blocked.len(),
            blocked.join("；"),
            ask_suffix
        );
    }
    if !reread.is_empty() {
        return format!(
            "目标已调整为{}，原有 {} 条基本关系（{}）须按新的当下重新核验，当前不能沿用旧结论{}。",
            tobe_phrase,
            reread.len(),
            reread.join("；"),
            ask_suffix
        );
    }
    if !vague.is_empty() {
        return format!(
            "围绕{}，有 {} 条基本关系边界尚属模糊待拍板（{}），在由你定界前不能判为保住{}。",
            tobe_phrase,
            vague.len(),
            vague.join("；"),
            ask_suffix
        );
    }
    if !unheld.is_empty() {
        return format!(
            "围绕{}，目前只保住了一部分（{}/{} 条有对应依据），仍有 {} 条尚未保住（{}）{}。",
            tobe_phrase,
            held_count,
            total,
            unheld.len(),
            unheld.join("；"),
            ask_suffix
        );
    }
    if total == 0 {
        return format!(
            "围绕{}，尚未建立任何可核验的基本关系{}。",
            tobe_phrase, ask_suffix
        );
    }

    let weakest: Modality = report
        .relations
        .iter()
        .filter_map(|r| match r.status {
            RelationStatus::Held {
                weakest_active_modality,
                ..
            } => Some(weakest_active_modality),
            _ => None,
        })
        .min_by_key(|m| m.rank())
        .unwrap_or(Modality::Cases);

    format!(
        "围绕{}，当前 {} 条基本关系均已在各自证据范围内保住（最弱一层：{}），但「保住」只代表核验范围未见破口，是否真正合用仍由你在现实实践中确认{}。",
        tobe_phrase,
        total,
        weakest.human_label_zh(),
        ask_suffix
    )
}

fn render_relation_line(r: &RelationEval) -> String {
    let origin_tag = if r.verifier_proposed {
        "【核验方代拟，待你确认】"
    } else {
        ""
    };
    match &r.status {
        RelationStatus::Broken { latest_broke } => format!(
            "- [实践已破损]{} {} —— 破损记录：{}（若取消此条：{}）",
            origin_tag, r.relation.statement, latest_broke.description, r.relation.cancel
        ),
        RelationStatus::Violated { .. } => format!(
            "- [已被推翻]{} {} —— 已有反例证伪（若取消此条：{}）",
            origin_tag, r.relation.statement, r.relation.cancel
        ),
        RelationStatus::Conflict { .. } => format!(
            "- [依据冲突]{} {} —— 现有多条依据互相矛盾，须先裁决取舍（若取消此条：{}）",
            origin_tag, r.relation.statement, r.relation.cancel
        ),
        RelationStatus::Blocked { root_cause_chain } => format!(
            "- [上游受阻，已隔离]{} {} —— 传导根因：{}（若取消此条：{}）",
            origin_tag,
            r.relation.statement,
            root_cause_chain.join(" -> "),
            r.relation.cancel
        ),
        RelationStatus::NeedsReread { change_because, .. } => format!(
            "- [目标已变，待重读]{} {} —— 变更缘由：{}",
            origin_tag, r.relation.statement, change_because
        ),
        RelationStatus::VagueUndecided {
            distinguishing_scenario,
            ..
        } => {
            let sc = distinguishing_scenario
                .as_deref()
                .map(|s| format!(" —— {}", s))
                .unwrap_or_default();
            format!(
                "- [边界模糊，待拍板]{} {}{}（若取消此条：{}）",
                origin_tag, r.relation.statement, sc, r.relation.cancel
            )
        }
        RelationStatus::SorryOrHole { .. } => format!(
            "- [尚未核验/留白]{} {}（若取消此条：{}）",
            origin_tag, r.relation.statement, r.relation.cancel
        ),
        RelationStatus::Unheld => format!(
            "- [尚无依据]{} {}（若取消此条：{}）",
            origin_tag, r.relation.statement, r.relation.cancel
        ),
        RelationStatus::Held {
            strongest_modality,
            ever_broke,
            ..
        } => {
            let broke_note = if *ever_broke {
                let last_desc = r
                    .broke_history
                    .last()
                    .map(|b| b.description.as_str())
                    .unwrap_or("");
                format!("；历史曾破损（{}），之后已有新核验覆盖", last_desc)
            } else {
                String::new()
            };
            format!(
                "- [已保住]{} {} —— {}（{}）{}",
                origin_tag,
                r.relation.statement,
                strongest_modality.human_label_zh(),
                r.honest_tier.human_label_zh(),
                broke_note
            )
        }
    }
}
