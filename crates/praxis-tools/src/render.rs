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

use praxis_kernel::eval::{eval_all, CommitStatus, EvalStatus};
use praxis_kernel::history::ResolvedHistory;
use praxis_kernel::inquire::{inquire_adaptive, PlanNode, Strategy};
use praxis_kernel::ir::{DeviceTarget, Modality, Program};
use praxis_kernel::obs::{compute_kill_ratio_pct, MutationWitnessMeta, ObservationRecord};
use praxis_kernel::praxis::{scan_jargon, JargonLeak, PraxisReport, RelationEval, RelationStatus};
use std::collections::{BTreeMap, BTreeSet};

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
        for r in &attention {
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

    let fold_by_pillar = !full && report.tobes.len() >= 2 && held.len() > 6;

    if fold_by_pillar {
        if !open_asks.is_empty() || !unasked_vague.is_empty() {
            out.push(String::new());
            out.push("待你拍板：".to_string());
            render_ask_lines(&mut out, &open_asks, &unasked_vague);
        }

        // Never fold away held relations that historically broke or were verifier-proposed.
        let spotlight_held: Vec<&RelationEval> = held
            .iter()
            .copied()
            .filter(|r| {
                r.verifier_proposed
                    || matches!(
                        r.status,
                        RelationStatus::Held {
                            ever_broke: true,
                            ..
                        }
                    )
            })
            .collect();
        if !spotlight_held.is_empty() {
            out.push(String::new());
            out.push("当前在对应证据范围内保住的基本关系：".to_string());
            for r in spotlight_held {
                out.push(render_relation_line(r));
            }
        }

        out.push(String::new());
        out.push(format!(
            "各支柱保住概览（按支柱折叠，共 {}/{} 条已保住）：",
            held.len(),
            report.relations.len()
        ));
        for tb in &report.tobes {
            let pillar_rels: Vec<&RelationEval> = report
                .relations
                .iter()
                .filter(|r| r.relation.under == tb.id)
                .collect();
            let p_total = pillar_rels.len();
            let p_held_rels: Vec<&RelationEval> = pillar_rels
                .iter()
                .copied()
                .filter(|r| r.status.is_held())
                .collect();
            let p_held = p_held_rels.len();
            let p_gap = p_total.saturating_sub(p_held);
            if p_total == 0 {
                out.push(format!("- [支柱尚无关系 0/0] {}", tb.current_text));
            } else if p_gap == 0 {
                let weakest = p_held_rels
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
                out.push(format!(
                    "- [支柱已全保住 {}/{}] {} —— 最弱一层：{}",
                    p_held,
                    p_total,
                    tb.current_text,
                    weakest.human_label_zh()
                ));
            } else {
                out.push(format!(
                    "- [支柱尚有缺口 {}/{}] {} —— 尚有 {} 条未保住，详见上方优先处理",
                    p_held, p_total, tb.current_text, p_gap
                ));
            }
        }
        out.push(
            "说明：以上已保住明细按支柱折叠展示，如需逐条查看全部依据或交互式图形审阅，请使用详细模式或网页审阅模式。"
                .to_string(),
        );
    } else {
        if !held.is_empty() {
            out.push(String::new());
            out.push("当前在对应证据范围内保住的基本关系：".to_string());
            if report.tobes.len() >= 2 && full {
                for tb in &report.tobes {
                    let pillar_held: Vec<&RelationEval> = held
                        .iter()
                        .copied()
                        .filter(|r| r.relation.under == tb.id)
                        .collect();
                    if pillar_held.is_empty() {
                        continue;
                    }
                    let pillar_total = report
                        .relations
                        .iter()
                        .filter(|r| r.relation.under == tb.id)
                        .count();
                    out.push(format!(
                        "【支柱：{}/{} 已保住】{}",
                        pillar_held.len(),
                        pillar_total,
                        tb.current_text
                    ));
                    for r in pillar_held {
                        out.push(render_relation_line(r));
                    }
                }
                let known_tobes: BTreeSet<&str> =
                    report.tobes.iter().map(|t| t.id.as_str()).collect();
                for r in &held {
                    if !known_tobes.contains(r.relation.under.as_str()) {
                        out.push(render_relation_line(r));
                    }
                }
            } else {
                for r in &held {
                    out.push(render_relation_line(r));
                }
            }
        }

        if !open_asks.is_empty() || !unasked_vague.is_empty() {
            out.push(String::new());
            out.push("待你拍板：".to_string());
            render_ask_lines(&mut out, &open_asks, &unasked_vague);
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
pub struct ParsedPillarSummary {
    pub status_kind: String,
    pub held_count: usize,
    pub total_count: usize,
    pub body: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHandback {
    pub opening_line: String,
    pub opening_fraction: Option<(usize, usize)>,
    pub opening_all_held: Option<usize>,
    pub attention_items: Vec<ParsedHandbackRelation>,
    pub held_items: Vec<ParsedHandbackRelation>,
    pub pillar_summaries: Vec<ParsedPillarSummary>,
    pub ask_items: Vec<String>,
    pub boundary_note: Option<String>,
}

fn parse_pillar_bullet(bullet: &str) -> Result<ParsedPillarSummary, String> {
    if !bullet.starts_with('[') {
        return Err(format!(
            "E_THE_NET_LOSSY: pillar summary missing leading '[...]' tag: '{bullet}'"
        ));
    }
    let close = bullet.find(']').ok_or_else(|| {
        format!("E_THE_NET_LOSSY: pillar summary has unterminated '[...]' tag: '{bullet}'")
    })?;
    let inside = &bullet[1..close];
    let (kind_str, frac_str) = inside.rsplit_once(' ').ok_or_else(|| {
        format!("E_THE_NET_LOSSY: pillar tag missing 'H/T' count: '{bullet}'")
    })?;
    let (h_s, t_s) = frac_str.split_once('/').ok_or_else(|| {
        format!("E_THE_NET_LOSSY: pillar tag invalid 'H/T' fraction: '{bullet}'")
    })?;
    let held_count = h_s
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("E_THE_NET_LOSSY: invalid pillar held count in '{bullet}'"))?;
    let total_count = t_s
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("E_THE_NET_LOSSY: invalid pillar total count in '{bullet}'"))?;
    let body = bullet[close + 1..].trim().to_string();
    Ok(ParsedPillarSummary {
        status_kind: kind_str.trim().to_string(),
        held_count,
        total_count,
        body,
        raw_line: bullet.to_string(),
    })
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
        RelationStatus::Retired => "[已退役归档]",
    }
}

/// Round-trip parser reconstructing structured semantic items from rendered default handback text.
pub fn parse_handback_back(default_body: &str) -> Result<ParsedHandback, Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sec {
        Opening,
        Attention,
        Held,
        Pillars,
        Ask,
        Other,
    }
    let mut errs = Vec::new();
    let mut sec = Sec::Opening;
    let mut attention_items = Vec::new();
    let mut held_items = Vec::new();
    let mut pillar_summaries = Vec::new();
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
        } else if trimmed.starts_with("各支柱保住概览（") {
            sec = Sec::Pillars;
            continue;
        } else if trimmed == "待你拍板：" {
            sec = Sec::Ask;
            continue;
        } else if trimmed.starts_with("边界提醒：") {
            sec = Sec::Other;
            boundary_note = Some(trimmed.to_string());
            continue;
        } else if trimmed.starts_with("说明：") || trimmed.starts_with("【支柱：") {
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
                Sec::Pillars => match parse_pillar_bullet(bullet) {
                    Ok(item) => pillar_summaries.push(item),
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
        pillar_summaries,
        ask_items,
        boundary_note,
    })
}

/// `The Net` true round-trip bidirectional semantic verifier over rendered default human handback text.
///
/// Guarantees:
/// 1. Round-trip re-parsing (`parse_handback_back`) reconstructs every rendered relation, status tag,
///    verifier-proposed badge, modality ceiling, `ever_broke` history, open `ask`, and boundary disclosure;
/// 2. 1-to-1 bijection between kernel `report.relations` and parsed `attention_items` + `held_items`
///    (or exact pillar-sum conservation + mandatory unhidden spotlight for `ever_broke` / `verifier_proposed`
///    when folded across multiple `tobe` pillars);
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

        // 3. Verify attention partition (ALWAYS 1-to-1, never folded).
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

        // 3b. Held partition: either multi-pillar folded mode (with exact conservation + spotlight check)
        // or flat 1-to-1 bijection over every held relation.
        if !parsed.pillar_summaries.is_empty() {
            if parsed.pillar_summaries.len() != report.tobes.len() {
                mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): pillar overview lists {} pillar(s), expected {}",
                    parsed.pillar_summaries.len(),
                    report.tobes.len()
                ));
            }
            let mut sum_held = 0usize;
            let mut sum_total = 0usize;
            let mut matched_pillars = vec![false; parsed.pillar_summaries.len()];
            for tb in &report.tobes {
                let p_rels: Vec<&RelationEval> = report
                    .relations
                    .iter()
                    .filter(|r| r.relation.under == tb.id)
                    .collect();
                let exp_t = p_rels.len();
                let exp_h = p_rels.iter().filter(|r| r.status.is_held()).count();
                let exp_kind = if exp_t == 0 {
                    "支柱尚无关系"
                } else if exp_h == exp_t {
                    "支柱已全保住"
                } else {
                    "支柱尚有缺口"
                };
                let found_idx = parsed
                    .pillar_summaries
                    .iter()
                    .enumerate()
                    .find(|(idx, p)| !matched_pillars[*idx] && p.body.contains(&tb.current_text))
                    .map(|(idx, _)| idx);
                match found_idx {
                    None => mismatches.push(format!(
                        "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): pillar '{}' missing from pillar overview",
                        tb.id
                    )),
                    Some(idx) => {
                        matched_pillars[idx] = true;
                        let p = &parsed.pillar_summaries[idx];
                        sum_held += p.held_count;
                        sum_total += p.total_count;
                        if p.held_count != exp_h || p.total_count != exp_t {
                            mismatches.push(format!(
                                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): pillar '{}' count {}/{} disagrees with kernel {}/{}",
                                tb.id, p.held_count, p.total_count, exp_h, exp_t
                            ));
                        }
                        if p.status_kind != exp_kind {
                            mismatches.push(format!(
                                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): pillar '{}' status '{}' disagrees with kernel '{}'",
                                tb.id, p.status_kind, exp_kind
                            ));
                        }
                    }
                }
            }
            if sum_held != expected_held.len() || sum_total != total_rels {
                mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): pillar summary totals {sum_held}/{sum_total} disagree with kernel {}/{}",
                    expected_held.len(),
                    total_rels
                ));
            }

            // Even in pillar-folded mode, every `ever_broke` or `verifier_proposed` held relation MUST remain unhidden.
            let expected_spotlight: Vec<&RelationEval> = expected_held
                .iter()
                .copied()
                .filter(|r| {
                    r.verifier_proposed
                        || matches!(
                            r.status,
                            RelationStatus::Held {
                                ever_broke: true,
                                ..
                            }
                        )
                })
                .collect();
            let mut matched_spot = vec![false; parsed.held_items.len()];
            for r in expected_spotlight {
                let found_idx = parsed
                    .held_items
                    .iter()
                    .enumerate()
                    .find(|(idx, item)| {
                        !matched_spot[*idx] && item.statement_body.contains(&r.relation.statement)
                    })
                    .map(|(idx, _)| idx);
                match found_idx {
                    None => mismatches.push(format!(
                        "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): spotlight held relation '{}' (ever_broke or verifier_proposed) was silently folded",
                        r.relation.id
                    )),
                    Some(idx) => {
                        matched_spot[idx] = true;
                        let item = &parsed.held_items[idx];
                        if item.verifier_proposed != r.verifier_proposed {
                            mismatches.push(format!(
                                "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): spotlight held relation '{}' verifier_proposed disclosure lost",
                                r.relation.id
                            ));
                        }
                        if let RelationStatus::Held {
                            ever_broke: true, ..
                        } = &r.status
                        {
                            if !item.raw_line.contains("历史曾破损") {
                                mismatches.push(format!(
                                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): spotlight held relation '{}' historical broke event silently omitted",
                                    r.relation.id
                                ));
                            }
                        }
                    }
                }
            }
        } else {
            if parsed.held_items.len() != expected_held.len() {
                mismatches.push(format!(
                    "E_THE_NET_LOSSY (E_HANDBACK_NET_MISMATCH): held section lists {} item(s), expected {}",
                    parsed.held_items.len(),
                    expected_held.len()
                ));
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

fn render_ask_lines(
    out: &mut Vec<String>,
    open_asks: &[&praxis_kernel::praxis::AskState],
    unasked_vague: &[&RelationEval],
) {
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

fn render_opening_verdict(report: &PraxisReport) -> String {
    let tobe_phrase = if report.tobes.is_empty() {
        "当前活动".to_string()
    } else if report.tobes.len() == 1 {
        format!("「{}」", report.tobes[0].current_text)
    } else if report.tobes.len() >= 3 {
        format!("{} 项核心支柱", report.tobes.len())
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
        RelationStatus::Retired => format!(
            "- [已退役阶段约束]{} {} —— 仅保留历史溯源，不阻塞当前验收",
            origin_tag, r.relation.statement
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

// ============================================================================
// Offline Self-Contained Interactive HTML Circumspection Audit View
// (Pure zero-I/O, zero-CDN, zero-recursion; inspired by SSoT diagram-first UI)
// ============================================================================

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn status_badge_class(status: &RelationStatus) -> &'static str {
    match status {
        RelationStatus::Broken { .. }
        | RelationStatus::Violated { .. }
        | RelationStatus::Conflict { .. } => "badge-red",
        RelationStatus::Blocked { .. }
        | RelationStatus::NeedsReread { .. }
        | RelationStatus::VagueUndecided { .. }
        | RelationStatus::SorryOrHole { .. }
        | RelationStatus::Unheld => "badge-amber",
        RelationStatus::Retired => "badge-muted",
        RelationStatus::Held {
            ever_broke: true, ..
        } => "badge-amber",
        RelationStatus::Held {
            ever_broke: false, ..
        } => "badge-green",
    }
}

/// Optional instrument evidence fed upward from Layer 3A/3B into the unified Layer 1 human view.
#[derive(Debug, Clone, Default)]
pub struct HandbackEvidence<'a> {
    pub vet: Option<&'a crate::vet::VetReport>,
    pub obs_log: Option<&'a [ObservationRecord]>,
    pub advise: Option<&'a crate::advise::AdviseReport>,
    pub spec_path: Option<&'a str>,
}

/// Backward-compatible entry point delegating to the unified human-first HTML view.
pub fn render_handback_html(
    prog: &Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
    vet: Option<&crate::vet::VetReport>,
) -> String {
    let ev = HandbackEvidence {
        vet,
        ..Default::default()
    };
    render_handback_html_with_evidence(prog, hist, report, &ev)
}

/// Render the unified, zero-network offline HTML circumspection & audit view (Layer 1):
/// - First screen: honest verdict, human-relevant KPIs (no unused `GPU 0/0`), unheld items & open asks,
///   upward-surfaced real cracks (mutation survivors, uncovered production blindspots, architectural hazards),
///   possibility-space conflicts/minimal probes (`eval`/`inquire`), and historicity trail (`broke`/`tobe changed`/`commit`).
/// - Middle layer: readable inline SVG pillar map + progressive drill-down pillars with per-claim evidence.
/// - Bottom collapsed drawer (Layer 3B): full forensic `verdict.axioms`, `forbids`, `vet`, and anti-tamper metadata.
pub fn render_handback_html_with_evidence(
    prog: &Program,
    hist: &ResolvedHistory,
    report: &PraxisReport,
    ev: &HandbackEvidence<'_>,
) -> String {
    let vet = ev.vet;
    let spec_label = ev.spec_path.unwrap_or("praxis.px");
    let total = report.relations.len();
    let held_count = report.relations.iter().filter(|r| r.status.is_held()).count();
    let attention_count = total.saturating_sub(held_count);
    let open_asks = report.open_asks();
    let breakable_count = report
        .numbered_assumptions
        .iter()
        .filter(|a| a.agent_exploitable)
        .count();

    // Latest mutation witness per subject from verified observation log.
    let mut latest_mut_by_subject: BTreeMap<&str, &MutationWitnessMeta> = BTreeMap::new();
    if let Some(records) = ev.obs_log {
        for rec in records {
            if let Some(ref mw) = rec.mutation_witness {
                latest_mut_by_subject.insert(rec.subject_id.as_str(), mw);
            }
        }
    }

    // Link subjects back to human-language relation statements for crack reporting.
    let mut rels_by_subject: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for re in &report.relations {
        for c in &re.active_claims {
            if let Some(ref sid) = c.subject {
                let entry = rels_by_subject.entry(sid.as_str()).or_default();
                if !entry.contains(&re.relation.statement.as_str()) {
                    entry.push(re.relation.statement.as_str());
                }
            }
        }
    }

    struct MutationCrack<'a> {
        subject_id: &'a str,
        mw: &'a MutationWitnessMeta,
        kill_pct: usize,
        relation_statements: Vec<&'a str>,
    }
    let mut mutation_cracks: Vec<MutationCrack<'_>> = Vec::new();
    for (&sid, &mw) in &latest_mut_by_subject {
        let kill_pct = compute_kill_ratio_pct(mw);
        if mw.survived > 0 || (mw.tested > 0 && kill_pct < 60) {
            let stmts = rels_by_subject.get(sid).cloned().unwrap_or_default();
            mutation_cracks.push(MutationCrack {
                subject_id: sid,
                mw,
                kill_pct,
                relation_statements: stmts,
            });
        }
    }
    mutation_cracks.sort_by(|a, b| {
        a.kill_pct
            .cmp(&b.kill_pct)
            .then_with(|| b.mw.survived.cmp(&a.mw.survived))
            .then_with(|| a.subject_id.cmp(b.subject_id))
    });

    // Production-only uncovered blindspots from `vet`.
    let mut prod_uncovered: Vec<&crate::vet::UncoveredFile> = vet
        .map(|v| {
            v.uncovered_files
                .iter()
                .filter(|uf| !crate::onboard::is_test_or_fixture_path(&uf.path))
                .collect()
        })
        .unwrap_or_default();
    prod_uncovered.sort_by(|a, b| b.churn.cmp(&a.churn).then_with(|| a.path.cmp(&b.path)));

    // High/Medium production architectural hazards from `advise` (skipping redundant A5 sorry reminders).
    let arch_hazards: Vec<&crate::advise::ArchSuggestion> = ev
        .advise
        .map(|a| {
            a.suggestions
                .iter()
                .filter(|s| {
                    s.rule != "A5_SPLIT_TASK_VS_CORE"
                        && matches!(
                            s.severity,
                            crate::advise::AdviseSeverity::High
                                | crate::advise::AdviseSeverity::Medium
                        )
                })
                .take(5)
                .collect()
        })
        .unwrap_or_default();

    // Possibility-space verdicts (`eval_all` + `inquire_adaptive` minimal probe).
    let use_evals = if !prog.uses.is_empty() {
        eval_all(prog, hist)
    } else {
        Vec::new()
    };
    let use_alert_count = use_evals
        .iter()
        .filter(|ue| {
            matches!(
                ue.status,
                EvalStatus::Conflict(_) | EvalStatus::Breakdown { .. } | EvalStatus::Unsupported { .. }
            ) || matches!(ue.commit_status, CommitStatus::Stale { .. })
        })
        .count();

    // Conditional hardware/numerical counter (only displayed if actually declared in this spec).
    let gpu_or_num_count = prog
        .subjects
        .iter()
        .filter(|s| {
            matches!(
                s.device,
                Some(
                    DeviceTarget::Gpu
                        | DeviceTarget::Cuda
                        | DeviceTarget::Rocm
                        | DeviceTarget::Mps
                )
            ) || s.max_abs_err.is_some()
                || s.max_rel_err.is_some()
                || s.forbid_nan
                || s.forbid_oom
                || s.deterministic_runs.unwrap_or(0) > 1
        })
        .count();

    let forbid_viol_count = vet.map(|v| v.forbid_violations.len()).unwrap_or(0);
    let has_historicity = report.tobes.iter().any(|t| t.change_count > 0)
        || !prog.brokes.is_empty()
        || !hist.commits.is_empty();

    let has_severe = report.relations.iter().any(|r| {
        matches!(
            r.status,
            RelationStatus::Broken { .. }
                | RelationStatus::Violated { .. }
                | RelationStatus::Conflict { .. }
                | RelationStatus::Blocked { .. }
        )
    }) || !report.hard_violations.is_empty()
        || forbid_viol_count > 0
        || use_evals
            .iter()
            .any(|ue| matches!(ue.status, EvalStatus::Conflict(_)));

    let banner_class = if has_severe {
        "banner-red"
    } else if attention_count > 0
        || !open_asks.is_empty()
        || !mutation_cracks.is_empty()
        || use_alert_count > 0
        || !report.trusted_admissions.is_empty()
    {
        "banner-amber"
    } else {
        "banner-green"
    };

    let opening = if !report.hard_violations.is_empty() {
        format!(
            "当前核验未通过：发现 {} 处硬性失真或越界声明，已当场拦截。",
            report.hard_violations.len()
        )
    } else {
        let mut base = render_opening_verdict(report);
        if !mutation_cracks.is_empty() {
            base.push_str(&format!(
                " 另检测到 {} 处实测裂缝（已有变异体在当前测试下逃逸，见下方优先关注区）。",
                mutation_cracks.len()
            ));
        }
        if !prod_uncovered.is_empty() {
            base.push_str(&format!(
                " 生产源码中仍有 {} 个文件尚未纳入守卫范围。",
                prod_uncovered.len()
            ));
        }
        base
    };

    let mut html = String::with_capacity(28_672);
    html.push_str(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Praxis 寻视交还审阅视图</title>
<style>
:root {
  --bg: #f8fafc; --surface: #ffffff; --surface-2: #f1f5f9;
  --text: #0f172a; --muted: #475569; --border: #cbd5e1;
  --green-bg: #ecfdf5; --green-bd: #10b981; --green-fg: #065f46;
  --amber-bg: #fffbeb; --amber-bd: #f59e0b; --amber-fg: #92400e;
  --red-bg: #fef2f2; --red-bd: #ef4444; --red-fg: #991b1b;
  --accent: #4f46e5; --accent-soft: #eef2ff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a; --surface: #1e293b; --surface-2: #0b1220;
    --text: #f1f5f9; --muted: #94a3b8; --border: #334155;
    --green-bg: #052e16; --green-bd: #10b981; --green-fg: #6ee7b7;
    --amber-bg: #451a03; --amber-bd: #f59e0b; --amber-fg: #fcd34d;
    --red-bg: #450a0a; --red-bd: #ef4444; --red-fg: #fca5a5;
    --accent: #818cf8; --accent-soft: #1e1b4b;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Noto Sans CJK SC", sans-serif;
  line-height: 1.6;
}
.wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }
.banner { padding: 18px 22px; border-radius: 12px; border: 1.5px solid var(--border); background: var(--surface); }
.banner-green { border-left: 6px solid var(--green-bd); background: var(--green-bg); }
.banner-amber { border-left: 6px solid var(--amber-bd); background: var(--amber-bg); }
.banner-red { border-left: 6px solid var(--red-bd); background: var(--red-bg); }
.banner h1 { margin: 0 0 8px 0; font-size: 19px; font-weight: 700; }
.banner p { margin: 0; font-size: 15px; }
.charter-pill {
  display: inline-block; margin-top: 10px; padding: 4px 10px; border-radius: 999px;
  font-size: 12px; font-weight: 600; background: var(--surface); border: 1px solid var(--border); color: var(--muted);
}
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.kpi {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
}
.kpi .label { font-size: 12px; color: var(--muted); }
.kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
.kpi .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px;
}
.card h2 { margin: 0 0 12px 0; font-size: 16px; display: flex; align-items: center; gap: 8px; }
.card h3 { margin: 14px 0 8px 0; font-size: 14px; color: var(--muted); }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap;
}
.badge-green { background: var(--green-bg); color: var(--green-fg); border: 1px solid var(--green-bd); }
.badge-amber { background: var(--amber-bg); color: var(--amber-fg); border: 1px solid var(--amber-bd); }
.badge-red { background: var(--red-bg); color: var(--red-fg); border: 1px solid var(--red-bd); }
.badge-muted { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }
.crack-card {
  border: 1px solid var(--amber-bd); background: var(--amber-bg); border-radius: 10px; padding: 12px 14px; margin-bottom: 10px;
}
.crack-card-red {
  border: 1px solid var(--red-bd); background: var(--red-bg); border-radius: 10px; padding: 12px 14px; margin-bottom: 10px;
}
.svg-box { width: 100%; overflow-x: auto; padding: 6px 0; }
.filter-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.filter-btn {
  padding: 5px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface-2);
  color: var(--text); font-size: 13px; cursor: pointer;
}
.filter-btn.active { background: var(--accent); color: #ffffff; border-color: var(--accent); }
details.pillar {
  border: 1px solid var(--border); border-radius: 10px; margin-bottom: 10px; background: var(--surface);
}
details.pillar > summary {
  padding: 12px 16px; cursor: pointer; font-weight: 600; list-style: none;
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
}
details.pillar > summary::-webkit-details-marker { display: none; }
.pillar-body { padding: 0 16px 14px 16px; border-top: 1px solid var(--border); }
.rel-item {
  padding: 12px 0; border-bottom: 1px dashed var(--border);
}
.rel-item:last-child { border-bottom: none; }
.rel-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px; }
.rel-stmt { font-weight: 600; font-size: 14.5px; }
.rel-cancel { margin-top: 4px; font-size: 13px; color: var(--muted); }
.rel-meta { margin-top: 4px; font-size: 12.5px; color: var(--muted); }
details.tech {
  margin-top: 8px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px;
}
details.tech > summary { cursor: pointer; font-size: 12px; color: var(--muted); font-weight: 600; }
.tech-grid { margin-top: 8px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--text); }
.ask-card {
  border: 1.5px solid var(--accent); background: var(--accent-soft); border-radius: 10px; padding: 14px 16px; margin-bottom: 10px;
}
.timeline-item {
  border-left: 3px solid var(--accent); padding: 6px 12px; margin: 8px 0; background: var(--surface-2); border-radius: 0 8px 8px 0; font-size: 13.5px;
}
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; background: var(--surface-2); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.hidden { display: none !important; }
</style>
</head>
<body>
<div class="wrap">
"#,
    );

    // 1. Opening honest verdict banner
    html.push_str(&format!(
        "<section class=\"banner {banner_class}\"><h1>Praxis 寻视审阅视图（先看真实裂缝、待定缺口与拍板，再按需下钻取证）</h1><p>{}</p><span class=\"charter-pill\">原则底线：「保住」≠「成了」· 核验只守住边界，是否真正合用仍由委托人在现实实践中确认</span></section>\n",
        escape_html(&opening)
    ));

    // 2. Human-first KPI strip (no irrelevant GPU 0/0 or internal axiom wall noise)
    let vet_kpi = match vet {
        Some(v) => format!(
            "<div class=\"kpi\"><div class=\"label\">源码守卫覆盖</div><div class=\"val\">{}%</div><div class=\"sub\">已纳入 {}/{} · 生产盲区 {} · 禁越违规 {}</div></div>",
            v.scope_coverage_pct,
            v.covered_source_files,
            v.total_source_files,
            prod_uncovered.len(),
            v.forbid_violations.len()
        ),
        None => format!(
            "<div class=\"kpi\"><div class=\"label\">待人定夺边界</div><div class=\"val\">{}</div><div class=\"sub\">未决问题 {} · 可能性警报 {}</div></div>",
            open_asks.len() + use_alert_count,
            open_asks.len(),
            use_alert_count
        ),
    };
    let hw_kpi = if gpu_or_num_count > 0 {
        format!(
            "<div class=\"kpi\"><div class=\"label\">硬件 / 数值红线</div><div class=\"val\">{gpu_or_num_count}</div><div class=\"sub\">已声明设备或误差边界的检验项</div></div>"
        )
    } else {
        String::new()
    };
    let cracks_total = attention_count + mutation_cracks.len() + use_alert_count;
    html.push_str(&format!(
        "<section class=\"kpis\">\
         <div class=\"kpi\"><div class=\"label\">核心承诺保住</div><div class=\"val\">{held_count} / {total}</div><div class=\"sub\">核心支柱 {} 个</div></div>\
         <div class=\"kpi\"><div class=\"label\">未保住与实测裂缝</div><div class=\"val\">{cracks_total}</div><div class=\"sub\">未保住 {} · 变异逃逸 {} · 冲突/未收敛 {}</div></div>\
         <div class=\"kpi\"><div class=\"label\">待委托人拍板</div><div class=\"val\">{}</div><div class=\"sub\">只能由人定夺的边界</div></div>\
         {vet_kpi}{hw_kpi}\
         </section>\n",
        report.tobes.len(),
        attention_count,
        mutation_cracks.len(),
        use_alert_count,
        open_asks.len(),
    ));

    // 3. Hard violations if any (always first)
    if !report.hard_violations.is_empty() {
        html.push_str("<section class=\"card\"><h2><span class=\"badge badge-red\">硬性拦截</span> 硬性失真或越界声明</h2>");
        for v in &report.hard_violations {
            html.push_str(&format!(
                "<div class=\"rel-item\"><span class=\"badge badge-red\">{}</span> <strong>{}</strong>（第 {} 行）：{}</div>",
                escape_html(v.code),
                escape_html(&v.entity),
                v.line,
                escape_html(&v.message)
            ));
        }
        html.push_str("</section>\n");
    }

    // 4. Action-first section: non-held relations + open human asks
    let mut attention: Vec<&RelationEval> = report
        .relations
        .iter()
        .filter(|r| !r.status.is_held())
        .collect();
    attention.sort_by_key(|r| (r.status.sort_priority(), r.relation.line));

    if !attention.is_empty() || !open_asks.is_empty() {
        html.push_str("<section class=\"card\"><h2>一、优先关注：尚未保住项与待你拍板</h2>");
        for r in &attention {
            render_html_relation_item(&mut html, prog, r, &latest_mut_by_subject);
        }
        for a in &open_asks {
            let aid_esc = escape_html(&a.id);
            html.push_str("<div class=\"ask-card\">");
            html.push_str(&format!(
                "<div><span class=\"badge badge-amber\">待你拍板</span> <strong>{}</strong> <code style=\"opacity:0.75;\">({})</code></div>",
                escape_html(&a.question),
                aid_esc
            ));
            if let Some(opts) = &a.options {
                html.push_str(&format!(
                    "<div class=\"rel-cancel\">可选方向：{}</div>",
                    escape_html(opts)
                ));
            }
            if let Some(why) = &a.why {
                html.push_str(&format!(
                    "<div class=\"rel-meta\">为何只能由人定：{}</div>",
                    escape_html(why)
                ));
            }
            let parsed_opts: Vec<String> = a
                .options
                .as_deref()
                .map(|s| {
                    s.split(|c| c == '|' || c == '｜' || c == '；' || c == ';')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(String::from)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            html.push_str("<div style=\"margin-top:10px;padding-top:8px;border-top:1px dashed var(--border);display:flex;flex-direction:column;gap:6px;\">");
            if parsed_opts.len() >= 2 {
                html.push_str("<div style=\"display:flex;flex-wrap:wrap;gap:10px;font-size:13px;\">");
                for (oi, opt) in parsed_opts.iter().enumerate() {
                    let chk = if oi == 0 { " checked" } else { "" };
                    html.push_str(&format!(
                        "<label style=\"cursor:pointer;\"><input type=\"radio\" name=\"hb-opt-{aid_esc}\" value=\"{}\" onchange=\"updateHbDecision('{aid_esc}')\"{chk}/> {}</label>",
                        escape_html(opt),
                        escape_html(opt)
                    ));
                }
                html.push_str("</div>");
            } else {
                let default_choice = parsed_opts
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "按业务方确认的最终方案执行".to_string());
                html.push_str(&format!(
                    "<input id=\"hb-choice-{aid_esc}\" type=\"text\" value=\"{}\" oninput=\"updateHbDecision('{aid_esc}')\" style=\"padding:6px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text);font-size:13px;\" placeholder=\"输入你的拍板决定\"/>",
                    escape_html(&default_choice)
                ));
            }
            let init_dec = parsed_opts
                .first()
                .cloned()
                .unwrap_or_else(|| "按业务方确认的最终方案执行".to_string());
            html.push_str(&format!(
                "<input id=\"hb-why-{aid_esc}\" type=\"text\" oninput=\"updateHbDecision('{aid_esc}')\" style=\"padding:6px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text);font-size:13px;\" placeholder=\"可选：填写拍板理由（写入 decide 记录）\"/>"
            ));
            html.push_str(&format!(
                "<div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;\"><code id=\"hb-cmd-{aid_esc}\" style=\"background:var(--surface);border:1px solid var(--border);padding:5px 8px;border-radius:6px;flex:1;overflow-x:auto;\">praxis apply-decision {} --ask {aid_esc} --by owner --decision &quot;{}&quot;</code><button type=\"button\" class=\"filter-btn\" onclick=\"copyHbDecision('{aid_esc}', this)\">复制拍板命令</button></div>",
                escape_html(spec_label),
                escape_html(&init_dec)
            ));
            html.push_str("<div class=\"rel-meta\">安全提示：该命令仅追加人类 <code>decide</code> 决定并输出语义变更对照，绝不会自动重写 <code>.pins</code> 锁。</div></div>");
            html.push_str("</div>");
        }
        html.push_str("</section>\n");
    }

    // 5. Upward-surfaced instrument reality: Mutation Cracks + Production Blindspots + Architectural Hazards
    if !mutation_cracks.is_empty()
        || !prod_uncovered.is_empty()
        || !arch_hazards.is_empty()
        || forbid_viol_count > 0
    {
        html.push_str("<section class=\"card\"><h2>二、实测裂缝与生产盲区（由底层检验器自动上浮，不再埋在终端日志里）</h2>");

        if forbid_viol_count > 0 {
            if let Some(v) = vet {
                html.push_str("<div class=\"crack-card-red\"><strong><span class=\"badge badge-red\">架构禁越违规</span> 检测到跨界依赖违例</strong><ul>");
                for fv in v.forbid_violations.iter().take(6) {
                    html.push_str(&format!(
                        "<li><code>{}</code> 引用了禁区 <code>{}</code>（规则 <code>{}</code>：{}）</li>",
                        escape_html(&fv.from_file),
                        escape_html(&fv.to_file),
                        escape_html(&fv.rule_id),
                        escape_html(&fv.reason)
                    ));
                }
                html.push_str("</ul></div>");
            }
        }

        if !mutation_cracks.is_empty() {
            html.push_str("<h3>1. 变异实测裂缝（现有测试虽绿，但未能拦住人为注入的逻辑缺陷）</h3>");
            for mc in &mutation_cracks {
                let card_cls = if mc.kill_pct < 30 {
                    "crack-card-red"
                } else {
                    "crack-card"
                };
                let badge_cls = if mc.kill_pct < 30 {
                    "badge-red"
                } else {
                    "badge-amber"
                };
                let linked_label = if mc.relation_statements.is_empty() {
                    format!("检验项 {}", mc.subject_id)
                } else {
                    mc.relation_statements.join("；")
                };
                html.push_str(&format!(
                    "<div class=\"{card_cls}\"><div class=\"rel-head\"><span class=\"badge {badge_cls}\">变异杀伤 {}% ({}/{} 击杀 · {} 逃逸)</span><strong>{}</strong></div>",
                    mc.kill_pct,
                    mc.mw.killed,
                    mc.mw.tested,
                    mc.mw.survived,
                    escape_html(&linked_label)
                ));
                let target_loc = if mc.mw.target_file.is_empty() {
                    String::new()
                } else if mc.mw.line > 0 {
                    format!(" · 代表性位置：<code>{}:{}</code>（算子 {}）", escape_html(&mc.mw.target_file), mc.mw.line, escape_html(&mc.mw.operator))
                } else {
                    format!(" · 目标文件：<code>{}</code>", escape_html(&mc.mw.target_file))
                };
                html.push_str(&format!(
                    "<div class=\"rel-meta\">说明：虽然当前用例全部通过，但有 <strong>{}</strong> 处代码逻辑变异未触发报错，说明防护厚度偏薄（对象 <code>{}</code>{}）。</div></div>",
                    mc.mw.survived,
                    escape_html(mc.subject_id),
                    target_loc
                ));
            }
        }

        if !prod_uncovered.is_empty() {
            html.push_str(&format!(
                "<h3>2. 生产源码未设防盲区（共 {} 个生产文件尚未进入任何契约守卫，已过滤测试套件）</h3>",
                prod_uncovered.len()
            ));
            html.push_str("<table><thead><tr><th>生产模块</th><th>历史改动频次</th><th>建议</th></tr></thead><tbody>");
            for uf in prod_uncovered.iter().take(8) {
                html.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{} 次提交</td><td>确认是否属于核心业务路径；若是则挂接守卫，否则可保持留白</td></tr>",
                    escape_html(&uf.path),
                    uf.churn
                ));
            }
            html.push_str("</tbody></table>");
            if prod_uncovered.len() > 8 {
                html.push_str(&format!(
                    "<div class=\"rel-meta\">……其余 {} 个未覆盖生产文件见下方技术附录或运行 <code>praxis vet {}</code> 查看完整清单。</div>",
                    prod_uncovered.len() - 8,
                    escape_html(spec_label)
                ));
            }
        }

        if !arch_hazards.is_empty() {
            html.push_str("<h3>3. 高信号生产架构风险（来自静态拓扑与共变分析）</h3><ul>");
            for s in &arch_hazards {
                let bcls = if matches!(s.severity, crate::advise::AdviseSeverity::High) {
                    "badge-red"
                } else {
                    "badge-amber"
                };
                html.push_str(&format!(
                    "<li style=\"margin-bottom:6px;\"><span class=\"badge {bcls}\">{}</span> <strong>{}</strong> — {}</li>",
                    s.severity.as_str(),
                    escape_html(&s.title),
                    escape_html(&s.action)
                ));
            }
            html.push_str("</ul>");
        }
        html.push_str("</section>\n");
    }

    // 6. Possibility-Space Verdicts (`eval` + `inquire`) — surfaced whenever `use` specs exist
    if !use_evals.is_empty() {
        html.push_str("<section class=\"card\"><h2>可能性空间裁决与最小分辨探针（eval / inquire）</h2>");
        for (ue, u_spec) in use_evals.iter().zip(prog.uses.iter()) {
            match &ue.status {
                EvalStatus::Ready {
                    value,
                    surviving_worlds,
                    ..
                } => {
                    let vals: Vec<String> = value.iter().map(|(k, v)| format!("{k}={v}")).collect();
                    html.push_str(&format!(
                        "<div class=\"rel-item\"><span class=\"badge badge-green\">已收敛 READY</span> <strong>场景 {}</strong> → <code>{}</code>（{} 个可能世界一致）</div>",
                        escape_html(&ue.use_name),
                        escape_html(&vals.join(", ")),
                        surviving_worlds.len()
                    ));
                }
                EvalStatus::Conflict(ca) => {
                    html.push_str(&format!(
                        "<div class=\"crack-card-red\"><div class=\"rel-head\"><span class=\"badge badge-red\">证据冲突 CONFLICT</span><strong>场景 {} 存在不可同时成立的证据</strong></div>",
                        escape_html(&ue.use_name)
                    ));
                    if !ca.muses.is_empty() {
                        let mus_txt: Vec<String> = ca
                            .muses
                            .iter()
                            .take(3)
                            .map(|m| format!("[{}]", m.join(", ")))
                            .collect();
                        html.push_str(&format!(
                            "<div class=\"rel-meta\">最小冲突核 (MUS)：<code>{}</code></div>",
                            escape_html(&mus_txt.join("；"))
                        ));
                    }
                    if !ca.mcses.is_empty() {
                        let mcs_txt: Vec<String> = ca
                            .mcses
                            .iter()
                            .take(3)
                            .map(|m| format!("撤回 [{}]", m.join(", ")))
                            .collect();
                        html.push_str(&format!(
                            "<div class=\"rel-meta\">最小修复方案 (MCS)：{}</div>",
                            escape_html(&mcs_txt.join(" 或 "))
                        ));
                    }
                    if let Some(ref rv) = ca.robust_value {
                        let vals: Vec<String> = rv.iter().map(|(k, v)| format!("{k}={v}")).collect();
                        html.push_str(&format!(
                            "<div class=\"rel-meta\">冲突不变共识：所有修复路径均一致得出 <code>{}</code></div>",
                            escape_html(&vals.join(", "))
                        ));
                    }
                    html.push_str("</div>");
                }
                EvalStatus::Breakdown {
                    classes,
                    witness_pair,
                    ..
                } => {
                    html.push_str(&format!(
                        "<div class=\"crack-card\"><div class=\"rel-head\"><span class=\"badge badge-amber\">尚未分辨 BREAKDOWN</span><strong>场景 {} 仍存在 {} 种互斥结论</strong></div>",
                        escape_html(&ue.use_name),
                        classes.len()
                    ));
                    html.push_str(&format!(
                        "<div class=\"rel-meta\">代表性分歧世界：<code>{}</code> vs <code>{}</code></div>",
                        escape_html(&witness_pair.0),
                        escape_html(&witness_pair.1)
                    ));
                    if let Ok(plan) = inquire_adaptive(prog, hist, u_spec, Strategy::Auto) {
                        match &plan.root {
                            PlanNode::Ask {
                                probe,
                                expected_cost,
                                ..
                            } => {
                                html.push_str(&format!(
                                    "<div class=\"rel-meta\"><strong>下一步最省力分辨探针：</strong>先查 <code>{}</code>（期望代价 {:.1}，策略 {}）</div>",
                                    escape_html(probe),
                                    expected_cost,
                                    escape_html(&plan.strategy_used)
                                ));
                            }
                            PlanNode::Indistinguishable { worlds, .. } => {
                                html.push_str(&format!(
                                    "<div class=\"rel-meta\"><strong>不可分辨边界 (INDISTINGUISHABLE)：</strong>现有探针无法区分 <code>{}</code>，需补充新观测手段或由委托人直接拍板。</div>",
                                    escape_html(&worlds.join(", "))
                                ));
                            }
                            PlanNode::Resolved { .. } => {}
                        }
                    }
                    html.push_str("</div>");
                }
                EvalStatus::Unsupported { missing } => {
                    html.push_str(&format!(
                        "<div class=\"crack-card\"><span class=\"badge badge-amber\">缺少关键信息 UNSUPPORTED</span> <strong>场景 {}</strong> 缺少属性：<code>{}</code></div>",
                        escape_html(&ue.use_name),
                        escape_html(&missing.join(", "))
                    ));
                }
            }
            if let CommitStatus::Stale {
                commit_id,
                actor,
                reason,
            } = &ue.commit_status
            {
                html.push_str(&format!(
                    "<div class=\"rel-meta\" style=\"color:var(--red-fg);\">⚠ 历史人工确认 <code>{}</code>（{}）已过期：{}</div>",
                    escape_html(commit_id),
                    escape_html(actor),
                    escape_html(reason)
                ));
            }
        }
        html.push_str("</section>\n");
    }

    // 7. Historicity Trail (`tobe changed`, `broke`, `commit`) — rendered whenever real history exists
    if has_historicity {
        html.push_str("<section class=\"card\"><h2>历史演进与现实反馈轨迹（目标变更 · 现实破损 · 人工签认）</h2>");
        for tb in &report.tobes {
            if tb.change_count > 0 {
                html.push_str(&format!(
                    "<div class=\"timeline-item\"><span class=\"badge badge-amber\">目标已演进 ×{}</span> <strong>{}</strong><div class=\"rel-meta\">最初表述：{}<br>最近变更缘由：{}</div></div>",
                    tb.change_count,
                    escape_html(&tb.current_text),
                    escape_html(&tb.original_text),
                    escape_html(tb.latest_change_because.as_deref().unwrap_or("（未填）"))
                ));
            }
        }
        for b in &prog.brokes {
            html.push_str(&format!(
                "<div class=\"timeline-item\"><span class=\"badge badge-red\">现实破损 broke</span> 关系 <code>{}</code>：{} <span class=\"rel-meta\">（记录人：{}）</span></div>",
                escape_html(&b.relation),
                escape_html(&b.description),
                escape_html(b.by.as_deref().unwrap_or("未具名"))
            ));
        }
        for c in &hist.commits {
            let note_str = prog
                .events
                .iter()
                .find_map(|e| match &e.kind {
                    praxis_kernel::ir::EventKind::Commit { note, .. } if e.id == c.event_id => {
                        note.as_deref()
                    }
                    _ => None,
                })
                .map(|n| format!(" —— {}", escape_html(n)))
                .unwrap_or_default();
            let status_badge = if !c.active {
                "<span class=\"badge badge-amber\">已撤回 commit</span>"
            } else {
                "<span class=\"badge badge-green\">人工签认 commit</span>"
            };
            html.push_str(&format!(
                "<div class=\"timeline-item\">{} <code>{}</code> 由 <strong>{}</strong> 在 <code>{}</code> 上确认{}</div>",
                status_badge,
                escape_html(&c.event_id),
                escape_html(&c.actor),
                escape_html(&c.use_name),
                note_str
            ));
        }
        html.push_str("</section>\n");
    }

    // 8. Readable Inline SVG Pillar Overview Map (wider cards; no forbids glob wall unless violated)
    if !report.tobes.is_empty() {
        let p_count = report.tobes.len().max(1);
        let card_w = 248usize;
        let gap = 14usize;
        let svg_w = (p_count * (card_w + gap) + gap).max(760);
        let svg_h = 128usize;

        html.push_str("<section class=\"card\"><h2>核心支柱健康总览（点击支柱直接定位）</h2><div class=\"svg-box\">");
        html.push_str(&format!(
            "<svg viewBox=\"0 0 {svg_w} {svg_h}\" width=\"100%\" style=\"max-width:{svg_w}px;height:auto;\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Praxis 核心支柱健康图\">"
        ));
        html.push_str("<text x=\"14\" y=\"20\" font-size=\"12\" font-weight=\"700\" fill=\"currentColor\" opacity=\"0.75\">委托人核心支柱（按实证状态着色；底层架构禁越规则已收折至底部审计附录）</text>");

        for (idx, tb) in report.tobes.iter().enumerate() {
            let x = gap + idx * (card_w + gap);
            let y = 32usize;
            let p_rels: Vec<&RelationEval> = report
                .relations
                .iter()
                .filter(|r| r.relation.under == tb.id)
                .collect();
            let p_total = p_rels.len();
            let p_held = p_rels.iter().filter(|r| r.status.is_held()).count();
            let p_red = p_rels.iter().any(|r| {
                matches!(
                    r.status,
                    RelationStatus::Broken { .. }
                        | RelationStatus::Violated { .. }
                        | RelationStatus::Conflict { .. }
                        | RelationStatus::Blocked { .. }
                )
            });
            let (fill, stroke, fg, status_txt) = if p_red {
                ("#fef2f2", "#ef4444", "#991b1b", "存在破损/阻断")
            } else if p_held < p_total || p_total == 0 {
                ("#fffbeb", "#f59e0b", "#92400e", "存在留白/待定")
            } else {
                ("#ecfdf5", "#10b981", "#065f46", "已全保住")
            };
            let title_short = truncate_chars(&tb.current_text, 18);
            let sub_short = if tb.current_text.chars().count() > 18 {
                truncate_chars(
                    &tb.current_text.chars().skip(18).collect::<String>(),
                    19,
                )
            } else {
                String::new()
            };
            html.push_str(&format!(
                "<g style=\"cursor:pointer\" onclick=\"focusPillar('{}')\">\
                 <rect x=\"{x}\" y=\"{y}\" width=\"{card_w}\" height=\"84\" rx=\"10\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1.8\"/>\
                 <text x=\"{}\" y=\"{}\" font-size=\"11\" font-weight=\"700\" fill=\"{fg}\">支柱 {} · {status_txt} ({p_held}/{p_total})</text>\
                 <text x=\"{}\" y=\"{}\" font-size=\"12\" font-weight=\"600\" fill=\"#0f172a\">{}</text>\
                 <text x=\"{}\" y=\"{}\" font-size=\"11\" fill=\"#334155\">{}</text>\
                 </g>",
                escape_html(&tb.id),
                x + 12,
                y + 22,
                idx + 1,
                x + 12,
                y + 46,
                escape_html(&title_short),
                x + 12,
                y + 66,
                escape_html(&sub_short),
            ));
        }
        html.push_str("</svg></div></section>\n");
    }

    // 9. Collapsible Pillars (Progressive Drill-Down)
    html.push_str("<section class=\"card\"><h2>核心支柱逐层下钻（点击任意支柱或条目展开技术取证）</h2>");
    html.push_str("<div class=\"filter-bar\"><button class=\"filter-btn active\" onclick=\"filterPillars('all', this)\">全部支柱</button><button class=\"filter-btn\" onclick=\"filterPillars('gaps', this)\">仅看有缺口支柱</button><button class=\"filter-btn\" onclick=\"toggleAllPillars(true)\">全部展开</button><button class=\"filter-btn\" onclick=\"toggleAllPillars(false)\">全部折叠</button></div>");

    for (idx, tb) in report.tobes.iter().enumerate() {
        let mut p_rels: Vec<&RelationEval> = report
            .relations
            .iter()
            .filter(|r| r.relation.under == tb.id)
            .collect();
        p_rels.sort_by_key(|r| (r.status.sort_priority(), r.relation.line));
        let p_total = p_rels.len();
        let p_held = p_rels.iter().filter(|r| r.status.is_held()).count();
        let has_gap = p_held < p_total || p_total == 0;
        let badge_cls = if p_rels.iter().any(|r| {
            matches!(
                r.status,
                RelationStatus::Broken { .. }
                    | RelationStatus::Violated { .. }
                    | RelationStatus::Conflict { .. }
                    | RelationStatus::Blocked { .. }
            )
        }) {
            "badge-red"
        } else if has_gap {
            "badge-amber"
        } else {
            "badge-green"
        };
        let open_attr = if has_gap { " open" } else { "" };
        let gap_flag = if has_gap { "1" } else { "0" };
        let commit_pill = if tb.has_human_commit {
            " · <span class=\"badge badge-green\">人已签认</span>"
        } else {
            ""
        };

        html.push_str(&format!(
            "<details class=\"pillar\" id=\"pillar-{}\" data-has-gap=\"{gap_flag}\"{open_attr}><summary><span>支柱 {}：{}{}</span><span class=\"badge {badge_cls}\">{p_held}/{p_total} 已保住</span></summary><div class=\"pillar-body\">",
            escape_html(&tb.id),
            idx + 1,
            escape_html(&tb.current_text),
            commit_pill
        ));
        for r in p_rels {
            render_html_relation_item(&mut html, prog, r, &latest_mut_by_subject);
        }
        html.push_str("</div></details>\n");
    }
    html.push_str("</section>\n");

    // 10. Layer 3B Collapsible Forensic & Historicity Operations Drawer (Default Closed)
    html.push_str("<section class=\"card\"><details><summary style=\"cursor:pointer;font-weight:700;\">技术审计附录与历史记录命令（verdict.axioms · forbids · 防篡改指纹 · 现实反馈命令，默认折叠）</summary><div style=\"margin-top:14px;\">");
    html.push_str(&format!(
        "<p class=\"rel-meta\"><code>kernel_version=0.6.0</code> · <code>kernel_build_id={}</code> · <code>kernel_checked={}</code> · <code>clean={}</code> · <code>pins={}</code> · <code>git_base={}</code> · <code>obs_log={}</code> · <code>breakable_assumptions={}/{}</code></p>",
        escape_html(praxis_kernel::PRAXIS_KERNEL_BUILD_ID),
        report.kernel_checked,
        report.clean,
        escape_html(&report.pin_status),
        escape_html(&report.git_base_status),
        escape_html(&report.obs_log_status),
        breakable_count,
        report.numbered_assumptions.len(),
    ));

    // Quick human historicity commands
    let sample_rel = report
        .relations
        .first()
        .map(|r| r.relation.id.as_str())
        .unwrap_or("<relation_id>");
    let sample_tobe = report
        .tobes
        .first()
        .map(|t| t.id.as_str())
        .unwrap_or("<tobe_id>");
    html.push_str("<h3>委托人历史反馈命令（仅追加事件，绝不静默重锁 .pins）</h3>");
    html.push_str(&format!(
        "<div class=\"tech-grid\">\
         <div>记录现实破损：<code>praxis record-broke {} --relation {} --by owner --what &quot;描述现实中哪里坏了&quot;</code></div>\
         <div>演进核心目标：<code>praxis change-tobe {} --tobe {} --by owner --text &quot;新目标表述&quot; --because &quot;变更原因&quot;</code></div>\
         <div>委托人现实签认：<code>praxis commit {} --on {} --by owner --note &quot;现场实测确认合用&quot;</code></div>\
         </div>",
        escape_html(spec_label),
        escape_html(sample_rel),
        escape_html(spec_label),
        escape_html(sample_tobe),
        escape_html(spec_label),
        escape_html(sample_tobe),
    ));

    if !prog.forbids.is_empty() {
        let f_viol = vet.map(|v| v.forbid_violations.len()).unwrap_or(0);
        let f_status = if f_viol == 0 {
            "<span class=\"badge badge-green\">隔离正常 (0 违规)</span>".to_string()
        } else {
            format!("<span class=\"badge badge-red\">隔离违规 ({f_viol} 处)</span>")
        };
        html.push_str(&format!(
            "<h3>架构禁越边界（forbids 隔离规则） {}</h3><table><thead><tr><th>规则 ID</th><th>禁止方向</th><th>原因</th></tr></thead><tbody>",
            f_status
        ));
        for fr in &prog.forbids {
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td><code>{}</code> → <code>{}</code></td><td>{}</td></tr>",
                escape_html(&fr.id),
                escape_html(&fr.from.join(", ")),
                escape_html(&fr.to.join(", ")),
                escape_html(&fr.reason)
            ));
        }
        html.push_str("</tbody></table>");
    }

    if let Some(v) = vet {
        html.push_str(&format!(
            "<h3>仓级体检摘要（praxis vet）</h3><p class=\"rel-meta\">源码覆盖：{}/{} ({}%) · 未覆盖文件 {}（其中生产代码 {}）· 漏管本地引用 {} · 禁越违规 {}</p>",
            v.covered_source_files,
            v.total_source_files,
            v.scope_coverage_pct,
            v.uncovered_files.len(),
            prod_uncovered.len(),
            v.unscoped_imports.len(),
            v.forbid_violations.len()
        ));
    }

    html.push_str("<h3>编号信任边界假设（带 † 项可被代理投机利用）</h3><table><thead><tr><th>编号</th><th>类别</th><th>对象</th><th>说明</th><th>可被破坏方式</th></tr></thead><tbody>");
    for ax in &report.numbered_assumptions {
        let row_badge = if ax.agent_exploitable {
            "badge-amber"
        } else {
            "badge-muted"
        };
        html.push_str(&format!(
            "<tr><td><span class=\"badge {row_badge}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            escape_html(&ax.display_id()),
            escape_html(ax.category),
            escape_html(&ax.entity),
            escape_html(&ax.summary),
            escape_html(&ax.breakable_by),
        ));
    }
    html.push_str("</tbody></table></div></details></section>\n");

    let spec_js_esc = escape_html(spec_label).replace('\\', "\\\\").replace('\'', "\\'");
    html.push_str(&format!(
        r#"</div>
<script>
var PRAXIS_SPEC = '{spec_js_esc}';
function focusPillar(id) {{
  var el = document.getElementById('pillar-' + id);
  if (!el) return;
  el.classList.remove('hidden');
  el.open = true;
  el.scrollIntoView({{ behavior: 'smooth', block: 'start' }});
}}
function filterPillars(mode, btn) {{
  var btns = document.querySelectorAll('.filter-btn');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  var list = document.querySelectorAll('details.pillar');
  for (var j = 0; j < list.length; j++) {{
    var p = list[j];
    if (mode === 'gaps') {{
      var g = p.getAttribute('data-has-gap') === '1';
      p.classList.toggle('hidden', !g);
      if (g) p.open = true;
    }} else {{
      p.classList.remove('hidden');
    }}
  }}
}}
function toggleAllPillars(openState) {{
  var list = document.querySelectorAll('details.pillar');
  for (var i = 0; i < list.length; i++) list[i].open = openState;
}}
function updateHbDecision(aid) {{
  var sel = document.querySelector('input[name="hb-opt-' + aid + '"]:checked');
  var choiceEl = document.getElementById('hb-choice-' + aid);
  var dec = sel ? sel.value : (choiceEl ? choiceEl.value.trim() : '');
  var whyEl = document.getElementById('hb-why-' + aid);
  var why = whyEl ? whyEl.value.trim() : '';
  var esc = function(s) {{ return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"'); }};
  var cmd = 'praxis apply-decision ' + PRAXIS_SPEC + ' --ask ' + aid + ' --by owner --decision "' + esc(dec) + '"';
  if (why) cmd += ' --why "' + esc(why) + '"';
  var out = document.getElementById('hb-cmd-' + aid);
  if (out) out.textContent = cmd;
}}
function copyHbDecision(aid, btn) {{
  var out = document.getElementById('hb-cmd-' + aid);
  if (!out) return;
  var txt = out.textContent;
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(function() {{
      btn.textContent = '已复制';
      setTimeout(function() {{ btn.textContent = '复制拍板命令'; }}, 1500);
    }});
  }}
}}
</script>
</body>
</html>
"#
    ));
    html
}

fn render_html_relation_item(
    html: &mut String,
    prog: &Program,
    r: &RelationEval,
    latest_mut_by_subject: &BTreeMap<&str, &MutationWitnessMeta>,
) {
    let badge_cls = status_badge_class(&r.status);
    let tag = expected_status_tag(&r.status);
    let mod_text = match &r.status {
        RelationStatus::Held {
            strongest_modality,
            ever_broke,
            ..
        } => {
            if *ever_broke {
                format!(
                    "{} · {}（历史曾破损，后经新核验覆盖）",
                    strongest_modality.human_label_zh(),
                    r.honest_tier.human_label_zh()
                )
            } else {
                format!(
                    "{} · {}",
                    strongest_modality.human_label_zh(),
                    r.honest_tier.human_label_zh()
                )
            }
        }
        RelationStatus::Broken { latest_broke } => {
            format!("现实破损记录：{}", latest_broke.description)
        }
        RelationStatus::Blocked { root_cause_chain } => {
            format!("上游传导根因：{}", root_cause_chain.join(" -> "))
        }
        RelationStatus::NeedsReread { change_because, .. } => {
            format!("目标变更缘由：{}", change_because)
        }
        RelationStatus::VagueUndecided {
            distinguishing_scenario,
            ..
        } => distinguishing_scenario
            .clone()
            .unwrap_or_else(|| "边界模糊，待委托人拍板".to_string()),
        _ => r.honest_tier.human_label_zh().to_string(),
    };

    // Collect mutation witness badge if any bound subject has mutation results.
    let mut mut_badge = String::new();
    for c in &r.active_claims {
        if let Some(ref sid) = c.subject {
            if let Some(mw) = latest_mut_by_subject.get(sid.as_str()) {
                let pct = compute_kill_ratio_pct(mw);
                let cls = if mw.survived == 0 && mw.tested > 0 {
                    "badge-green"
                } else if pct < 30 {
                    "badge-red"
                } else {
                    "badge-amber"
                };
                mut_badge = format!(
                    " <span class=\"badge {cls}\">变异杀伤 {pct}% ({}/{})</span>",
                    mw.killed, mw.tested
                );
                break;
            }
        }
    }

    html.push_str("<div class=\"rel-item\">");
    html.push_str(&format!(
        "<div class=\"rel-head\"><span class=\"badge {badge_cls}\">{}</span>{mut_badge}<span class=\"rel-stmt\">{}</span></div>",
        escape_html(tag),
        escape_html(&r.relation.statement)
    ));
    html.push_str(&format!(
        "<div class=\"rel-cancel\">若取消此条会发生什么：{}</div>",
        escape_html(&r.relation.cancel)
    ));
    html.push_str(&format!(
        "<div class=\"rel-meta\">核验强度：{}</div>",
        escape_html(&mod_text)
    ));

    // Technical evidence drawer (tucked cleanly so non-engineers only see it if they click)
    html.push_str("<details class=\"tech\"><summary>技术取证与源码范围</summary><div class=\"tech-grid\">");
    html.push_str(&format!(
        "<div>relation_id: <code>{}</code> | source: {}</div>",
        escape_html(&r.relation.id),
        escape_html(r.relation.source.as_deref().unwrap_or("（核验方代拟）"))
    ));
    if !r.relation.depends.is_empty() {
        html.push_str(&format!(
            "<div>depends: <code>{}</code></div>",
            escape_html(&r.relation.depends.join(", "))
        ));
    }
    for c in &r.active_claims {
        let mut parts = vec![
            format!("claim={}", c.id),
            format!("modality={}", c.modality.as_str()),
            format!("verdict={}", c.verdict.as_str()),
        ];
        if let Some(h) = &c.obs_hash {
            parts.push(format!("obs_hash={h}"));
        }
        if let Some(sr) = &c.seen_red {
            parts.push(format!("seen_red={sr}"));
        }
        if let Some(rev) = &c.rev {
            parts.push(format!("rev={rev}"));
        }
        html.push_str(&format!(
            "<div>{}</div>",
            escape_html(&parts.join(" · "))
        ));
        if let Some(sid) = &c.subject {
            if let Some(subj) = prog.subject(sid) {
                if !subj.scope.is_empty() {
                    html.push_str(&format!(
                        "<div>scope ({}): <code>{}</code></div>",
                        escape_html(&subj.id),
                        escape_html(&subj.scope.join(", "))
                    ));
                }
            }
        }
    }
    html.push_str("</div></details></div>");
}

