//! Module 7 (`render`): P6 Outbound Deformalized Human Handback (Circumspection / 寻视 Layer).
//!
//! Design discipline (`docs/THEORY.md` Sections 3.3, 4.1, 4.2, 5.2):
//! 1. First-glance verdict opens immediately with the human's `to be` and any unheld/broken relations.
//! 2. NEVER declares "done" / "realized" ("保住了 ≠ 成了"): at strongest, certifies which relations
//!    currently hold within their stated evidential strength.
//! 3. Zero internal formal/tool jargon in the default human-facing body (SSoT `explain.jargon = 0`).
//! 4. Practical breakdown (`broke`) surfaces FIRST; verifier-proposed relations without human `source`
//!    are flagged openly; every open `ask` is separated into a dedicated human-decision block.
//! 5. Compact by default to prevent the 3.27x verbosity pathology seen in historical `use-02`;
//!    formal provenance, `axioms` trust ledger, and MUS/MCS details fold behind `--full`.

use crate::eval::{eval_all, EvalStatus};
use crate::history::ResolvedHistory;
use crate::ir::{Modality, Program};
use crate::praxis::{PraxisReport, RelationEval, RelationStatus};

/// Render the human-facing circumspection handback.
/// - `full = false`: compact default view in pure activity language (zero internal jargon).
/// - `full = true`: appends the trust-boundary ledger (`axioms`), jargon diagnostics,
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

    // 1. Opening first-glance verdict sentence (one crisp line per primary `tobe` or aggregate).
    out.push(render_opening_verdict(report));

    // 2. Relations sorted by urgency: Broken -> Violated -> Conflict -> NeedsReread -> Unheld/Sorry -> Held (ever-broke first).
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

    // 3. Dedicated human-decision block (`ask` — leaping-ahead, never leaping-in).
    let open_asks = report.open_asks();
    if !open_asks.is_empty() {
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
    }

    // 4. Explicit disclosure if there are unverified holes / verifier-proposed items.
    let proposed_count = report.relations.iter().filter(|r| r.verifier_proposed).count();
    let hole_count = report
        .axioms
        .iter()
        .filter(|a| a.category == "UNBOUND_HOLE_OR_SORRY")
        .count();
    if proposed_count > 0 || hole_count > 0 {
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
        out.push(format!("边界提醒：{}。", notes.join("；")));
    }

    // 5. Optional `--full` technical & trust-boundary appendix (folded away from default view).
    if full {
        out.push(String::new());
        out.push("---".to_string());
        out.push("信任边界清单（内核无法代为核验的世界对应，对应 Lean axioms）：".to_string());
        if report.axioms.is_empty() {
            out.push("- （无未核验信任假设）".to_string());
        } else {
            for ax in &report.axioms {
                out.push(format!("- [{}] {}: {}", ax.category, ax.entity, ax.detail));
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
                    EvalStatus::Conflict(ref c) => format!(
                        "证据冲突（{} 组极小冲突核）",
                        c.muses.len()
                    ),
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
    let reread: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::NeedsReread { .. }))
        .map(|r| r.relation.statement.as_str())
        .collect();
    let unheld: Vec<&str> = report
        .relations
        .iter()
        .filter(|r| matches!(r.status, RelationStatus::Unheld | RelationStatus::SorryOrHole { .. }))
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
    if !reread.is_empty() {
        return format!(
            "目标已调整为{}，原有 {} 条基本关系（{}）须按新的当下重新核验，当前不能沿用旧结论{}。",
            tobe_phrase,
            reread.len(),
            reread.join("；"),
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
        return format!("围绕{}，尚未建立任何可核验的基本关系{}。", tobe_phrase, ask_suffix);
    }

    // All relations held — still strictly distinguish "保住了" from "成了"!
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
        RelationStatus::NeedsReread { change_because, .. } => format!(
            "- [目标已变，待重读]{} {} —— 变更缘由：{}",
            origin_tag, r.relation.statement, change_because
        ),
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
                "- [已保住]{} {} —— {}{}",
                origin_tag,
                r.relation.statement,
                strongest_modality.human_label_zh(),
                broke_note
            )
        }
    }
}
