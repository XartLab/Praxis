//! Non-TCB helpers extracted outside `praxis-kernel`:
//! - `PX 0.6` Possibility-Space Scale human-readable text rendering & `PX 0.4` finite-world unfolding bridge
//! - Pre-edit file contract query & text/JSON formatters (`contract_for_file`, `contract_to_text`, `contract_to_json`)

use praxis_kernel::eval::{eval_use, EvalStatus};
use praxis_kernel::gate::downstream_dependents;
use praxis_kernel::history::ResolvedHistory;
use praxis_kernel::inquire::{inquire_adaptive, Strategy};
use praxis_kernel::ir::{escape_str, Modality, Program, UseSpec};
use praxis_kernel::praxis::{PraxisReport, RelationStatus};
use praxis_kernel::scale::{
    GroundOrigin, ObservedPossibility, OriginKind, PossibilityState, ProbeTier, ReferenceStance,
    ScaleEntry, ScaleReport,
};
use std::collections::{BTreeMap, BTreeSet};

/// Mode 1 Bridge: Lift a `PX 0.4` finite-world `use` + `inquire` partition directly into
/// `PX 0.6` `ScaleEntry` readings (`Unset` left pan -> `Unfolded:Open` / `DarkHorizon`).
pub fn unfold_use_into_scale_entries(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> Vec<ScaleEntry> {
    let mut out = Vec::new();
    let eval_res = eval_use(prog, hist, u);

    match eval_res.status {
        EvalStatus::Unsupported { missing } => {
            out.push(ScaleEntry {
                prop_id: format!("unfold_{}", u.name),
                description: format!("Unfold use '{}' (ask={})", u.name, u.ask.join(",")),
                stance: ReferenceStance::Unset,
                origin: GroundOrigin {
                    kind: OriginKind::UnfoldedSweep,
                    source_ref: format!("use:{}", u.name),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Unprobed,
                    modality: Modality::Sorry,
                    witness: format!("missing capabilities: {}", missing.join(", ")),
                    calibrated: false,
                    circular: false,
                    tier: ProbeTier::Tier0,
                    horizon_note: Some(format!("missing capabilities: {}", missing.join(", "))),
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: format!("inquire:{}", u.name),
            });
        }
        EvalStatus::Conflict(ca) => {
            let mus_summary: Vec<String> = ca
                .muses
                .iter()
                .map(|m| format!("[{}]", m.join(", ")))
                .collect();
            let mcs_summary: Vec<String> = ca
                .mcses
                .iter()
                .map(|m| format!("[{}]", m.join(", ")))
                .collect();
            let robust_note = ca.robust_value.as_ref().map(|rv| {
                let pairs: Vec<String> = rv.iter().map(|(k, v)| format!("{k}={v}")).collect();
                format!("; MCS-robust={}", pairs.join(", "))
            });
            out.push(ScaleEntry {
                prop_id: format!("unfold_{}", u.name),
                description: format!("Unfold use '{}' under world conflict", u.name),
                stance: ReferenceStance::Unset,
                origin: GroundOrigin {
                    kind: OriginKind::UnfoldedSweep,
                    source_ref: format!("use:{}", u.name),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Unprobed,
                    modality: Modality::Sorry,
                    witness: format!(
                        "0 surviving worlds; MUS={}; MCS={}{}",
                        mus_summary.join(" | "),
                        mcs_summary.join(" | "),
                        robust_note.unwrap_or_default()
                    ),
                    calibrated: false,
                    circular: false,
                    tier: ProbeTier::Tier0,
                    horizon_note: Some("world conflict requires MUS resolution".to_string()),
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: format!("inquire:{}", u.name),
            });
        }
        EvalStatus::Ready {
            value,
            surviving_worlds,
            ..
        } => {
            let val_str: Vec<String> = value.iter().map(|(k, v)| format!("{k}={v}")).collect();
            out.push(ScaleEntry {
                prop_id: format!("unfold_{}", u.name),
                description: format!("Unfolded equivalence class for use '{}'", u.name),
                stance: ReferenceStance::Unset,
                origin: GroundOrigin {
                    kind: OriginKind::UnfoldedSweep,
                    source_ref: format!("use:{}", u.name),
                    ai_assembled: false,
                },
                observed: ObservedPossibility {
                    state: PossibilityState::Open,
                    modality: Modality::Model,
                    witness: format!(
                        "EquivClass(unique, {} surviving world(s)): {}",
                        surviving_worlds.len(),
                        val_str.join(", ")
                    ),
                    calibrated: true,
                    circular: false,
                    tier: ProbeTier::Tier0,
                    horizon_note: None,
                },
                prior: None,
                ablation: None,
                ever_broke: None,
                probe_spec: format!("inquire:{}", u.name),
            });
        }
        EvalStatus::Breakdown { classes, .. } => {
            let plan = inquire_adaptive(prog, hist, u, Strategy::Auto).ok();
            let has_indist = plan
                .as_ref()
                .map(|p| p.has_indistinguishable_leaf)
                .unwrap_or(false);
            let horizon = if has_indist {
                Some("inquire planner detected Indistinguishable equivalence classes under current probes".to_string())
            } else {
                None
            };
            for (idx, cls) in classes.iter().enumerate() {
                let val_str: Vec<String> = cls
                    .ask_values
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                out.push(ScaleEntry {
                    prop_id: format!("unfold_{}_class_{}", u.name, idx + 1),
                    description: format!(
                        "Unfolded behavioral branch {}/{} of use '{}'",
                        idx + 1,
                        classes.len(),
                        u.name
                    ),
                    stance: ReferenceStance::Unset,
                    origin: GroundOrigin {
                        kind: OriginKind::UnfoldedSweep,
                        source_ref: format!("use:{}", u.name),
                        ai_assembled: false,
                    },
                    observed: ObservedPossibility {
                        state: PossibilityState::Open,
                        modality: Modality::Model,
                        witness: format!(
                            "EquivClass({}): worlds=[{}]",
                            val_str.join(", "),
                            cls.world_ids.join(", ")
                        ),
                        calibrated: true,
                        circular: false,
                        tier: ProbeTier::Tier0,
                        horizon_note: horizon.clone(),
                    },
                    prior: None,
                    ablation: None,
                    ever_broke: None,
                    probe_spec: format!("inquire:{}:{}", u.name, idx + 1),
                });
            }
        }
    }

    out
}

/// Deterministic human-readable text rendering of a `ScaleReport` (zero traffic-light framing).
pub fn format_scale_report_text(report: &ScaleReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "PX {} Possibility-Space Scale Report (kernel_checked={}, tamper={}, pin_status={})",
        report.kernel_version, report.kernel_checked, report.tamper_detected, report.pin_status
    ));
    lines.push(format!("kernel_build_id: {}", report.kernel_build_id));
    if !report.summary_counts.is_empty() {
        let parts: Vec<String> = report
            .summary_counts
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        lines.push(format!("readings_summary: {}", parts.join(", ")));
    }
    lines.push(String::new());

    for r in &report.readings {
        lines.push(format!(
            "[{}] {}  ({} -> {}, tier={})",
            r.reading.as_str(),
            r.prop_id,
            r.stance.as_str(),
            r.observed.as_str(),
            r.tier.as_str()
        ));
        if !r.description.is_empty() {
            lines.push(format!("  desc: {}", r.description));
        }
        lines.push(format!(
            "  ground.origin:      {}{}",
            r.ground_origin.display(),
            if r.ground_origin.ai_assembled {
                " [A† ai_assembled]"
            } else {
                ""
            }
        ));
        lines.push(format!("  ground.modality:    {}", r.ground_modality.as_str()));
        lines.push(format!("  ground.support:     {}", r.ground_support.display()));
        lines.push(format!(
            "  ground.historicity: {}",
            r.ground_historicity.display()
        ));
        if !r.witness.is_empty() {
            lines.push(format!("  witness:            {}", r.witness));
        }
        if let Some(pc) = &r.phase_collision {
            lines.push(format!(
                "  phase_collision:    {} | MUS=[{}]",
                pc.kind,
                pc.mus.join(", ")
            ));
            if let Some(ps) = &pc.prior_support {
                lines.push(format!("  prior_t1_support:   {}", ps.display()));
            }
            if !pc.mcs_preserved.is_empty() {
                lines.push(format!(
                    "  mcs_preserved:      [{}]",
                    pc.mcs_preserved.join(", ")
                ));
            }
            lines.push(format!(
                "  resolution:         {}",
                pc.resolution_options.join(" OR ")
            ));
        }
        for v in &r.hard_violations {
            lines.push(format!("  HARD_VIOLATION:     {}", v.display()));
        }
    }

    if !report.assumptions.is_empty() {
        lines.push(String::new());
        lines.push("[exogenous_assumptions]".to_string());
        for a in &report.assumptions {
            lines.push(format!(
                "- {} [{}|{}] {} — {}",
                a.display_id(),
                a.category,
                a.calibration.as_str(),
                a.entity,
                a.summary
            ));
        }
    }

    lines.join("\n")
}

/// One relation entry in a pre-edit file contract report (`praxis contract --file <path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRelation {
    pub relation_id: String,
    pub under_tobe: String,
    pub claim_text: String,
    pub status_tag: String,
    pub honest_tier: String,
    pub subject_ids: Vec<String>,
    pub downstream_relations: Vec<String>,
    pub rejected_alternatives: Vec<String>,
}

/// Pre-edit contract report showing all subjects, anchors, forbids, relations, blast radius, and commands covering a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractReport {
    pub target_file: String,
    pub matched_subjects: Vec<String>,
    pub bound_anchors: Vec<(String, String)>,
    pub forbid_rules: Vec<(String, String)>,
    pub relations: Vec<ContractRelation>,
    pub run_commands: Vec<(String, String)>,
}

fn normalize_contract_path(p: &str) -> String {
    let mut s = p.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s
}

/// Pure zero-I/O pre-edit contract query (`praxis contract <file.px> --file <path>`).
pub fn contract_for_file(
    prog: &Program,
    report: &PraxisReport,
    target_file: &str,
    subject_files: &BTreeMap<String, Vec<String>>,
) -> ContractReport {
    let norm_target = normalize_contract_path(target_file);
    let mut matched_subjects = Vec::new();
    let mut matched_set = BTreeSet::new();
    let mut bound_anchors = Vec::new();
    let mut run_commands = Vec::new();

    for s in &prog.subjects {
        let mut hit = false;
        let mut s_anchors = Vec::new();
        for a in &s.anchors {
            if let Ok(spec) = praxis_kernel::anchor_core::parse_anchor_spec(a) {
                if normalize_contract_path(&spec.rel_path) == norm_target {
                    hit = true;
                    s_anchors.push((s.id.clone(), a.clone()));
                }
            }
        }
        if !hit {
            if let Some(files) = subject_files.get(&s.id) {
                if files
                    .iter()
                    .any(|f| normalize_contract_path(f) == norm_target)
                {
                    hit = true;
                }
            }
        }
        if !hit {
            if let Some(art) = &s.artifact {
                if normalize_contract_path(art) == norm_target {
                    hit = true;
                }
            }
        }
        if !hit {
            if s.scope
                .iter()
                .any(|pat| normalize_contract_path(pat) == norm_target)
            {
                hit = true;
            }
        }
        if hit && matched_set.insert(s.id.clone()) {
            matched_subjects.push(s.id.clone());
            bound_anchors.extend(s_anchors);
            if let Some(cmd) = &s.run {
                run_commands.push((s.id.clone(), cmd.clone()));
            }
        }
    }

    let mut forbid_rules = Vec::new();
    for fr in &prog.forbids {
        if fr
            .from
            .iter()
            .any(|pat| praxis_kernel::guards::path_matches_rule_pattern(&norm_target, pat))
        {
            forbid_rules.push((
                fr.id.clone(),
                format!(
                    "{} -/> {} ({})",
                    fr.from.join(", "),
                    fr.to.join(", "),
                    fr.reason
                ),
            ));
        }
    }

    let mut relations = Vec::new();
    for re in &report.relations {
        let mut rel_subjects = Vec::new();
        for c in &re.active_claims {
            if let Some(sid) = &c.subject {
                if matched_set.contains(sid) && !rel_subjects.contains(sid) {
                    rel_subjects.push(sid.clone());
                }
            }
        }
        if !rel_subjects.is_empty() {
            let downstream = downstream_dependents(prog, &re.relation.id);
            let status_tag = match &re.status {
                RelationStatus::Held { .. } => "HELD",
                RelationStatus::Broken { .. } => "BROKEN",
                RelationStatus::Violated { .. } => "VIOLATED",
                RelationStatus::Conflict { .. } => "CONFLICT",
                RelationStatus::Blocked { .. } => "BLOCKED",
                RelationStatus::VagueUndecided { .. } => "VAGUE_UNDECIDED",
                RelationStatus::NeedsReread { .. } => "NEEDS_REREAD",
                RelationStatus::SorryOrHole { .. } => "SORRY_OR_HOLE",
                RelationStatus::Unheld => "UNHELD",
                RelationStatus::Retired => "RETIRED",
            };
            relations.push(ContractRelation {
                relation_id: re.relation.id.clone(),
                under_tobe: re.relation.under.clone(),
                claim_text: re.relation.statement.clone(),
                status_tag: status_tag.to_string(),
                honest_tier: re.honest_tier.as_str().to_string(),
                subject_ids: rel_subjects,
                downstream_relations: downstream,
                rejected_alternatives: re.relation.rejected_alternatives.clone(),
            });
        }
    }

    ContractReport {
        target_file: norm_target,
        matched_subjects,
        bound_anchors,
        forbid_rules,
        relations,
        run_commands,
    }
}

pub fn contract_to_text(rep: &ContractReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!("CONTRACT FOR FILE: {}", rep.target_file));
    if rep.matched_subjects.is_empty() && rep.forbid_rules.is_empty() {
        lines.push("  (no declared subject or forbid rule covers this file)".to_string());
        return lines.join("\n");
    }
    if !rep.matched_subjects.is_empty() {
        lines.push(format!(
            "  Matched subjects ({}): {}",
            rep.matched_subjects.len(),
            rep.matched_subjects.join(", ")
        ));
    }
    if !rep.bound_anchors.is_empty() {
        lines.push(format!("  Bound anchors ({}):", rep.bound_anchors.len()));
        for (sid, a) in &rep.bound_anchors {
            lines.push(format!("    - {sid}: {a}"));
        }
    }
    if !rep.forbid_rules.is_empty() {
        lines.push(format!(
            "  Architecture forbids ({}):",
            rep.forbid_rules.len()
        ));
        for (fid, desc) in &rep.forbid_rules {
            lines.push(format!("    - {fid}: {desc}"));
        }
    }
    lines.push(format!("  Governed relations ({}):", rep.relations.len()));
    for r in &rep.relations {
        let down = if r.downstream_relations.is_empty() {
            String::new()
        } else {
            format!(" | downstream: {}", r.downstream_relations.join(", "))
        };
        lines.push(format!(
            "    - {} [{} | {}] (under {}, subjects: {}){}: {}",
            r.relation_id,
            r.status_tag,
            r.honest_tier,
            r.under_tobe,
            r.subject_ids.join(","),
            down,
            r.claim_text
        ));
        for rej in &r.rejected_alternatives {
            lines.push(format!("      REJECTED ALTERNATIVE (do not regress): {rej}"));
        }
    }
    if !rep.run_commands.is_empty() {
        lines.push("  Re-observe commands after editing:".to_string());
        for (sid, cmd) in &rep.run_commands {
            lines.push(format!("    - {sid}: {cmd}"));
        }
    }
    lines.join("\n")
}

pub fn contract_to_json(rep: &ContractReport) -> String {
    let subjects_j: Vec<String> = rep
        .matched_subjects
        .iter()
        .map(|s| format!("\"{}\"", escape_str(s)))
        .collect();
    let anchors_j: Vec<String> = rep
        .bound_anchors
        .iter()
        .map(|(sid, a)| {
            format!(
                "{{\"subject\":\"{}\",\"anchor\":\"{}\"}}",
                escape_str(sid),
                escape_str(a)
            )
        })
        .collect();
    let forbids_j: Vec<String> = rep
        .forbid_rules
        .iter()
        .map(|(fid, desc)| {
            format!(
                "{{\"id\":\"{}\",\"rule\":\"{}\"}}",
                escape_str(fid),
                escape_str(desc)
            )
        })
        .collect();
    let rels_j: Vec<String> = rep
        .relations
        .iter()
        .map(|r| {
            let sids: Vec<String> = r
                .subject_ids
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            let down: Vec<String> = r
                .downstream_relations
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            let rej: Vec<String> = r
                .rejected_alternatives
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            format!(
                "{{\"relation_id\":\"{}\",\"under_tobe\":\"{}\",\"claim_text\":\"{}\",\"status\":\"{}\",\"honest_tier\":\"{}\",\"subjects\":[{}],\"downstream_relations\":[{}],\"rejected_alternatives\":[{}]}}",
                escape_str(&r.relation_id),
                escape_str(&r.under_tobe),
                escape_str(&r.claim_text),
                escape_str(&r.status_tag),
                escape_str(&r.honest_tier),
                sids.join(","),
                down.join(","),
                rej.join(",")
            )
        })
        .collect();
    let cmds_j: Vec<String> = rep
        .run_commands
        .iter()
        .map(|(sid, cmd)| {
            format!(
                "{{\"subject\":\"{}\",\"run\":\"{}\"}}",
                escape_str(sid),
                escape_str(cmd)
            )
        })
        .collect();
    format!(
        "{{\"target_file\":\"{}\",\"matched_subjects\":[{}],\"bound_anchors\":[{}],\"forbid_rules\":[{}],\"relations\":[{}],\"run_commands\":[{}]}}",
        escape_str(&rep.target_file),
        subjects_j.join(","),
        anchors_j.join(","),
        forbids_j.join(","),
        rels_j.join(","),
        cmds_j.join(",")
    )
}
