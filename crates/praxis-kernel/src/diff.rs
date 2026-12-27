//! Bidirectional semantic refinement diff classifier (`praxis diff`).
//!
//! Directly inspired by SSoT's `cli/src/changes.ts`:
//! - Classifies every `tobe`, `relation`, `subject`, and `use` change into 10 exact semantic
//!   categories, strictly distinguishing full proof equivalence (`Equivalent`) from bounded
//!   or sampled evidence equivalence (`SampledEquivalent`).
//! - Computes transitive downstream `affected()` dependents ONLY for `Weakening`, `Breaking`,
//!   `Incomparable`, `Removed`, and `VagueAdded` changes.

use crate::gate::downstream_dependents;
use crate::ir::{escape_str, Determinacy, Modality, Program, Relation, Subject, Tobe, UseSpec};
use crate::praxis::{PraxisReport, RelationEval, RelationStatus};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticChangeKind {
    Equivalent,
    SampledEquivalent,
    Refinement,
    Weakening,
    Breaking,
    Incomparable,
    VagueResolved,
    VagueAdded,
    Added,
    Removed,
}

impl SemanticChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Equivalent => "Equivalent",
            Self::SampledEquivalent => "SampledEquivalent",
            Self::Refinement => "Refinement",
            Self::Weakening => "Weakening",
            Self::Breaking => "Breaking",
            Self::Incomparable => "Incomparable",
            Self::VagueResolved => "VagueResolved",
            Self::VagueAdded => "VagueAdded",
            Self::Added => "Added",
            Self::Removed => "Removed",
        }
    }

    pub fn is_breaking(self) -> bool {
        matches!(self, Self::Breaking | Self::Incomparable | Self::Removed)
    }

    pub fn is_weakening(self) -> bool {
        matches!(self, Self::Weakening | Self::VagueAdded)
    }

    pub fn propagates_downstream(self) -> bool {
        self.is_breaking() || self.is_weakening()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityDiff {
    pub entity_kind: &'static str,
    pub id: String,
    pub kind: SemanticChangeKind,
    pub reason: String,
    pub affected_downstream: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub entries: Vec<EntityDiff>,
    pub has_breaking: bool,
    pub has_weakening: bool,
}

/// Compare two verified PX programs and classify every entity semantically.
pub fn diff_programs(
    old_prog: &Program,
    old_report: &PraxisReport,
    new_prog: &Program,
    new_report: &PraxisReport,
) -> DiffReport {
    let mut entries = Vec::new();

    // 1. Compare `tobe` declarations.
    let old_tobes: BTreeMap<&str, &Tobe> =
        old_prog.tobes.iter().map(|t| (t.id.as_str(), t)).collect();
    let new_tobes: BTreeMap<&str, &Tobe> =
        new_prog.tobes.iter().map(|t| (t.id.as_str(), t)).collect();
    let old_tobe_cur: BTreeMap<&str, &str> = old_report
        .tobes
        .iter()
        .map(|t| (t.id.as_str(), t.current_text.as_str()))
        .collect();
    let new_tobe_cur: BTreeMap<&str, &str> = new_report
        .tobes
        .iter()
        .map(|t| (t.id.as_str(), t.current_text.as_str()))
        .collect();

    let all_tobe_ids: BTreeSet<&str> = old_tobes
        .keys()
        .chain(new_tobes.keys())
        .copied()
        .collect();
    for tid in all_tobe_ids {
        match (old_tobes.get(tid), new_tobes.get(tid)) {
            (None, Some(_)) => entries.push(EntityDiff {
                entity_kind: "tobe",
                id: tid.to_string(),
                kind: SemanticChangeKind::Added,
                reason: "new tobe declared".to_string(),
                affected_downstream: Vec::new(),
            }),
            (Some(_), None) => {
                let aff = relations_under_tobe(old_prog, tid);
                entries.push(EntityDiff {
                    entity_kind: "tobe",
                    id: tid.to_string(),
                    kind: SemanticChangeKind::Removed,
                    reason: "tobe removed".to_string(),
                    affected_downstream: aff,
                });
            }
            (Some(ot), Some(nt)) => {
                let oc = old_tobe_cur.get(tid).copied().unwrap_or(ot.text.as_str());
                let nc = new_tobe_cur.get(tid).copied().unwrap_or(nt.text.as_str());
                if ot.text == nt.text && oc == nc {
                    entries.push(EntityDiff {
                        entity_kind: "tobe",
                        id: tid.to_string(),
                        kind: SemanticChangeKind::Equivalent,
                        reason: "tobe text unchanged".to_string(),
                        affected_downstream: Vec::new(),
                    });
                } else if ot.text != nt.text {
                    let aff = relations_under_tobe(new_prog, tid);
                    entries.push(EntityDiff {
                        entity_kind: "tobe",
                        id: tid.to_string(),
                        kind: SemanticChangeKind::Breaking,
                        reason: "original tobe text rewritten in place (instead of append-only `tobe changed`)".to_string(),
                        affected_downstream: aff,
                    });
                } else {
                    let aff = relations_under_tobe(new_prog, tid);
                    entries.push(EntityDiff {
                        entity_kind: "tobe",
                        id: tid.to_string(),
                        kind: SemanticChangeKind::Weakening,
                        reason: "tobe evolved via `tobe changed`; subordinate relations require re-reading".to_string(),
                        affected_downstream: aff,
                    });
                }
            }
            (None, None) => {}
        }
    }

    // 2. Compare `relation` declarations and their evaluated epistemic states.
    let old_rels: BTreeMap<&str, &Relation> = old_prog
        .relations
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let new_rels: BTreeMap<&str, &Relation> = new_prog
        .relations
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let old_evals: BTreeMap<&str, &RelationEval> = old_report
        .relations
        .iter()
        .map(|r| (r.relation.id.as_str(), r))
        .collect();
    let new_evals: BTreeMap<&str, &RelationEval> = new_report
        .relations
        .iter()
        .map(|r| (r.relation.id.as_str(), r))
        .collect();

    let all_rel_ids: BTreeSet<&str> = old_rels.keys().chain(new_rels.keys()).copied().collect();
    for rid in all_rel_ids {
        match (old_rels.get(rid), new_rels.get(rid)) {
            (None, Some(_)) => entries.push(EntityDiff {
                entity_kind: "relation",
                id: rid.to_string(),
                kind: SemanticChangeKind::Added,
                reason: "new relation added".to_string(),
                affected_downstream: Vec::new(),
            }),
            (Some(_), None) => {
                let aff = downstream_dependents(old_prog, rid);
                entries.push(EntityDiff {
                    entity_kind: "relation",
                    id: rid.to_string(),
                    kind: SemanticChangeKind::Removed,
                    reason: "relation removed".to_string(),
                    affected_downstream: aff,
                });
            }
            (Some(or), Some(nr)) => {
                let oe = old_evals.get(rid).copied();
                let ne = new_evals.get(rid).copied();
                let (kind, reason) = classify_relation_diff(or, oe, nr, ne);
                let affected = if kind.propagates_downstream() {
                    downstream_dependents(new_prog, rid)
                } else {
                    Vec::new()
                };
                entries.push(EntityDiff {
                    entity_kind: "relation",
                    id: rid.to_string(),
                    kind,
                    reason,
                    affected_downstream: affected,
                });
            }
            (None, None) => {}
        }
    }

    // 3. Compare `subject` declarations.
    let old_subjs: BTreeMap<&str, &Subject> = old_prog
        .subjects
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let new_subjs: BTreeMap<&str, &Subject> = new_prog
        .subjects
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let all_subj_ids: BTreeSet<&str> = old_subjs.keys().chain(new_subjs.keys()).copied().collect();
    for sid in all_subj_ids {
        match (old_subjs.get(sid), new_subjs.get(sid)) {
            (None, Some(_)) => entries.push(EntityDiff {
                entity_kind: "subject",
                id: sid.to_string(),
                kind: SemanticChangeKind::Added,
                reason: "new subject added".to_string(),
                affected_downstream: Vec::new(),
            }),
            (Some(_), None) => {
                let aff = relations_citing_subject(old_prog, sid);
                entries.push(EntityDiff {
                    entity_kind: "subject",
                    id: sid.to_string(),
                    kind: SemanticChangeKind::Removed,
                    reason: "subject removed".to_string(),
                    affected_downstream: aff,
                });
            }
            (Some(os), Some(ns)) => {
                if os.kind == ns.kind && os.run == ns.run && os.artifact == ns.artifact {
                    entries.push(EntityDiff {
                        entity_kind: "subject",
                        id: sid.to_string(),
                        kind: SemanticChangeKind::Equivalent,
                        reason: "subject instrument/command/artifact unchanged".to_string(),
                        affected_downstream: Vec::new(),
                    });
                } else {
                    let aff = relations_citing_subject(new_prog, sid);
                    entries.push(EntityDiff {
                        entity_kind: "subject",
                        id: sid.to_string(),
                        kind: SemanticChangeKind::Breaking,
                        reason: format!(
                            "subject definition changed (kind {} -> {}, run/artifact modified)",
                            os.kind.as_str(),
                            ns.kind.as_str()
                        ),
                        affected_downstream: aff,
                    });
                }
            }
            (None, None) => {}
        }
    }

    // 4. Compare finite-world `use` specifications.
    let old_uses: BTreeMap<&str, &UseSpec> = old_prog
        .uses
        .iter()
        .map(|u| (u.name.as_str(), u))
        .collect();
    let new_uses: BTreeMap<&str, &UseSpec> = new_prog
        .uses
        .iter()
        .map(|u| (u.name.as_str(), u))
        .collect();
    let all_use_names: BTreeSet<&str> = old_uses.keys().chain(new_uses.keys()).copied().collect();
    for uname in all_use_names {
        match (old_uses.get(uname), new_uses.get(uname)) {
            (None, Some(_)) => entries.push(EntityDiff {
                entity_kind: "use",
                id: uname.to_string(),
                kind: SemanticChangeKind::Added,
                reason: "new use model added".to_string(),
                affected_downstream: Vec::new(),
            }),
            (Some(_), None) => {
                let aff = relations_citing_use(old_prog, uname);
                entries.push(EntityDiff {
                    entity_kind: "use",
                    id: uname.to_string(),
                    kind: SemanticChangeKind::Removed,
                    reason: "use model removed".to_string(),
                    affected_downstream: aff,
                });
            }
            (Some(ou), Some(nu)) => {
                let (kind, reason) = classify_use_diff(old_prog, ou, new_prog, nu);
                let aff = if kind.propagates_downstream() {
                    relations_citing_use(new_prog, uname)
                } else {
                    Vec::new()
                };
                entries.push(EntityDiff {
                    entity_kind: "use",
                    id: uname.to_string(),
                    kind,
                    reason,
                    affected_downstream: aff,
                });
            }
            (None, None) => {}
        }
    }

    let has_breaking = entries.iter().any(|e| e.kind.is_breaking());
    let has_weakening = entries.iter().any(|e| e.kind.is_weakening());

    DiffReport {
        entries,
        has_breaking,
        has_weakening,
    }
}

fn classify_relation_diff(
    or: &Relation,
    oe: Option<&RelationEval>,
    nr: &Relation,
    ne: Option<&RelationEval>,
) -> (SemanticChangeKind, String) {
    // Determinacy transitions involving `Vague` are tracked explicitly.
    if or.determinacy == Determinacy::Vague && nr.determinacy != Determinacy::Vague {
        return (
            SemanticChangeKind::VagueResolved,
            format!(
                "determinacy resolved from vague to {}",
                nr.determinacy.as_str()
            ),
        );
    }
    if or.determinacy != Determinacy::Vague && nr.determinacy == Determinacy::Vague {
        return (
            SemanticChangeKind::VagueAdded,
            format!(
                "determinacy downgraded from {} to vague",
                or.determinacy.as_str()
            ),
        );
    }
    if or.under != nr.under {
        return (
            SemanticChangeKind::Incomparable,
            format!("re-anchored from tobe '{}' to '{}'", or.under, nr.under),
        );
    }
    if or.statement != nr.statement || or.cancel != nr.cancel {
        return (
            SemanticChangeKind::Breaking,
            "relation statement or cancel justification changed".to_string(),
        );
    }

    let (Some(oe), Some(ne)) = (oe, ne) else {
        return (
            SemanticChangeKind::SampledEquivalent,
            "relation declaration unchanged (unverified status)".to_string(),
        );
    };

    // Status & modality bidirectional comparison.
    match (&oe.status, &ne.status) {
        (
            RelationStatus::Held {
                strongest_modality: om,
                ..
            },
            RelationStatus::Held {
                strongest_modality: nm,
                ..
            },
        ) => {
            if nm.rank() > om.rank() || (!oe.log_verified && ne.log_verified && nm.rank() >= om.rank()) {
                (
                    SemanticChangeKind::Refinement,
                    format!(
                        "evidence strengthened ({}/log={} -> {}/log={})",
                        om.as_str(),
                        oe.log_verified,
                        nm.as_str(),
                        ne.log_verified
                    ),
                )
            } else if nm.rank() < om.rank() || (oe.log_verified && !ne.log_verified) {
                (
                    SemanticChangeKind::Weakening,
                    format!(
                        "evidence weakened ({}/log={} -> {}/log={})",
                        om.as_str(),
                        oe.log_verified,
                        nm.as_str(),
                        ne.log_verified
                    ),
                )
            } else if *nm == Modality::Necessary {
                (
                    SemanticChangeKind::Equivalent,
                    "both versions formally proven at modality=necessary".to_string(),
                )
            } else {
                // Honest SSoT distinction: bounded/sampled checks staying at the same tier
                // are SampledEquivalent, never falsely elevated to full proof Equivalent.
                (
                    SemanticChangeKind::SampledEquivalent,
                    format!(
                        "unchanged under bounded/sampled evidence (modality={}, log_verified={})",
                        nm.as_str(),
                        ne.log_verified
                    ),
                )
            }
        }
        (
            RelationStatus::Held { .. },
            RelationStatus::Broken { .. }
            | RelationStatus::Violated { .. }
            | RelationStatus::Conflict { .. },
        ) => (
            SemanticChangeKind::Breaking,
            "previously held relation is now broken, violated, or conflicted".to_string(),
        ),
        (
            RelationStatus::Held { .. },
            RelationStatus::Unheld
            | RelationStatus::SorryOrHole { .. }
            | RelationStatus::NeedsReread { .. }
            | RelationStatus::Blocked { .. }
            | RelationStatus::VagueUndecided { .. },
        ) => (
            SemanticChangeKind::Weakening,
            "previously held relation lost verified hold status".to_string(),
        ),
        (
            RelationStatus::VagueUndecided { .. },
            RelationStatus::Held { .. },
        ) => (
            SemanticChangeKind::VagueResolved,
            "vague relation resolved by human decision and now held".to_string(),
        ),
        (
            RelationStatus::Unheld
            | RelationStatus::SorryOrHole { .. }
            | RelationStatus::NeedsReread { .. }
            | RelationStatus::Blocked { .. }
            | RelationStatus::Broken { .. }
            | RelationStatus::Violated { .. }
            | RelationStatus::Conflict { .. },
            RelationStatus::Held {
                strongest_modality, ..
            },
        ) => (
            SemanticChangeKind::Refinement,
            format!(
                "previously unheld/failing relation now holds at modality={}",
                strongest_modality.as_str()
            ),
        ),
        (old_s, new_s) if old_s == new_s => (
            SemanticChangeKind::SampledEquivalent,
            "relation status unchanged".to_string(),
        ),
        _ => (
            SemanticChangeKind::Incomparable,
            "relation transitioned between non-ordered failure/unverified states".to_string(),
        ),
    }
}

fn classify_use_diff(
    old_prog: &Program,
    ou: &UseSpec,
    new_prog: &Program,
    nu: &UseSpec,
) -> (SemanticChangeKind, String) {
    if ou.ask != nu.ask {
        return (
            SemanticChangeKind::Breaking,
            format!("use ask attributes changed ({:?} -> {:?})", ou.ask, nu.ask),
        );
    }
    let old_set: BTreeSet<String> = old_prog.worlds.iter().map(|w| world_sig(w, &ou.ask)).collect();
    let new_set: BTreeSet<String> = new_prog.worlds.iter().map(|w| world_sig(w, &nu.ask)).collect();
    if old_set == new_set && ou.needs == nu.needs && ou.probes == nu.probes {
        (
            SemanticChangeKind::Equivalent,
            "finite world model and use specification identical".to_string(),
        )
    } else if new_set.is_subset(&old_set) && !new_set.is_empty() {
        (
            SemanticChangeKind::Refinement,
            "world set narrowed (strict subset of previous behaviors)".to_string(),
        )
    } else if old_set.is_subset(&new_set) {
        (
            SemanticChangeKind::Weakening,
            "world set widened (more candidate behaviors admitted)".to_string(),
        )
    } else {
        (
            SemanticChangeKind::Incomparable,
            "world sets diverged in both directions".to_string(),
        )
    }
}

fn world_sig(w: &crate::ir::World, ask: &[String]) -> String {
    let kvs: Vec<String> = w
        .attrs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let asks: Vec<String> = ask
        .iter()
        .map(|a| format!("{a}={:?}", w.get(a)))
        .collect();
    format!("{}|{}|{}", w.id, kvs.join(","), asks.join(","))
}

fn relations_under_tobe(prog: &Program, tobe_id: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for r in &prog.relations {
        if r.under == tobe_id {
            out.insert(r.id.clone());
            for d in downstream_dependents(prog, &r.id) {
                out.insert(d);
            }
        }
    }
    out.into_iter().collect()
}

fn relations_citing_subject(prog: &Program, subject_id: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in &prog.claims {
        if c.subject.as_deref() == Some(subject_id) {
            out.insert(c.relation.clone());
            for d in downstream_dependents(prog, &c.relation) {
                out.insert(d);
            }
        }
    }
    out.into_iter().collect()
}

fn relations_citing_use(prog: &Program, use_name: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for r in &prog.relations {
        if r.use_name.as_deref() == Some(use_name) {
            out.insert(r.id.clone());
            for d in downstream_dependents(prog, &r.id) {
                out.insert(d);
            }
        }
    }
    for c in &prog.claims {
        if c.use_name.as_deref() == Some(use_name) {
            out.insert(c.relation.clone());
            for d in downstream_dependents(prog, &c.relation) {
                out.insert(d);
            }
        }
    }
    out.into_iter().collect()
}

/// Format `DiffReport` for human CLI output.
pub fn diff_to_text(rep: &DiffReport) -> String {
    let mut lines = vec![format!(
        "DIFF: {} entries (breaking={}, weakening={})",
        rep.entries.len(),
        rep.has_breaking,
        rep.has_weakening
    )];
    for e in &rep.entries {
        let aff = if e.affected_downstream.is_empty() {
            String::new()
        } else {
            format!(" affected=[{}]", e.affected_downstream.join(", "))
        };
        lines.push(format!(
            "  - [{}] {}:{}: {}{}",
            e.kind.as_str(),
            e.entity_kind,
            e.id,
            e.reason,
            aff
        ));
    }
    lines.join("\n")
}

/// Format `DiffReport` as deterministic JSON.
pub fn diff_to_json(rep: &DiffReport) -> String {
    let items: Vec<String> = rep
        .entries
        .iter()
        .map(|e| {
            let aff: Vec<String> = e
                .affected_downstream
                .iter()
                .map(|s| format!("\"{}\"", escape_str(s)))
                .collect();
            format!(
                "{{\"entity_kind\":\"{}\",\"id\":\"{}\",\"kind\":\"{}\",\"reason\":\"{}\",\"affected_downstream\":[{}]}}",
                escape_str(e.entity_kind),
                escape_str(&e.id),
                escape_str(e.kind.as_str()),
                escape_str(&e.reason),
                aff.join(",")
            )
        })
        .collect();
    format!(
        "{{\"has_breaking\":{},\"has_weakening\":{},\"entries\":[{}]}}",
        rep.has_breaking,
        rep.has_weakening,
        items.join(",")
    )
}
