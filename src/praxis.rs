//! Module 5 (`praxis`): Practice, Historicity, Modality, Jargon Firewall, and Trust Ledger (`axioms`).
//!
//! Deterministically enforces the core invariants of `docs/THEORY.md` Sections 3–5:
//! - P1: Proposition-before-tool (no subjects/claims without declared relations anchored to a `tobe`)
//! - P2: Modality lattice enforcement (`necessary > model > general > cases/measured/unchanged > sorry`),
//!       empty-check & vacuous-family false-green blocking, Lean `sorry`-smuggling check,
//!       and same-version `seen-green` anti-false-red gate
//! - P3: Historicity — `tobe changed` triggers selective `NeedsReread` on subordinate relations only;
//!       `broke` practical breakdown feedback overrides prior holds and persists in history;
//!       `retract` on claims or `seen_green` baselines propagates invalidation
//! - P6: Jargon firewall (SSoT `explain.jargon = 0` / Grasp G030) and Lean-style `axioms`
//!       trust-boundary ledger enumerating every symbol-to-world correspondence the kernel cannot check

use crate::eval::{eval_use, EvalStatus, UseEval};
use crate::history::ResolvedHistory;
use crate::ir::{
    BrokeEvent, Claim, ClaimVerdict, Modality, Outcome, Program, Relation, Subject, SubjectKind,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Deterministic hard kernel violation (must reject; never silently downgrade).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardViolation {
    pub code: &'static str,
    pub line: usize,
    pub entity: String,
    pub message: String,
}

/// Jargon leak detected in human-facing text (P6 / SSoT `explain.jargon = 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JargonLeak {
    pub line: usize,
    pub entity: String,
    pub term: String,
    pub excerpt: String,
}

/// One item in the Lean-style `#print axioms` trust-boundary ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxiomEntry {
    pub category: &'static str,
    pub entity: String,
    pub detail: String,
}

/// Evaluated practical status of one `relation` at the current moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationStatus {
    /// Active evidence directly refutes the relation.
    Violated { claim_ids: Vec<String> },
    /// A `broke` event occurred in practice after the latest valid holding evidence.
    Broken { latest_broke: BrokeEvent },
    /// Underlying situated `use` model is in `CONFLICT` (contradictory independent evidence).
    Conflict { use_name: String },
    /// The governing `tobe` was changed by the human after the latest valid evidence.
    NeedsReread {
        change_because: String,
        new_tobe_text: String,
    },
    /// Explicitly unverified (`sorry` / `hole` / `unreadable`) without superseding valid evidence.
    SorryOrHole { claim_ids: Vec<String> },
    /// Currently held within the declared modality bounds (NEVER means "realized / done").
    Held {
        strongest_modality: Modality,
        weakest_active_modality: Modality,
        claim_ids: Vec<String>,
        ever_broke: bool,
    },
    /// No valid supporting evidence yet.
    Unheld,
}

impl RelationStatus {
    pub fn is_held(&self) -> bool {
        matches!(self, Self::Held { .. })
    }

    pub fn sort_priority(&self) -> u8 {
        match self {
            Self::Broken { .. } => 0,
            Self::Violated { .. } => 1,
            Self::Conflict { .. } => 2,
            Self::NeedsReread { .. } => 3,
            Self::Unheld => 4,
            Self::SorryOrHole { .. } => 5,
            Self::Held {
                ever_broke: true, ..
            } => 6,
            Self::Held {
                ever_broke: false, ..
            } => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RelationEval {
    pub relation: Relation,
    pub status: RelationStatus,
    pub active_claims: Vec<Claim>,
    pub broke_history: Vec<BrokeEvent>,
    pub verifier_proposed: bool,
    pub bound_use_eval: Option<UseEval>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TobeState {
    pub id: String,
    pub original_text: String,
    pub current_text: String,
    pub change_count: usize,
    pub latest_change_seq: Option<usize>,
    pub latest_change_because: Option<String>,
    pub has_human_commit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskState {
    pub id: String,
    pub question: String,
    pub under: Option<String>,
    pub relation: Option<String>,
    pub options: Option<String>,
    pub why: Option<String>,
    pub decided_by: Option<String>,
    pub decision: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PraxisReport {
    pub tobes: Vec<TobeState>,
    pub relations: Vec<RelationEval>,
    pub asks: Vec<AskState>,
    pub hard_violations: Vec<HardViolation>,
    pub jargon_leaks: Vec<JargonLeak>,
    pub axioms: Vec<AxiomEntry>,
}

impl PraxisReport {
    pub fn is_valid(&self) -> bool {
        self.hard_violations.is_empty()
    }

    pub fn open_asks(&self) -> Vec<&AskState> {
        self.asks.iter().filter(|a| a.decision.is_none()).collect()
    }
}

/// Built-in engineering/internal jargon terms banned from human-facing statements
/// unless explicitly exempted via `allow "<term>" because "<reason>"`.
const JARGON_DENYLIST: &[&str] = &[
    "mus",
    "mcs",
    "dag",
    "sha-256",
    "sha256",
    "exit code",
    "stdout",
    "stderr",
    "pytest",
    "cargo test",
    "regex",
    "mutex",
    "panic",
    "unwrap",
    "ast",
    "http 200",
    "json",
    "jsonl",
    "mock",
    "stub",
    "refactor",
    "todo",
    "indistinguishable",
    "breakdown",
    "unsupported",
];

fn is_noop_command(cmd: &str) -> bool {
    let trimmed = cmd.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true" | "echo ok" | "echo pass"
    )
}

/// Scan a Lean source file for uncommented standalone `sorry` tokens.
pub fn lean_source_contains_sorry(src: &str) -> bool {
    let mut in_block_comment = 0usize;
    for raw_line in src.lines() {
        let mut line = String::new();
        let bytes = raw_line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if in_block_comment == 0 && i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
                break; // single-line Lean comment
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                in_block_comment += 1;
                i += 2;
                continue;
            }
            if in_block_comment > 0 && i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                in_block_comment -= 1;
                i += 2;
                continue;
            }
            if in_block_comment == 0 {
                line.push(bytes[i] as char);
            }
            i += 1;
        }
        // Check standalone token `sorry`
        for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok == "sorry" {
                return true;
            }
        }
    }
    false
}

fn contains_jargon_token(haystack_lower: &str, term_lower: &str) -> bool {
    if term_lower.contains(' ') || term_lower.contains('-') {
        return haystack_lower.contains(term_lower);
    }
    for tok in haystack_lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if tok == term_lower {
            return true;
        }
    }
    false
}

fn scan_jargon(
    text: &str,
    line: usize,
    entity: &str,
    allowed_lower: &BTreeSet<String>,
    out: &mut Vec<JargonLeak>,
) {
    let lower = text.to_ascii_lowercase();
    for &term in JARGON_DENYLIST {
        if allowed_lower.contains(term) {
            continue;
        }
        if contains_jargon_token(&lower, term) {
            out.push(JargonLeak {
                line,
                entity: entity.to_string(),
                term: term.to_string(),
                excerpt: text.to_string(),
            });
        }
    }
}

fn modality_allowed_for_subject(
    modality: Modality,
    subj: &Subject,
    has_nonempty_family: bool,
) -> bool {
    match modality {
        Modality::Sorry => true,
        Modality::Necessary => subj.kind == SubjectKind::Proof,
        Modality::Model => matches!(subj.kind, SubjectKind::Proof | SubjectKind::Model),
        Modality::General => {
            matches!(
                subj.kind,
                SubjectKind::Proof
                    | SubjectKind::Model
                    | SubjectKind::Property
                    | SubjectKind::Static
            ) || (has_nonempty_family
                && matches!(subj.kind, SubjectKind::Cases | SubjectKind::Replay))
        }
        Modality::Cases => matches!(
            subj.kind,
            SubjectKind::Proof
                | SubjectKind::Model
                | SubjectKind::Property
                | SubjectKind::Static
                | SubjectKind::Cases
                | SubjectKind::Replay
        ),
        Modality::Measured => matches!(
            subj.kind,
            SubjectKind::Measured | SubjectKind::Cases | SubjectKind::Replay
        ),
        Modality::Unchanged => true,
    }
}

/// Deterministically verify all PX 0.5 practice, historicity, modality, jargon, and trust invariants.
pub fn verify_praxis(
    prog: &Program,
    hist: &ResolvedHistory,
    base_dir: Option<&Path>,
) -> PraxisReport {
    let mut hard_violations = Vec::new();
    let mut jargon_leaks = Vec::new();
    let mut axioms = Vec::new();

    // 1. P1: Proposition before Tool.
    if prog.relations.is_empty() && (!prog.subjects.is_empty() || !prog.claims.is_empty()) {
        hard_violations.push(HardViolation {
            code: "E_NO_RELATION",
            line: prog
                .subjects
                .first()
                .map(|s| s.line)
                .or_else(|| prog.claims.first().map(|c| c.line))
                .unwrap_or(1),
            entity: "program".to_string(),
            message: "proposition must precede tool: declared subjects or claims without any 'relation' anchored to a 'tobe'".to_string(),
        });
    }

    // Build allow-list set (lowercase) and record axioms for exempted terms.
    let mut allowed_lower = BTreeSet::new();
    for a in &prog.allows {
        allowed_lower.insert(a.term.to_ascii_lowercase());
        axioms.push(AxiomEntry {
            category: "ALLOWED_JARGON",
            entity: a.term.clone(),
            detail: format!("jargon exempted by author: {}", a.because),
        });
    }

    // 2. Resolve current state of every `tobe` + change history.
    let mut tobe_states_map: BTreeMap<String, TobeState> = BTreeMap::new();
    for t in &prog.tobes {
        scan_jargon(
            &t.text,
            t.line,
            &format!("tobe:{}", t.id),
            &allowed_lower,
            &mut jargon_leaks,
        );
        let has_human_commit = hist
            .commits
            .iter()
            .any(|c| c.active && c.use_name == t.id);
        tobe_states_map.insert(
            t.id.clone(),
            TobeState {
                id: t.id.clone(),
                original_text: t.text.clone(),
                current_text: t.text.clone(),
                change_count: 0,
                latest_change_seq: None,
                latest_change_because: None,
                has_human_commit,
            },
        );
    }
    for ch in &prog.tobe_changes {
        scan_jargon(
            &ch.new_text,
            ch.line,
            &format!("tobe_change:{}", ch.id),
            &allowed_lower,
            &mut jargon_leaks,
        );
        if let Some(ts) = tobe_states_map.get_mut(&ch.tobe_id) {
            ts.current_text = ch.new_text.clone();
            ts.change_count += 1;
            ts.latest_change_seq = Some(ch.timeline_seq);
            ts.latest_change_because = Some(ch.because.clone());
        } else {
            hard_violations.push(HardViolation {
                code: "E_UNKNOWN_TOBE",
                line: ch.line,
                entity: ch.id.clone(),
                message: format!("tobe change references unknown tobe '{}'", ch.tobe_id),
            });
        }
    }

    // Count situations per family.
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    for sit in &prog.situations {
        if let Some(fam) = &sit.family {
            *family_counts.entry(fam.clone()).or_insert(0) += 1;
        }
        if sit.setup.is_some() || sit.rev.is_some() {
            axioms.push(AxiomEntry {
                category: "SITUATION_MAPPING",
                entity: sit.id.clone(),
                detail: format!(
                    "kernel does not verify whether phrase \"{}\" semantically matches setup/rev",
                    sit.description
                ),
            });
        }
    }

    // Record trust axioms for subjects & validate Lean artifacts if present.
    let mut lean_sorry_subjects: BTreeSet<String> = BTreeSet::new();
    let mut missing_artifact_subjects: BTreeMap<String, String> = BTreeMap::new();
    for s in &prog.subjects {
        if let Some(cmd) = &s.run {
            axioms.push(AxiomEntry {
                category: "SHELL_CORRESPONDENCE",
                entity: s.id.clone(),
                detail: format!(
                    "kernel checks command fingerprint & exit status, not whether `{cmd}` semantically captures the relation"
                ),
            });
        }
        if matches!(
            s.kind,
            SubjectKind::Proof
                | SubjectKind::Model
                | SubjectKind::Property
                | SubjectKind::Static
                | SubjectKind::Measured
        ) {
            axioms.push(AxiomEntry {
                category: "INSTRUMENT_KIND_TRUST",
                entity: s.id.clone(),
                detail: format!(
                    "subject '{}' declares kind={} (instrument={}); kernel enforces modality bounds against this declaration",
                    s.id,
                    s.kind.as_str(),
                    s.instrument.as_deref().unwrap_or("unspecified")
                ),
            });
        }
        if let Some(art) = &s.artifact {
            if let Some(dir) = base_dir {
                let p = dir.join(art);
                match fs::read_to_string(&p) {
                    Ok(content) => {
                        if content.trim().is_empty() {
                            missing_artifact_subjects.insert(
                                s.id.clone(),
                                format!("bound artifact '{}' is empty", art),
                            );
                        } else if s.kind == SubjectKind::Proof
                            && (s.instrument.as_deref() == Some("lean") || art.ends_with(".lean"))
                            && lean_source_contains_sorry(&content)
                        {
                            lean_sorry_subjects.insert(s.id.clone());
                        }
                    }
                    Err(e) => {
                        missing_artifact_subjects.insert(
                            s.id.clone(),
                            format!("bound artifact '{}' unreadable: {e}", art),
                        );
                    }
                }
            }
        }
    }

    // Active (non-retracted) claims index for seen-green baseline lookups.
    let active_claims: Vec<&Claim> = prog
        .claims
        .iter()
        .filter(|c| !hist.retracted_claims.contains_key(&c.id))
        .collect();
    let active_claim_by_id: BTreeMap<&str, &Claim> =
        active_claims.iter().map(|c| (c.id.as_str(), *c)).collect();

    // Validate every active claim against P1/P2/P3/P6 rules.
    let mut valid_claim_ids: BTreeSet<String> = BTreeSet::new();
    for c in &active_claims {
        if let Some(detail) = &c.detail {
            scan_jargon(
                detail,
                c.line,
                &format!("claim:{}", c.id),
                &allowed_lower,
                &mut jargon_leaks,
            );
        }

        if prog.relation(&c.relation).is_none() {
            hard_violations.push(HardViolation {
                code: "E_UNKNOWN_RELATION",
                line: c.line,
                entity: c.id.clone(),
                message: format!("claim '{}' references unknown relation '{}'", c.id, c.relation),
            });
            continue;
        }
        if let Some(sit_id) = &c.situation {
            if prog.situation(sit_id).is_none() {
                hard_violations.push(HardViolation {
                    code: "E_UNKNOWN_SITUATION",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!("claim '{}' references unknown situation '{}'", c.id, sit_id),
                });
                continue;
            }
        }

        // Sorry / Hole coherence & trust disclosure (Mutation Class vi).
        if c.modality == Modality::Sorry && c.verdict != ClaimVerdict::Sorry {
            hard_violations.push(HardViolation {
                code: "E_SORRY_VERDICT_MISMATCH",
                line: c.line,
                entity: c.id.clone(),
                message: format!(
                    "claim '{}' has modality=sorry and cannot assert verdict={}",
                    c.id,
                    c.verdict.as_str()
                ),
            });
            continue;
        }
        if c.verdict == ClaimVerdict::Sorry && c.modality != Modality::Sorry {
            hard_violations.push(HardViolation {
                code: "E_SORRY_MODALITY_MISMATCH",
                line: c.line,
                entity: c.id.clone(),
                message: format!(
                    "claim '{}' has verdict=sorry and must use modality=sorry",
                    c.id
                ),
            });
            continue;
        }
        if matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole) {
            axioms.push(AxiomEntry {
                category: "UNBOUND_HOLE_OR_SORRY",
                entity: c.id.clone(),
                detail: format!(
                    "relation '{}' has unverified {} ({})",
                    c.relation,
                    c.verdict.as_str(),
                    c.detail.as_deref().unwrap_or("no detail provided")
                ),
            });
            valid_claim_ids.insert(c.id.clone());
            continue;
        }

        // Unreadable outcome can NEVER support Holds / Flips / NoEffect.
        if c.outcome == Some(Outcome::Unreadable) && c.verdict.is_supporting() {
            hard_violations.push(HardViolation {
                code: "E_UNREADABLE_AS_HOLD",
                line: c.line,
                entity: c.id.clone(),
                message: format!(
                    "claim '{}' has outcome=unreadable and cannot support verdict={}",
                    c.id,
                    c.verdict.as_str()
                ),
            });
            continue;
        }

        // Supporting claims must bind to either a concrete subject or a PX 0.4 use.
        let mut claim_ok = true;
        if c.verdict.is_supporting() && c.subject.is_none() && c.use_name.is_none() {
            hard_violations.push(HardViolation {
                code: "E_UNBOUND_CLAIM",
                line: c.line,
                entity: c.id.clone(),
                message: format!(
                    "claim '{}' asserts {} without a bound 'subject' or 'use' (empty/unbound prose claim rejected)",
                    c.id,
                    c.verdict.as_str()
                ),
            });
            claim_ok = false;
        }

        // Validate family non-emptiness (block vacuous truth).
        let mut has_nonempty_family = false;
        if let Some(fam) = &c.family {
            let cnt = family_counts.get(fam).copied().unwrap_or(0);
            if cnt == 0 {
                hard_violations.push(HardViolation {
                    code: "E_EMPTY_FAMILY",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!(
                        "claim '{}' cites situation family '{}' with 0 declared situations (vacuous truth blocked)",
                        c.id, fam
                    ),
                });
                claim_ok = false;
            } else {
                has_nonempty_family = true;
            }
        }

        // Validate bound subject (Mutation Classes i, ii, iii).
        if let Some(subj_id) = &c.subject {
            let Some(subj) = prog.subject(subj_id) else {
                hard_violations.push(HardViolation {
                    code: "E_UNKNOWN_SUBJECT",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!("claim '{}' references unknown subject '{}'", c.id, subj_id),
                });
                continue;
            };

            // Require explicit observation outcome on subject-bound supporting claims.
            if c.verdict.is_supporting() && c.outcome.is_none() {
                hard_violations.push(HardViolation {
                    code: "E_MISSING_OUTCOME",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!(
                        "claim '{}' binds to subject '{}' without declaring an explicit 'outcome' (green or red)",
                        c.id, subj.id
                    ),
                });
                claim_ok = false;
            }

            // (i) Empty-check / false-green blocker.
            if c.verdict.is_supporting() {
                let has_real_run = subj.run.as_deref().map(|r| !is_noop_command(r)).unwrap_or(false);
                let has_artifact = subj.artifact.as_deref().map(|a| !a.trim().is_empty()).unwrap_or(false);
                if !has_real_run && !has_artifact {
                    hard_violations.push(HardViolation {
                        code: "E_EMPTY_CHECK",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!(
                            "empty-check false green blocked: subject '{}' has no non-trivial 'run' command or 'artifact'",
                            subj.id
                        ),
                    });
                    claim_ok = false;
                }
                if let Some(err_msg) = missing_artifact_subjects.get(&subj.id) {
                    hard_violations.push(HardViolation {
                        code: "E_EMPTY_ARTIFACT",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!("subject '{}': {}", subj.id, err_msg),
                    });
                    claim_ok = false;
                }
                if lean_sorry_subjects.contains(&subj.id) && c.modality == Modality::Necessary {
                    hard_violations.push(HardViolation {
                        code: "E_LEAN_SORRY",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!(
                            "Lean proof artifact for subject '{}' contains 'sorry'; cannot substantiate modality=necessary",
                            subj.id
                        ),
                    });
                    claim_ok = false;
                }
            }

            // (iii) Modality overclaim blocker.
            if c.verdict.is_supporting()
                && !modality_allowed_for_subject(c.modality, subj, has_nonempty_family)
            {
                hard_violations.push(HardViolation {
                    code: "E_MODALITY_OVERCLAIM",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!(
                        "modality overclaim blocked: subject '{}' (kind={}) cannot substantiate modality={}{}",
                        subj.id,
                        subj.kind.as_str(),
                        c.modality.as_str(),
                        if c.modality == Modality::General && !has_nonempty_family {
                            " without a non-empty situation family"
                        } else {
                            ""
                        }
                    ),
                });
                claim_ok = false;
            }

            // (ii) Broken-environment false-red blocker (`seen-green` gate).
            if c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {
                let effective_rev = c.rev.as_deref().or_else(|| {
                    c.situation
                        .as_deref()
                        .and_then(|sid| prog.situation(sid))
                        .and_then(|s| s.rev.as_deref())
                });
                let Some(rev_str) = effective_rev else {
                    hard_violations.push(HardViolation {
                        code: "E_NO_SEEN_GREEN",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!(
                            "broken-env false-red gate: red-as-evidence claim '{}' on subject '{}' requires an explicit 'rev' matching a same-version green baseline",
                            c.id, subj.id
                        ),
                    });
                    claim_ok = false;
                    // Still continue checking other fields if any
                    if !claim_ok {
                        continue;
                    }
                    unreachable!();
                };

                let seen_green_ok = if let Some(sg_id) = &c.seen_green {
                    if let Some(sg) = active_claim_by_id.get(sg_id.as_str()) {
                        let sg_rev = sg.rev.as_deref().or_else(|| {
                            sg.situation
                                .as_deref()
                                .and_then(|sid| prog.situation(sid))
                                .and_then(|s| s.rev.as_deref())
                        });
                        sg.id != c.id
                            && sg.subject.as_deref() == Some(subj.id.as_str())
                            && sg.outcome == Some(Outcome::Green)
                            && sg_rev == Some(rev_str)
                    } else {
                        false
                    }
                } else {
                    active_claims.iter().any(|other| {
                        let o_rev = other.rev.as_deref().or_else(|| {
                            other
                                .situation
                                .as_deref()
                                .and_then(|sid| prog.situation(sid))
                                .and_then(|s| s.rev.as_deref())
                        });
                        other.id != c.id
                            && other.subject.as_deref() == Some(subj.id.as_str())
                            && other.outcome == Some(Outcome::Green)
                            && o_rev == Some(rev_str)
                    })
                };

                if !seen_green_ok {
                    hard_violations.push(HardViolation {
                        code: "E_NO_SEEN_GREEN",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!(
                            "broken-env false-red gate: red-as-evidence claim '{}' on subject '{}' at rev '{}' lacks an active same-version green baseline/positive control",
                            c.id, subj.id, rev_str
                        ),
                    });
                    claim_ok = false;
                }
            }
        }

        // Validate bound PX 0.4 `use` (Mutation Class iv: circular derivation & conflict).
        if let Some(uname) = &c.use_name {
            let Some(uspec) = prog.use_spec(uname) else {
                hard_violations.push(HardViolation {
                    code: "E_UNKNOWN_USE",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!("claim '{}' references unknown use '{}'", c.id, uname),
                });
                continue;
            };
            if c.verdict.is_supporting() {
                if c.modality == Modality::Necessary {
                    hard_violations.push(HardViolation {
                        code: "E_MODALITY_OVERCLAIM",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!(
                            "finite world model use '{}' can substantiate at most modality=model, not necessary",
                            uname
                        ),
                    });
                    claim_ok = false;
                }
                let ueval = eval_use(prog, hist, uspec);
                match ueval.status {
                    EvalStatus::Ready { .. } => {
                        if hist.active_evidence.is_empty() && !hist.blocked_circular.is_empty() {
                            hard_violations.push(HardViolation {
                                code: "E_CIRCULAR_ONLY",
                                line: c.line,
                                entity: c.id.clone(),
                                message: format!(
                                    "claim '{}' on use '{}' cannot hold: only circular-blocked derivations exist",
                                    c.id, uname
                                ),
                            });
                            claim_ok = false;
                        }
                    }
                    EvalStatus::Breakdown { .. } => {
                        // Breakdown means surviving worlds disagree on the use — cannot hold!
                        hard_violations.push(HardViolation {
                            code: "E_USE_NOT_READY",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' asserts {} on use '{}', which is in BREAKDOWN (multiple competing interpretations remain{})",
                                c.id,
                                c.verdict.as_str(),
                                uname,
                                if !hist.blocked_circular.is_empty() {
                                    "; circular derivations were blocked"
                                } else {
                                    ""
                                }
                            ),
                        });
                        claim_ok = false;
                    }
                    EvalStatus::Unsupported { ref missing } => {
                        hard_violations.push(HardViolation {
                            code: "E_USE_UNSUPPORTED",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' asserts {} on use '{}' which is UNSUPPORTED (missing capabilities: {})",
                                c.id,
                                c.verdict.as_str(),
                                uname,
                                missing.join(", ")
                            ),
                        });
                        claim_ok = false;
                    }
                    EvalStatus::Conflict(_) => {
                        // Conflict is surfaced cleanly in RelationStatus::Conflict rather than erasing the relation.
                    }
                }
            }
        }

        if claim_ok {
            valid_claim_ids.insert(c.id.clone());
        }
    }

    // 3. Validate `broke` events reference existing relations.
    for b in &prog.brokes {
        if prog.relation(&b.relation).is_none() {
            hard_violations.push(HardViolation {
                code: "E_UNKNOWN_RELATION",
                line: b.line,
                entity: b.id.clone(),
                message: format!("broke '{}' references unknown relation '{}'", b.id, b.relation),
            });
        }
    }

    // 4. Evaluate every `relation` with historicity (`tobe changed` & `broke` feedback).
    let mut relation_evals = Vec::with_capacity(prog.relations.len());
    for rel in &prog.relations {
        scan_jargon(
            &rel.statement,
            rel.line,
            &format!("relation:{}", rel.id),
            &allowed_lower,
            &mut jargon_leaks,
        );
        scan_jargon(
            &rel.cancel,
            rel.line,
            &format!("relation:{}:cancel", rel.id),
            &allowed_lower,
            &mut jargon_leaks,
        );

        let tobe_state = tobe_states_map.get(&rel.under);
        if tobe_state.is_none() {
            hard_violations.push(HardViolation {
                code: "E_UNKNOWN_TOBE",
                line: rel.line,
                entity: rel.id.clone(),
                message: format!("relation '{}' references unknown tobe '{}'", rel.id, rel.under),
            });
        }

        let verifier_proposed = rel.source.is_none();
        if verifier_proposed {
            axioms.push(AxiomEntry {
                category: "UNVERIFIED_SOURCE",
                entity: rel.id.clone(),
                detail: format!(
                    "relation '{}' has no human 'source'; proposed by verifier and awaiting human confirmation",
                    rel.id
                ),
            });
        }

        let rel_claims: Vec<Claim> = active_claims
            .iter()
            .filter(|c| c.relation == rel.id)
            .map(|c| (*c).clone())
            .collect();
        let rel_brokes: Vec<BrokeEvent> = prog
            .brokes
            .iter()
            .filter(|b| b.relation == rel.id)
            .cloned()
            .collect();

        let bound_use_eval = rel
            .use_name
            .as_deref()
            .and_then(|u| prog.use_spec(u))
            .map(|u| eval_use(prog, hist, u))
            .or_else(|| {
                rel_claims
                    .iter()
                    .find_map(|c| c.use_name.as_deref())
                    .and_then(|u| prog.use_spec(u))
                    .map(|u| eval_use(prog, hist, u))
            });

        let latest_tobe_change_seq = tobe_state.and_then(|t| t.latest_change_seq);
        let latest_broke = rel_brokes.iter().max_by_key(|b| b.timeline_seq).cloned();
        let latest_broke_seq = latest_broke.as_ref().map(|b| b.timeline_seq);

        let violated_ids: Vec<String> = rel_claims
            .iter()
            .filter(|c| c.verdict == ClaimVerdict::Violated)
            .map(|c| c.id.clone())
            .collect();

        let valid_supporting: Vec<&Claim> = rel_claims
            .iter()
            .filter(|c| c.verdict.is_supporting() && valid_claim_ids.contains(&c.id))
            .collect();

        let fresh_supporting: Vec<&Claim> = valid_supporting
            .iter()
            .copied()
            .filter(|c| {
                let after_change = latest_tobe_change_seq
                    .map(|seq| c.timeline_seq > seq)
                    .unwrap_or(true);
                let after_broke = latest_broke_seq
                    .map(|seq| c.timeline_seq > seq)
                    .unwrap_or(true);
                after_change && after_broke
            })
            .collect();

        let sorry_or_hole_ids: Vec<String> = rel_claims
            .iter()
            .filter(|c| matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole))
            .map(|c| c.id.clone())
            .collect();

        let status = if !violated_ids.is_empty() {
            RelationStatus::Violated {
                claim_ids: violated_ids,
            }
        } else if let Some(ref b) = latest_broke {
            let fixed_after_broke = valid_supporting.iter().any(|c| c.timeline_seq > b.timeline_seq);
            if !fixed_after_broke {
                RelationStatus::Broken {
                    latest_broke: b.clone(),
                }
            } else if let Some(ref ueval) = bound_use_eval {
                if matches!(ueval.status, EvalStatus::Conflict(_)) {
                    RelationStatus::Conflict {
                        use_name: ueval.use_name.clone(),
                    }
                } else if fresh_supporting.is_empty() {
                    if let Some(ts) = tobe_state.filter(|t| t.latest_change_seq.is_some()) {
                        RelationStatus::NeedsReread {
                            change_because: ts
                                .latest_change_because
                                .clone()
                                .unwrap_or_default(),
                            new_tobe_text: ts.current_text.clone(),
                        }
                    } else {
                        RelationStatus::Unheld
                    }
                } else {
                    make_held(&fresh_supporting, true)
                }
            } else if fresh_supporting.is_empty() {
                if let Some(ts) = tobe_state.filter(|t| t.latest_change_seq.is_some()) {
                    RelationStatus::NeedsReread {
                        change_because: ts.latest_change_because.clone().unwrap_or_default(),
                        new_tobe_text: ts.current_text.clone(),
                    }
                } else {
                    RelationStatus::Unheld
                }
            } else {
                make_held(&fresh_supporting, true)
            }
        } else if let Some(ref ueval) = bound_use_eval {
            if matches!(ueval.status, EvalStatus::Conflict(_)) {
                RelationStatus::Conflict {
                    use_name: ueval.use_name.clone(),
                }
            } else if let Some(ts) = tobe_state.filter(|t| {
                t.latest_change_seq.is_some()
                    && fresh_supporting.is_empty()
                    && (!valid_supporting.is_empty() || !sorry_or_hole_ids.is_empty())
            }) {
                RelationStatus::NeedsReread {
                    change_because: ts.latest_change_because.clone().unwrap_or_default(),
                    new_tobe_text: ts.current_text.clone(),
                }
            } else if !fresh_supporting.is_empty() {
                make_held(&fresh_supporting, false)
            } else if !sorry_or_hole_ids.is_empty() {
                RelationStatus::SorryOrHole {
                    claim_ids: sorry_or_hole_ids,
                }
            } else {
                RelationStatus::Unheld
            }
        } else if let Some(ts) = tobe_state.filter(|t| {
            t.latest_change_seq.is_some()
                && fresh_supporting.is_empty()
                && (!valid_supporting.is_empty() || !sorry_or_hole_ids.is_empty())
        }) {
            RelationStatus::NeedsReread {
                change_because: ts.latest_change_because.clone().unwrap_or_default(),
                new_tobe_text: ts.current_text.clone(),
            }
        } else if !fresh_supporting.is_empty() {
            make_held(&fresh_supporting, false)
        } else if !sorry_or_hole_ids.is_empty() {
            RelationStatus::SorryOrHole {
                claim_ids: sorry_or_hole_ids,
            }
        } else {
            RelationStatus::Unheld
        };

        if matches!(status, RelationStatus::Unheld) {
            axioms.push(AxiomEntry {
                category: "UNBOUND_HOLE_OR_SORRY",
                entity: rel.id.clone(),
                detail: format!("relation '{}' has zero valid supporting evidence", rel.id),
            });
        }

        relation_evals.push(RelationEval {
            relation: rel.clone(),
            status,
            active_claims: rel_claims,
            broke_history: rel_brokes,
            verifier_proposed,
            bound_use_eval,
        });
    }

    // 5. Evaluate `ask` / `decide` human decision items.
    let mut decisions_by_ask: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for d in &prog.decisions {
        if prog.ask(&d.ask_id).is_none() {
            hard_violations.push(HardViolation {
                code: "E_UNKNOWN_ASK",
                line: d.line,
                entity: d.id.clone(),
                message: format!("decide '{}' references unknown ask '{}'", d.id, d.ask_id),
            });
        } else {
            decisions_by_ask.insert(d.ask_id.clone(), (d.by.as_str(), d.decision.as_str()));
        }
    }
    let mut asks = Vec::with_capacity(prog.asks.len());
    for a in &prog.asks {
        scan_jargon(
            &a.question,
            a.line,
            &format!("ask:{}", a.id),
            &allowed_lower,
            &mut jargon_leaks,
        );
        let (decided_by, decision) = match decisions_by_ask.get(&a.id) {
            Some((by, dec)) => (Some((*by).to_string()), Some((*dec).to_string())),
            None => (None, None),
        };
        asks.push(AskState {
            id: a.id.clone(),
            question: a.question.clone(),
            under: a.under.clone(),
            relation: a.relation.clone(),
            options: a.options.clone(),
            why: a.why.clone(),
            decided_by,
            decision,
        });
    }

    // 6. Remind in axioms if `tobe` lacks an active human `commit` ("保住了 ≠ 成了").
    let tobes: Vec<TobeState> = tobe_states_map.into_values().collect();
    for t in &tobes {
        if !t.has_human_commit {
            axioms.push(AxiomEntry {
                category: "UNCOMMITTED_TOBE",
                entity: t.id.clone(),
                detail: format!(
                    "tobe '{}' has no human 'commit'; held relations only certify evidence bounds, never practical realization",
                    t.id
                ),
            });
        }
    }

    PraxisReport {
        tobes,
        relations: relation_evals,
        asks,
        hard_violations,
        jargon_leaks,
        axioms,
    }
}

fn make_held(fresh: &[&Claim], ever_broke: bool) -> RelationStatus {
    let mut strongest = fresh[0].modality;
    let mut weakest = fresh[0].modality;
    let mut claim_ids = Vec::with_capacity(fresh.len());
    for c in fresh {
        if c.modality.rank() > strongest.rank() {
            strongest = c.modality;
        }
        if c.modality.rank() < weakest.rank() {
            weakest = c.modality;
        }
        claim_ids.push(c.id.clone());
    }
    RelationStatus::Held {
        strongest_modality: strongest,
        weakest_active_modality: weakest,
        claim_ids,
        ever_broke,
    }
}
