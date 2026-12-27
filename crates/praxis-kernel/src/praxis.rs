//! Pure zero-I/O P1-P6 verification engine with Rattle/AnTT + SSoT hardening.
//!
//! Enforces:
//! - P1: Proposition-before-tool (`E_NO_RELATION`), mandatory `cancel`, no `tobe done`
//! - P2: Modality lattice, empty-check/vacuous-family/Lean-`sorry` blockers, same-version `seen_green` gate,
//!       and cryptographic `claim ↔ .obs.jsonl` binding + live `command_sha256`/`artifact_sha256` freshness
//! - P3: Historicity — selective `NeedsReread` on `tobe changed`, `broke` practical breakdown priority,
//!       retraction propagation
//! - M1/M4: Single-point `TrustedAdmission::granted_by_user` + numbered `A/M/H/T` assumption ledger (`†`)
//! - M5: Nominal admission gate (`AdmittedProgram`) + dependency-graph BFS taint isolation (`Blocked`)
//! - M6: 4-state `HonestTier` + 4-state `Determinacy` (`vague` blocked until human `decide`, with
//!       automatic minimal distinguishing scenario via `inquire`)
//! - P6/M3: Bilingual EN+ZH jargon firewall

use crate::eval::{eval_use, EvalStatus, UseEval};
use crate::gate::{admit_program, GateReport};
use crate::history::{sha256_hex, ResolvedHistory};
use crate::inquire::{inquire_adaptive, PlanNode, Strategy};
use crate::ir::{
    BrokeEvent, Claim, ClaimVerdict, Determinacy, Modality, Outcome, Program, Relation, Subject,
    SubjectKind,
};
use crate::obs::ObservationRecord;
use crate::pin::ArtifactMap;
use crate::trust::{
    AdmissionKind, AssumptionGroup, NumberedAssumption, TrustedAdmission, VerdictAxioms,
};
use std::collections::{BTreeMap, BTreeSet};

/// Pure in-memory verification inputs (zero filesystem or process I/O inside `praxis-kernel`).
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Pre-loaded bytes for any `subject.artifact` paths.
    pub artifacts: ArtifactMap,
    /// Pre-recorded I/O errors encountered by the host while reading declared artifacts.
    pub missing_artifacts: BTreeMap<String, String>,
    /// Optional cryptographically verified observation log records.
    pub obs_log: Option<Vec<ObservationRecord>>,
    /// If true, every subject-bound supporting claim MUST match a fresh `.obs.jsonl` record.
    pub require_obs_log: bool,
    /// If true, pin verification was bypassed via `--allow-spec-edit` (records `TrustedAdmission` -> `clean = false`).
    pub allow_spec_edit: bool,
    /// Human-readable pin check status for `.verdict.axioms` reporting.
    pub pin_status: String,
    /// Human-readable observation log status for `.verdict.axioms` reporting.
    pub obs_log_status: String,
}

/// Deterministic hard kernel violation (must reject; never silently downgrade).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardViolation {
    pub code: &'static str,
    pub line: usize,
    pub entity: String,
    pub message: String,
}

/// Jargon leak detected in human-facing text (P6 bilingual EN+ZH jargon firewall).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JargonLeak {
    pub line: usize,
    pub entity: String,
    pub term: String,
    pub excerpt: String,
}

/// Legacy flat trust-boundary ledger entry (preserved for 100% v0.5 compatibility).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxiomEntry {
    pub category: &'static str,
    pub entity: String,
    pub detail: String,
}

/// SSoT-inspired 4-state honest verification tier.
///
/// Explicitly separates verified holds from bounded/paper/attention holds, confirmed violations,
/// and unverified/blocked gaps — never collapses unverified or paper-only claims into `VerifiedHeld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HonestTier {
    /// Held by formal `Necessary` proof OR fresh cryptographically verified `.obs.jsonl` evidence
    /// (not `ever_broke`, not `verifier_proposed`, not `Unchanged`/`Model` only).
    VerifiedHeld,
    /// Held under bounded model/unchanged/paper-only evidence, verifier-proposed, ever-broke, or `NeedsReread`.
    BoundedOrAttention,
    /// Confirmed breakdown in reality, direct counterexample violation, or conflicting independent evidence.
    ConfirmedViolation,
    /// Explicitly unverified (`sorry`/`hole`), unheld, undecided `vague`, or blocked by upstream taint.
    UnverifiedOrBlocked,
}

impl HonestTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedHeld => "VERIFIED_HELD",
            Self::BoundedOrAttention => "BOUNDED_OR_ATTENTION",
            Self::ConfirmedViolation => "CONFIRMED_VIOLATION",
            Self::UnverifiedOrBlocked => "UNVERIFIED_OR_BLOCKED",
        }
    }

    pub fn human_label_zh(self) -> &'static str {
        match self {
            Self::VerifiedHeld => "实证已核验保住",
            Self::BoundedOrAttention => "有限范围或需留意",
            Self::ConfirmedViolation => "已确认破损或违背",
            Self::UnverifiedOrBlocked => "未核验或上游受阻",
        }
    }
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
    /// Upstream dependency failed (`Broken`/`Violated`/`Conflict`/`Unreadable`/`Stale`/cycle); isolated via BFS.
    Blocked { root_cause_chain: Vec<String> },
    /// The governing `tobe` was changed by the human after the latest valid evidence.
    NeedsReread {
        change_because: String,
        new_tobe_text: String,
    },
    /// Relation has `determinacy=vague` and lacks a human `decide`; cannot enter `Held`/`VerifiedHeld`.
    VagueUndecided {
        ask_id: Option<String>,
        distinguishing_scenario: Option<String>,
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
            Self::Blocked { .. } => 3,
            Self::NeedsReread { .. } => 4,
            Self::VagueUndecided { .. } => 5,
            Self::Unheld => 6,
            Self::SorryOrHole { .. } => 7,
            Self::Held {
                ever_broke: true, ..
            } => 8,
            Self::Held {
                ever_broke: false, ..
            } => 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RelationEval {
    pub relation: Relation,
    pub status: RelationStatus,
    pub honest_tier: HonestTier,
    pub log_verified: bool,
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
    pub kernel_checked: bool,
    pub clean: bool,
    pub trusted_admissions: Vec<TrustedAdmission>,
    pub numbered_assumptions: Vec<NumberedAssumption>,
    pub gate_report: GateReport,
    pub pin_status: String,
    pub obs_log_status: String,
}

impl PraxisReport {
    pub fn is_valid(&self) -> bool {
        self.hard_violations.is_empty()
    }

    pub fn open_asks(&self) -> Vec<&AskState> {
        self.asks.iter().filter(|a| a.decision.is_none()).collect()
    }

    pub fn to_verdict_axioms(&self) -> VerdictAxioms {
        VerdictAxioms {
            kernel_version: "0.5.0",
            kernel_checked: self.kernel_checked,
            clean: self.clean,
            pin_status: if self.pin_status.is_empty() {
                "not_checked".to_string()
            } else {
                self.pin_status.clone()
            },
            obs_log_status: if self.obs_log_status.is_empty() {
                "none".to_string()
            } else {
                self.obs_log_status.clone()
            },
            trusted_admissions: self.trusted_admissions.clone(),
            assumptions: self.numbered_assumptions.clone(),
        }
    }
}

/// Built-in English engineering/internal jargon terms banned from human-facing statements
/// unless explicitly exempted via `allow "<term>" because "<reason>"`.
pub const JARGON_DENYLIST_EN: &[&str] = &[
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

/// Built-in Chinese engineering/formalization jargon terms banned from human-facing statements
/// unless explicitly exempted via `allow "<term>" because "<reason>"`.
pub const JARGON_DENYLIST_ZH: &[&str] = &[
    "测试覆盖率",
    "覆盖率",
    "单元测试",
    "单测",
    "接口返回码",
    "返回码",
    "退出码",
    "状态码",
    "哈希链",
    "哈希",
    "互斥锁",
    "反序列化",
    "序列化",
    "正则表达式",
    "抽象语法树",
    "可满足性",
    "空指针",
    "栈溢出",
    "静态类型",
    "依赖图",
    "代码覆盖",
    "分支覆盖",
    "模拟桩",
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
            if in_block_comment == 0
                && i + 1 < bytes.len()
                && bytes[i] == b'-'
                && bytes[i + 1] == b'-'
            {
                break;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                in_block_comment += 1;
                i += 2;
                continue;
            }
            if in_block_comment > 0
                && i + 1 < bytes.len()
                && bytes[i] == b'-'
                && bytes[i + 1] == b'/'
            {
                in_block_comment -= 1;
                i += 2;
                continue;
            }
            if in_block_comment == 0 {
                line.push(bytes[i] as char);
            }
            i += 1;
        }
        for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok == "sorry" {
                return true;
            }
        }
    }
    false
}

fn contains_jargon_token_en(haystack_lower: &str, term_lower: &str) -> bool {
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

/// Scan human-facing text against both EN and ZH jargon denylists (respecting `allow` exemptions).
pub fn scan_jargon(
    text: &str,
    line: usize,
    entity: &str,
    allowed_lower: &BTreeSet<String>,
    out: &mut Vec<JargonLeak>,
) {
    let lower = text.to_ascii_lowercase();
    for &term in JARGON_DENYLIST_EN {
        if allowed_lower.contains(term) {
            continue;
        }
        if contains_jargon_token_en(&lower, term) {
            out.push(JargonLeak {
                line,
                entity: entity.to_string(),
                term: term.to_string(),
                excerpt: text.to_string(),
            });
        }
    }
    // Check ZH terms (longest first in list; avoid reporting a shorter substring already covered by a longer match
    // at the same position unless the shorter term itself is not exempted).
    let mut matched_zh: Vec<&str> = Vec::new();
    for &term in JARGON_DENYLIST_ZH {
        if allowed_lower.contains(term) {
            continue;
        }
        // If an allowed longer term covers this shorter term in `text`, skip? Only if exact term is allowed;
        // if an already-matched longer term contains this shorter term, don't emit duplicate noise.
        if matched_zh.iter().any(|longer| longer.contains(term)) {
            continue;
        }
        if text.contains(term) {
            matched_zh.push(term);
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

struct AssumptionCounter {
    a: usize,
    m: usize,
    h: usize,
    t: usize,
}

impl AssumptionCounter {
    fn new() -> Self {
        Self {
            a: 0,
            m: 0,
            h: 0,
            t: 0,
        }
    }

    fn next_id(&mut self, group: AssumptionGroup) -> String {
        let n = match group {
            AssumptionGroup::ArtifactOrCommand => {
                self.a += 1;
                self.a
            }
            AssumptionGroup::ModalityOrModel => {
                self.m += 1;
                self.m
            }
            AssumptionGroup::HumanBoundary => {
                self.h += 1;
                self.h
            }
            AssumptionGroup::TrustedAdmission => {
                self.t += 1;
                self.t
            }
        };
        format!("{}{}", group.prefix(), n)
    }
}

fn compute_distinguishing_scenario(
    prog: &Program,
    hist: &ResolvedHistory,
    rel: &Relation,
    rel_claims: &[Claim],
) -> Option<String> {
    let uname = rel
        .use_name
        .as_deref()
        .or_else(|| rel_claims.iter().find_map(|c| c.use_name.as_deref()))?;
    let uspec = prog.use_spec(uname)?;
    let plan = inquire_adaptive(prog, hist, uspec, Strategy::Auto).ok()?;
    match plan.root {
        PlanNode::Ask {
            probe, branches, ..
        } => {
            let vals: Vec<String> = branches
                .iter()
                .map(|(v, child)| {
                    let target = match child {
                        PlanNode::Resolved { value, .. } => value
                            .iter()
                            .map(|(k, val)| format!("{k}={val}"))
                            .collect::<Vec<_>>()
                            .join(","),
                        PlanNode::Ask { probe: p2, .. } => format!("再测 {p2}"),
                        PlanNode::Indistinguishable { .. } => "仍不可区分".to_string(),
                    };
                    format!("{probe}={v} => {target}")
                })
                .collect();
            Some(format!("最小区分场景（{}）：{}", probe, vals.join(" | ")))
        }
        PlanNode::Indistinguishable { worlds, .. } => Some(format!(
            "现有探针无法区分候选世界 [{}]，须由委托人补充区分边界",
            worlds.join(", ")
        )),
        PlanNode::Resolved { .. } => None,
    }
}

/// Pure zero-I/O deterministic verifier for PX 0.5 + Rattle/AnTT/SSoT hardening.
pub fn verify_praxis_pure(
    prog: &Program,
    hist: &ResolvedHistory,
    opts: &VerifyOptions,
) -> PraxisReport {
    let mut hard_violations = Vec::new();
    let mut jargon_leaks = Vec::new();
    let mut axioms = Vec::new();
    let mut trusted_admissions = Vec::new();
    let mut numbered_assumptions = Vec::new();
    let mut ac = AssumptionCounter::new();

    // Record `--allow-spec-edit` as an explicit single-point TrustedAdmission (forces clean = false).
    if opts.allow_spec_edit {
        let ta = TrustedAdmission::granted_by_user(
            AdmissionKind::SpecEditBypass,
            "pins".to_string(),
            "caller passed --allow-spec-edit bypassing read-only spec/artifact pin lock".to_string(),
        );
        trusted_admissions.push(ta);
        numbered_assumptions.push(NumberedAssumption {
            id: ac.next_id(AssumptionGroup::TrustedAdmission),
            group: AssumptionGroup::TrustedAdmission,
            category: "TRUSTED_ADMISSION_SPEC_EDIT",
            entity: "pins".to_string(),
            summary: "spec/artifact pin lock bypassed via --allow-spec-edit".to_string(),
            evidence_basis: "explicit user CLI flag".to_string(),
            affected_relations: prog.relations.iter().map(|r| r.id.clone()).collect(),
            breakable_by: "silent edits to pinned relations, commands, or verifier artifacts".to_string(),
            agent_exploitable: true,
        });
    }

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

    // Map each subject to the relations referencing it (for assumption impact attribution).
    let mut rels_by_subject: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for c in &prog.claims {
        if let Some(sid) = c.subject.as_deref() {
            let entry = rels_by_subject.entry(sid).or_default();
            if !entry.contains(&c.relation) {
                entry.push(c.relation.clone());
            }
        }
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
        numbered_assumptions.push(NumberedAssumption {
            id: ac.next_id(AssumptionGroup::HumanBoundary),
            group: AssumptionGroup::HumanBoundary,
            category: "ALLOWED_JARGON",
            entity: a.term.clone(),
            summary: format!("jargon term '{}' explicitly exempted", a.term),
            evidence_basis: a.because.clone(),
            affected_relations: Vec::new(),
            breakable_by: "human reader unfamiliar with exempted term".to_string(),
            agent_exploitable: false,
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
        let has_human_commit = hist.commits.iter().any(|c| c.active && c.use_name == t.id);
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
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                group: AssumptionGroup::ArtifactOrCommand,
                category: "SITUATION_MAPPING",
                entity: sit.id.clone(),
                summary: format!("situation phrase \"{}\" matches its setup/rev", sit.description),
                evidence_basis: "declarative situation specification".to_string(),
                affected_relations: Vec::new(),
                breakable_by: "mislabelled situation setup or mismatched revision".to_string(),
                agent_exploitable: true,
            });
        }
    }

    // Inspect subjects & pre-loaded artifacts (zero filesystem I/O!).
    let mut lean_sorry_subjects: BTreeSet<String> = BTreeSet::new();
    let mut missing_artifact_subjects: BTreeMap<String, String> = BTreeMap::new();
    for s in &prog.subjects {
        let affected = rels_by_subject
            .get(s.id.as_str())
            .cloned()
            .unwrap_or_default();
        if let Some(cmd) = &s.run {
            axioms.push(AxiomEntry {
                category: "SHELL_CORRESPONDENCE",
                entity: s.id.clone(),
                detail: format!(
                    "kernel checks command fingerprint & exit status, not whether `{cmd}` semantically captures the relation"
                ),
            });
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                group: AssumptionGroup::ArtifactOrCommand,
                category: "SHELL_CORRESPONDENCE",
                entity: s.id.clone(),
                summary: format!("command `{cmd}` faithfully tests the intended relation"),
                evidence_basis: "SHA-256 command fingerprint + exit code".to_string(),
                affected_relations: affected.clone(),
                breakable_by: "weak or vacuous test script that exits 0 without checking the property".to_string(),
                agent_exploitable: true,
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
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::ModalityOrModel),
                group: AssumptionGroup::ModalityOrModel,
                category: "INSTRUMENT_KIND_TRUST",
                entity: s.id.clone(),
                summary: format!(
                    "instrument '{}' genuinely implements kind={}",
                    s.instrument.as_deref().unwrap_or("unspecified"),
                    s.kind.as_str()
                ),
                evidence_basis: "declared subject kind + pin lock".to_string(),
                affected_relations: affected,
                breakable_by: "misdeclaring a toy script as kind=proof or kind=property".to_string(),
                agent_exploitable: true,
            });
        }
        if let Some(art) = &s.artifact {
            if let Some(err_msg) = opts.missing_artifacts.get(art) {
                missing_artifact_subjects.insert(
                    s.id.clone(),
                    format!("bound artifact '{}' unreadable: {}", art, err_msg),
                );
            } else if let Some(bytes) = opts.artifacts.get(art) {
                let text = String::from_utf8_lossy(bytes);
                if text.trim().is_empty() {
                    missing_artifact_subjects.insert(
                        s.id.clone(),
                        format!("bound artifact '{}' is empty", art),
                    );
                } else if s.kind == SubjectKind::Proof
                    && (s.instrument.as_deref() == Some("lean") || art.ends_with(".lean"))
                    && lean_source_contains_sorry(&text)
                {
                    lean_sorry_subjects.insert(s.id.clone());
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

    // Track cryptographically verified claims and per-relation failure taint sources (for M5 BFS).
    let mut valid_claim_ids: BTreeSet<String> = BTreeSet::new();
    let mut log_verified_claim_ids: BTreeSet<String> = BTreeSet::new();
    let mut taint_sources: BTreeMap<String, String> = BTreeMap::new();

    // Validate every active claim against P1/P2/P3/P6 + cryptographic log-binding rules.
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

        // Sorry / Hole coherence & trust disclosure.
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
            if c.outcome == Some(Outcome::Unreadable) {
                taint_sources
                    .entry(c.relation.clone())
                    .or_insert_with(|| "UNREADABLE".to_string());
            }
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
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::HumanBoundary),
                group: AssumptionGroup::HumanBoundary,
                category: "UNBOUND_HOLE_OR_SORRY",
                entity: c.id.clone(),
                summary: format!(
                    "relation '{}' remains explicitly unverified ({})",
                    c.relation,
                    c.verdict.as_str()
                ),
                evidence_basis: c
                    .detail
                    .clone()
                    .unwrap_or_else(|| "no evidence yet".to_string()),
                affected_relations: vec![c.relation.clone()],
                breakable_by: "untested practical failure in the unverified gap".to_string(),
                agent_exploitable: false,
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
            taint_sources
                .entry(c.relation.clone())
                .or_insert_with(|| "UNREADABLE".to_string());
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

        // Validate bound subject + cryptographic `.obs.jsonl` binding & freshness.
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

            if c.verdict.is_supporting() {
                let has_real_run = subj
                    .run
                    .as_deref()
                    .map(|r| !is_noop_command(r))
                    .unwrap_or(false);
                let has_artifact = subj
                    .artifact
                    .as_deref()
                    .map(|a| !a.trim().is_empty())
                    .unwrap_or(false);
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

            // M2: Cryptographic `claim ↔ .obs.jsonl` binding & live freshness verification.
            if c.verdict.is_supporting() {
                if let Some(claimed_outcome) = c.outcome {
                    let cur_cmd_sha = sha256_hex(subj.run.as_deref().unwrap_or("").as_bytes());
                    let cur_art_sha = match &subj.artifact {
                        Some(art) => opts
                            .artifacts
                            .get(art)
                            .map(|b| sha256_hex(b))
                            .unwrap_or_default(),
                        None => String::new(),
                    };

                    if let Some(ref prefix) = c.obs_hash {
                        let pnorm = prefix.trim().to_ascii_lowercase();
                        if pnorm.len() < 8 || !pnorm.bytes().all(|b| b.is_ascii_hexdigit()) {
                            hard_violations.push(HardViolation {
                                code: "E_UNVERIFIED_CLAIM_LOG",
                                line: c.line,
                                entity: c.id.clone(),
                                message: format!(
                                    "claim '{}' has malformed obs_hash '{}' (requires >= 8 hex chars)",
                                    c.id, prefix
                                ),
                            });
                            claim_ok = false;
                        } else if let Some(records) = &opts.obs_log {
                            let matched = records
                                .iter()
                                .rev()
                                .find(|r| r.record_hash.starts_with(&pnorm));
                            match matched {
                                None => {
                                    hard_violations.push(HardViolation {
                                        code: "E_UNVERIFIED_CLAIM_LOG",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' cites obs_hash='{}' which does not exist in verified observation log",
                                            c.id, prefix
                                        ),
                                    });
                                    claim_ok = false;
                                }
                                Some(rec) => {
                                    let sit_ok = match (&c.situation, rec.situation_id.as_str()) {
                                        (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                        _ => true,
                                    };
                                    if rec.subject_id != subj.id
                                        || rec.outcome != claimed_outcome
                                        || !sit_ok
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_UNVERIFIED_CLAIM_LOG",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' obs_hash='{}' does not match (subject={}, outcome={}) of log record #{} (subject={}, outcome={})",
                                                c.id,
                                                prefix,
                                                subj.id,
                                                claimed_outcome.as_str(),
                                                rec.seq,
                                                rec.subject_id,
                                                rec.outcome.as_str()
                                            ),
                                        });
                                        claim_ok = false;
                                    } else if rec.command_sha256 != cur_cmd_sha
                                        || rec.artifact_sha256 != cur_art_sha
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_STALE_OBSERVATION",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' obs_hash='{}' is stale: current command_sha256 or artifact_sha256 drifted from log record #{}",
                                                c.id, prefix, rec.seq
                                            ),
                                        });
                                        taint_sources
                                            .entry(c.relation.clone())
                                            .or_insert_with(|| "STALE_OBSERVATION".to_string());
                                        claim_ok = false;
                                    } else {
                                        log_verified_claim_ids.insert(c.id.clone());
                                    }
                                }
                            }
                        } else {
                            hard_violations.push(HardViolation {
                                code: "E_UNVERIFIED_CLAIM_LOG",
                                line: c.line,
                                entity: c.id.clone(),
                                message: format!(
                                    "claim '{}' declares obs_hash='{}' but no .obs.jsonl log was provided (pass --log <file.obs.jsonl>)",
                                    c.id, prefix
                                ),
                            });
                            claim_ok = false;
                        }
                    } else if let Some(records) = &opts.obs_log {
                        // Auto-match latest record by (subject_id, optional situation_id, outcome).
                        let matched = records.iter().rev().find(|r| {
                            let sit_ok = match (&c.situation, r.situation_id.as_str()) {
                                (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                _ => true,
                            };
                            r.subject_id == subj.id && r.outcome == claimed_outcome && sit_ok
                        });
                        match matched {
                            Some(rec) => {
                                if rec.command_sha256 != cur_cmd_sha
                                    || rec.artifact_sha256 != cur_art_sha
                                {
                                    hard_violations.push(HardViolation {
                                        code: "E_STALE_OBSERVATION",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' matched log record #{} on subject '{}' but command_sha256 or artifact_sha256 drifted (re-run praxis observe)",
                                            c.id, rec.seq, subj.id
                                        ),
                                    });
                                    taint_sources
                                        .entry(c.relation.clone())
                                        .or_insert_with(|| "STALE_OBSERVATION".to_string());
                                    claim_ok = false;
                                } else {
                                    log_verified_claim_ids.insert(c.id.clone());
                                }
                            }
                            None => {
                                if opts.require_obs_log {
                                    hard_violations.push(HardViolation {
                                        code: "E_UNVERIFIED_CLAIM_LOG",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' on subject '{}' (outcome={}) has no backing record in observation log (--require-obs-log enforced)",
                                            c.id,
                                            subj.id,
                                            claimed_outcome.as_str()
                                        ),
                                    });
                                    claim_ok = false;
                                } else if claimed_outcome == Outcome::Green {
                                    let ta = TrustedAdmission::granted_by_user(
                                        AdmissionKind::UnloggedPaperGreen,
                                        c.id.clone(),
                                        format!(
                                            "paper-only outcome=green on subject '{}' without matching .obs.jsonl record",
                                            subj.id
                                        ),
                                    );
                                    trusted_admissions.push(ta);
                                    numbered_assumptions.push(NumberedAssumption {
                                        id: ac.next_id(AssumptionGroup::TrustedAdmission),
                                        group: AssumptionGroup::TrustedAdmission,
                                        category: "UNLOGGED_PAPER_GREEN",
                                        entity: c.id.clone(),
                                        summary: format!(
                                            "claim '{}' asserts outcome=green on paper without a cryptographic .obs.jsonl record",
                                            c.id
                                        ),
                                        evidence_basis: "hand-authored claim only (no obs_log binding)".to_string(),
                                        affected_relations: vec![c.relation.clone()],
                                        breakable_by: "agent hand-writing outcome=green without running the subject".to_string(),
                                        agent_exploitable: true,
                                    });
                                }
                            }
                        }
                    } else if opts.require_obs_log {
                        hard_violations.push(HardViolation {
                            code: "E_UNVERIFIED_CLAIM_LOG",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' on subject '{}' requires a verified .obs.jsonl observation log (--require-obs-log enforced)",
                                c.id, subj.id
                            ),
                        });
                        claim_ok = false;
                    } else if claimed_outcome == Outcome::Green {
                        let ta = TrustedAdmission::granted_by_user(
                            AdmissionKind::UnloggedPaperGreen,
                            c.id.clone(),
                            format!(
                                "paper-only outcome=green on subject '{}' with no .obs.jsonl log supplied",
                                subj.id
                            ),
                        );
                        trusted_admissions.push(ta);
                        numbered_assumptions.push(NumberedAssumption {
                            id: ac.next_id(AssumptionGroup::TrustedAdmission),
                            group: AssumptionGroup::TrustedAdmission,
                            category: "UNLOGGED_PAPER_GREEN",
                            entity: c.id.clone(),
                            summary: format!(
                                "claim '{}' asserts outcome=green on paper without a cryptographic .obs.jsonl log",
                                c.id
                            ),
                            evidence_basis: "hand-authored claim only".to_string(),
                            affected_relations: vec![c.relation.clone()],
                            breakable_by: "agent hand-writing outcome=green without executing praxis observe".to_string(),
                            agent_exploitable: true,
                        });
                    }
                }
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
                    continue;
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
                    EvalStatus::Conflict(_) => {}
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

    // 4. Evaluate `ask` / `decide` first so `determinacy=vague` knows which relations have human decisions.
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
    let mut decided_relations: BTreeSet<String> = BTreeSet::new();
    let mut ask_id_by_relation: BTreeMap<String, String> = BTreeMap::new();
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
        if let Some(rel_id) = &a.relation {
            ask_id_by_relation
                .entry(rel_id.clone())
                .or_insert_with(|| a.id.clone());
            if decision.is_some() {
                decided_relations.insert(rel_id.clone());
            }
        }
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

    // 5. Evaluate every `relation` (first pass: local status before BFS taint isolation).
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
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::HumanBoundary),
                group: AssumptionGroup::HumanBoundary,
                category: "UNVERIFIED_SOURCE",
                entity: rel.id.clone(),
                summary: format!("relation '{}' was proposed without human source attribution", rel.id),
                evidence_basis: "verifier proposal awaiting human confirmation".to_string(),
                affected_relations: vec![rel.id.clone()],
                breakable_by: "relation misses or misstates the human's actual requirement".to_string(),
                agent_exploitable: true,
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

        let log_verified = !fresh_supporting.is_empty()
            && fresh_supporting.iter().all(|c| {
                c.subject.is_none() || log_verified_claim_ids.contains(&c.id)
            })
            && fresh_supporting
                .iter()
                .any(|c| log_verified_claim_ids.contains(&c.id));

        let sorry_or_hole_ids: Vec<String> = rel_claims
            .iter()
            .filter(|c| matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole))
            .map(|c| c.id.clone())
            .collect();

        let mut status = if !violated_ids.is_empty() {
            RelationStatus::Violated {
                claim_ids: violated_ids,
            }
        } else if let Some(ref b) = latest_broke {
            let fixed_after_broke = valid_supporting
                .iter()
                .any(|c| c.timeline_seq > b.timeline_seq);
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

        // M6: Enforce 4-state `Determinacy::Vague` gate: undecided `vague` relations cannot hold!
        if rel.determinacy == Determinacy::Vague
            && !decided_relations.contains(&rel.id)
            && !matches!(
                status,
                RelationStatus::Broken { .. }
                    | RelationStatus::Violated { .. }
                    | RelationStatus::Conflict { .. }
            )
        {
            let distinguishing_scenario =
                compute_distinguishing_scenario(prog, hist, rel, &rel_claims);
            let ask_id = ask_id_by_relation.get(&rel.id).cloned();
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::HumanBoundary),
                group: AssumptionGroup::HumanBoundary,
                category: "VAGUE_UNDECIDED",
                entity: rel.id.clone(),
                summary: format!(
                    "relation '{}' has determinacy=vague without a human 'decide'",
                    rel.id
                ),
                evidence_basis: distinguishing_scenario
                    .clone()
                    .unwrap_or_else(|| "awaiting human clarification".to_string()),
                affected_relations: vec![rel.id.clone()],
                breakable_by: "agent guessing a resolution for an ambiguous specification".to_string(),
                agent_exploitable: true,
            });
            status = RelationStatus::VagueUndecided {
                ask_id,
                distinguishing_scenario,
            };
        }

        // Seed upstream failure taint sources for M5 BFS isolation.
        match &status {
            RelationStatus::Broken { .. } => {
                taint_sources
                    .entry(rel.id.clone())
                    .or_insert_with(|| "BROKEN".to_string());
            }
            RelationStatus::Violated { .. } => {
                taint_sources
                    .entry(rel.id.clone())
                    .or_insert_with(|| "VIOLATED".to_string());
            }
            RelationStatus::Conflict { .. } => {
                taint_sources
                    .entry(rel.id.clone())
                    .or_insert_with(|| "CONFLICT".to_string());
            }
            _ => {}
        }

        if matches!(status, RelationStatus::Unheld) {
            axioms.push(AxiomEntry {
                category: "UNBOUND_HOLE_OR_SORRY",
                entity: rel.id.clone(),
                detail: format!("relation '{}' has zero valid supporting evidence", rel.id),
            });
        }

        let honest_tier = classify_honest_tier(&status, log_verified, verifier_proposed);
        relation_evals.push(RelationEval {
            relation: rel.clone(),
            status,
            honest_tier,
            log_verified,
            active_claims: rel_claims,
            broke_history: rel_brokes,
            verifier_proposed,
            bound_use_eval,
        });
    }

    // 6. M5: Nominal Admission Gate (`AdmittedProgram`) + BFS taint isolation along `depends`.
    let admitted = admit_program(prog, &taint_sources);
    let gate_report = admitted.gate_report().clone();
    for ge in &gate_report.errors {
        hard_violations.push(HardViolation {
            code: ge.code,
            line: ge.line,
            entity: ge.entity.clone(),
            message: ge.message.clone(),
        });
    }
    for re in &mut relation_evals {
        if let Some(chain) = gate_report.blocked_relations.get(&re.relation.id) {
            re.status = RelationStatus::Blocked {
                root_cause_chain: chain.clone(),
            };
            re.honest_tier = HonestTier::UnverifiedOrBlocked;
        }
    }

    // 7. Remind in axioms & numbered ledger if `tobe` lacks an active human `commit` ("保住了 ≠ 成了").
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
            let under_rels: Vec<String> = prog
                .relations
                .iter()
                .filter(|r| r.under == t.id)
                .map(|r| r.id.clone())
                .collect();
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::HumanBoundary),
                group: AssumptionGroup::HumanBoundary,
                category: "UNCOMMITTED_TOBE",
                entity: t.id.clone(),
                summary: format!("tobe '{}' has not been confirmed by human practical commit", t.id),
                evidence_basis: "no active commit event".to_string(),
                affected_relations: under_rels,
                breakable_by: "treating held evidence as equivalent to real-world completion".to_string(),
                agent_exploitable: false,
            });
        }
    }

    let kernel_checked = hard_violations.is_empty();
    let has_unverified_sorry_or_failure = relation_evals.iter().any(|r| {
        matches!(
            r.status,
            RelationStatus::Broken { .. }
                | RelationStatus::Violated { .. }
                | RelationStatus::Conflict { .. }
                | RelationStatus::Blocked { .. }
                | RelationStatus::VagueUndecided { .. }
                | RelationStatus::SorryOrHole { .. }
                | RelationStatus::Unheld
        )
    });
    let clean = kernel_checked && trusted_admissions.is_empty() && !has_unverified_sorry_or_failure;

    PraxisReport {
        tobes,
        relations: relation_evals,
        asks,
        hard_violations,
        jargon_leaks,
        axioms,
        kernel_checked,
        clean,
        trusted_admissions,
        numbered_assumptions,
        gate_report,
        pin_status: opts.pin_status.clone(),
        obs_log_status: opts.obs_log_status.clone(),
    }
}

fn classify_honest_tier(
    status: &RelationStatus,
    log_verified: bool,
    verifier_proposed: bool,
) -> HonestTier {
    match status {
        RelationStatus::Broken { .. }
        | RelationStatus::Violated { .. }
        | RelationStatus::Conflict { .. } => HonestTier::ConfirmedViolation,
        RelationStatus::Blocked { .. }
        | RelationStatus::SorryOrHole { .. }
        | RelationStatus::VagueUndecided { .. }
        | RelationStatus::Unheld => HonestTier::UnverifiedOrBlocked,
        RelationStatus::NeedsReread { .. } => HonestTier::BoundedOrAttention,
        RelationStatus::Held {
            strongest_modality,
            ever_broke,
            ..
        } => {
            if *ever_broke || verifier_proposed {
                HonestTier::BoundedOrAttention
            } else if *strongest_modality == Modality::Necessary {
                HonestTier::VerifiedHeld
            } else if log_verified
                && matches!(
                    strongest_modality,
                    Modality::General | Modality::Cases | Modality::Measured
                )
            {
                HonestTier::VerifiedHeld
            } else {
                HonestTier::BoundedOrAttention
            }
        }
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
