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

use crate::anchor::{compute_anchored_scope_sha256, parse_anchor_spec, AnchorError};
use crate::eval::{eval_use, EvalStatus, UseEval};
use crate::gate::{admit_program, downstream_dependents, GateReport};
use crate::history::{sha256_hex, ResolvedHistory};
use crate::inquire::{inquire_adaptive, PlanNode, Strategy};
use crate::ir::{
    escape_str, BrokeEvent, Claim, ClaimVerdict, Determinacy, DeviceTarget, Modality, Outcome,
    Program, Relation, StepBudget, Subject, SubjectKind,
};
use crate::obs::{
    compute_kill_ratio_pct, compute_scope_sha256, MutationWitnessMeta, ObservationRecord,
};
use crate::pin::ArtifactMap;
use crate::trust::{
    AdmissionKind, AssumptionGroup, EvidenceCalibration, NumberedAssumption, TrustedAdmission,
    VerdictAxioms,
};
use crate::vet::{detect_vacuous_run_command, scan_unicode_deception};
use crate::PRAXIS_KERNEL_BUILD_ID;
use std::collections::{BTreeMap, BTreeSet};

/// Pure in-memory verification inputs (zero filesystem or process I/O inside `praxis-kernel`).
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Pre-loaded bytes for any `subject.artifact` paths.
    pub artifacts: ArtifactMap,
    /// Pre-recorded I/O errors encountered by the host while reading declared artifacts.
    pub missing_artifacts: BTreeMap<String, String>,
    /// Pre-loaded deterministic `(rel_path -> bytes)` snapshots for every `subject.scope` declaration.
    pub scope_snapshots: BTreeMap<String, ArtifactMap>,
    /// Pre-recorded scope expansion errors (path traversal `..`, missing file, empty glob).
    pub scope_errors: BTreeMap<String, String>,
    /// Optional cryptographically verified observation log records.
    pub obs_log: Option<Vec<ObservationRecord>>,
    /// If true, every subject-bound supporting claim MUST match a fresh `.obs.jsonl` record.
    pub require_obs_log: bool,
    /// If true, every executable subject's `outcome=green` claim MUST bind a valid `seen_red` witness.
    pub require_seen_red: bool,
    /// If true, every executable subject's `outcome=green` claim MUST bind an automated clean-compiling
    /// source-mutation witness (`mutation_witness` in `.obs.jsonl`), blocking colluding manual `probe_fail`.
    pub require_mutation_witness: bool,
    /// Optional AnTT-style strict slot requirement (e.g. `Some("without-holes")`).
    /// Rejects cross-slot or unstamped logs, and under `"without-holes"` forbids `sorry`/holes & `TrustedAdmission`.
    pub require_slot: Option<String>,
    /// Optional minimum clean-evaluable mutation kill ratio percentage (`0..=100`, integer floor).
    pub min_kill_ratio_pct: Option<u8>,
    /// If true, every matched observation record MUST have been recorded under `--clean-env`.
    pub require_clean_env: bool,
    /// If true, pin verification was bypassed via `--allow-spec-edit` (records `TrustedAdmission` -> `clean = false`).
    pub allow_spec_edit: bool,
    /// If true, `--git-base <rev>` drift was bypassed via `--allow-spec-edit` (records `GitAnchorBypass` -> `clean = false`).
    pub git_anchor_bypass: bool,
    /// Optional deterministic AnTT-style step budget (`--step-limit <N>`). When exceeded, fails closed
    /// with `E_STEP_LIMIT_EXCEEDED`.
    pub step_limit: Option<usize>,
    /// Optional raw `.px` source texts (`file_path -> contents`) for full-file Unicode/BiDi/Tab-comment
    /// deception scanning (`E_CONTRACT_DECEPTION_UNICODE`).
    pub raw_px_sources: BTreeMap<String, String>,
    /// Human-readable pin check status for `.verdict.axioms` reporting.
    pub pin_status: String,
    /// Human-readable `--git-base` trust anchor status for `.verdict.axioms` reporting.
    pub git_base_status: String,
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
    pub git_base_status: String,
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
            kernel_build_id: PRAXIS_KERNEL_BUILD_ID,
            kernel_checked: self.kernel_checked,
            clean: self.clean,
            pin_status: if self.pin_status.is_empty() {
                "not_checked".to_string()
            } else {
                self.pin_status.clone()
            },
            git_base_status: if self.git_base_status.is_empty() {
                "not_checked".to_string()
            } else {
                self.git_base_status.clone()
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

fn slot_matches_required(record_slot: &str, required_slot: &str) -> bool {
    record_slot == required_slot
}

fn clean_env_satisfied(env_mode: &str) -> bool {
    env_mode.starts_with("clean")
}

fn without_holes_has_contamination(has_trusted_admissions: bool, has_sorry_or_hole: bool) -> bool {
    has_trusted_admissions || has_sorry_or_hole
}

fn kill_ratio_meets_min(mw: &MutationWitnessMeta, min_pct: u8) -> bool {
    compute_kill_ratio_pct(mw) >= (min_pct as usize)
}

fn record_is_zero_tests(rec: &ObservationRecord) -> bool {
    !rec.vacuous_reason.is_empty()
}

fn anchor_resolution_ok(res: &Result<String, AnchorError>) -> bool {
    res.is_ok()
}

fn anchored_scope_matches(expected: &str, observed: &str) -> bool {
    !expected.is_empty() && expected == observed
}

fn device_requirement_satisfied(required: Option<DeviceTarget>, rec: &ObservationRecord) -> bool {
    let Some(req) = required else {
        return true;
    };
    if req == DeviceTarget::Any {
        return true;
    }
    rec.hw_metrics
        .as_ref()
        .map(|m| req.matches_observed(&m.observed_device))
        .unwrap_or(false)
}

fn numerical_nan_inf_clean(forbid_nan: bool, rec: &ObservationRecord) -> bool {
    if !forbid_nan {
        return true;
    }
    rec.hw_metrics
        .as_ref()
        .map(|m| m.nan_count == 0 && m.inf_count == 0)
        .unwrap_or(false)
}

fn rational_le_str(observed: &str, limit: &str) -> bool {
    let Ok(obs_r) = crate::ir::Rational::parse_scientific_decimal(observed) else {
        return false;
    };
    let Ok(lim_r) = crate::ir::Rational::parse_scientific_decimal(limit) else {
        return false;
    };
    obs_r <= lim_r
}

fn numerical_tolerance_satisfied(subj: &Subject, rec: &ObservationRecord) -> bool {
    let abs_ok = match subj.max_abs_err.as_deref() {
        None => true,
        Some(limit) => rec
            .hw_metrics
            .as_ref()
            .filter(|m| !m.max_abs_err.trim().is_empty())
            .map(|m| rational_le_str(&m.max_abs_err, limit))
            .unwrap_or(false),
    };
    let rel_ok = match subj.max_rel_err.as_deref() {
        None => true,
        Some(limit) => rec
            .hw_metrics
            .as_ref()
            .filter(|m| !m.max_rel_err.trim().is_empty())
            .map(|m| rational_le_str(&m.max_rel_err, limit))
            .unwrap_or(false),
    };
    abs_ok && rel_ok
}

fn resource_oom_clean(forbid_oom: bool, rec: &ObservationRecord) -> bool {
    if !forbid_oom {
        return true;
    }
    rec.hw_metrics
        .as_ref()
        .map(|m| !m.oom_detected)
        .unwrap_or(false)
}

fn determinism_requirement_satisfied(
    required_runs: Option<usize>,
    rec: &ObservationRecord,
) -> bool {
    match required_runs {
        Some(n) if n > 1 => rec
            .hw_metrics
            .as_ref()
            .and_then(|m| m.determinism_ok)
            .unwrap_or(false),
        _ => true,
    }
}

fn has_vacuous_run_bypass(cmd: &str) -> bool {
    !is_noop_command(cmd) && detect_vacuous_run_command(cmd).is_some()
}

/// Deterministic canonical verification step cost shared identically between `praxis-kernel`
/// and the clean-room `ref_oracle` for AnTT-style finite `--step-limit` enforcement.
pub fn canonical_verify_step_cost(prog: &Program, hist: &ResolvedHistory) -> usize {
    let mut steps = prog
        .tobes
        .len()
        .saturating_add(prog.tobe_changes.len())
        .saturating_add(prog.subjects.len())
        .saturating_add(prog.claims.len())
        .saturating_add(prog.relations.len())
        .saturating_add(prog.brokes.len())
        .saturating_add(prog.asks.len())
        .saturating_add(prog.decisions.len());
    for _ in &prog.uses {
        steps = steps
            .saturating_add(prog.worlds.len())
            .saturating_add(hist.active_evidence.len())
            .saturating_add(1);
    }
    steps.max(1)
}

fn step_budget_satisfied(steps_needed: usize, limit: Option<usize>) -> bool {
    match limit {
        Some(lim) => {
            let mut b = StepBudget::new(lim);
            b.tick(steps_needed).is_ok()
        }
        None => true,
    }
}

/// Apply all Layer 1 GPU/numerical hardware gates to a matched `ObservationRecord`.
/// Returns `true` iff every declared hardware/numerical constraint passed.
fn enforce_hw_numerical_gates(
    c: &Claim,
    subj: &Subject,
    rec: &ObservationRecord,
    hard_violations: &mut Vec<HardViolation>,
    taint_sources: &mut BTreeMap<String, String>,
) -> bool {
    let mut ok = true;
    if !device_requirement_satisfied(subj.device, rec) {
        let obs_dev = rec
            .hw_metrics
            .as_ref()
            .map(|m| m.observed_device.as_str())
            .unwrap_or("unrecorded");
        let req_dev = subj.device.map(|d| d.as_str()).unwrap_or("any");
        hard_violations.push(HardViolation {
            code: "E_DEVICE_MISMATCH",
            line: c.line,
            entity: c.id.clone(),
            message: format!(
                "claim '{}' on subject '{}' requires device={}, but log record #{} ran on observed_device='{}'",
                c.id, subj.id, req_dev, rec.seq, obs_dev
            ),
        });
        taint_sources
            .entry(c.relation.clone())
            .or_insert_with(|| "DEVICE_MISMATCH".to_string());
        ok = false;
    }
    if !numerical_nan_inf_clean(subj.forbid_nan, rec) {
        let (nans, infs) = rec
            .hw_metrics
            .as_ref()
            .map(|m| (m.nan_count, m.inf_count))
            .unwrap_or((0, 0));
        let detail = if rec.hw_metrics.is_none() {
            "missing hw_metrics (forbid_nan=true requires metrics)".to_string()
        } else {
            format!("nan_count={}, inf_count={}", nans, infs)
        };
        hard_violations.push(HardViolation {
            code: "E_NUMERICAL_NAN_INF",
            line: c.line,
            entity: c.id.clone(),
            message: format!(
                "claim '{}' on subject '{}' violated forbid_nan=true in log record #{}: {}",
                c.id, subj.id, rec.seq, detail
            ),
        });
        taint_sources
            .entry(c.relation.clone())
            .or_insert_with(|| "NUMERICAL_NAN_INF".to_string());
        ok = false;
    }
    if !numerical_tolerance_satisfied(subj, rec) {
        let obs_abs = rec
            .hw_metrics
            .as_ref()
            .filter(|m| !m.max_abs_err.trim().is_empty())
            .map(|m| m.max_abs_err.as_str())
            .unwrap_or("missing");
        let obs_rel = rec
            .hw_metrics
            .as_ref()
            .filter(|m| !m.max_rel_err.trim().is_empty())
            .map(|m| m.max_rel_err.as_str())
            .unwrap_or("missing");
        hard_violations.push(HardViolation {
            code: "E_NUMERICAL_TOLERANCE_EXCEEDED",
            line: c.line,
            entity: c.id.clone(),
            message: format!(
                "claim '{}' on subject '{}' exceeded declared numerical tolerance in log record #{} (observed max_abs_err={}, max_rel_err={})",
                c.id, subj.id, rec.seq, obs_abs, obs_rel
            ),
        });
        taint_sources
            .entry(c.relation.clone())
            .or_insert_with(|| "NUMERICAL_TOLERANCE_EXCEEDED".to_string());
        ok = false;
    }
    if !resource_oom_clean(subj.forbid_oom, rec) {
        hard_violations.push(HardViolation {
            code: "E_RESOURCE_OOM_ABORT",
            line: c.line,
            entity: c.id.clone(),
            message: format!(
                "claim '{}' on subject '{}' violated forbid_oom=true in log record #{} (OOM detected or hw_metrics absent)",
                c.id, subj.id, rec.seq
            ),
        });
        taint_sources
            .entry(c.relation.clone())
            .or_insert_with(|| "RESOURCE_OOM_ABORT".to_string());
        ok = false;
    }
    if !determinism_requirement_satisfied(subj.deterministic_runs, rec) {
        hard_violations.push(HardViolation {
            code: "E_NONDETERMINISTIC_RUN",
            line: c.line,
            entity: c.id.clone(),
            message: format!(
                "claim '{}' on subject '{}' requires deterministic_runs={} but log record #{} did not confirm determinism_ok=true",
                c.id,
                subj.id,
                subj.deterministic_runs.unwrap_or(0),
                rec.seq
            ),
        });
        taint_sources
            .entry(c.relation.clone())
            .or_insert_with(|| "NONDETERMINISTIC_RUN".to_string());
        ok = false;
    }
    ok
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

const CODE_FILE_EXTENSIONS: &[&str] = &[
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".cpp", ".cc", ".c", ".h", ".hpp",
    ".px", ".jsonl", ".toml", ".yaml", ".yml", ".json", ".sh", ".lean", ".sql",
];

const CODE_PATH_PREFIXES: &[&str] = &[
    "src/", "crates/", "tests/", "scripts/", "lib/", "pkg/", "cmd/", "./", "../",
];

fn is_cli_flag_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'-' || bytes[1] != b'-' {
        return false;
    }
    if !bytes[2].is_ascii_lowercase() {
        return false;
    }
    bytes[2..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes[2..].iter().any(|b| b.is_ascii_alphanumeric())
}

fn is_internal_error_code_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 4 || bytes[0] != b'E' || bytes[1] != b'_' {
        return false;
    }
    bytes[2..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        && bytes[2..].iter().any(|b| b.is_ascii_uppercase())
}

fn is_namespace_or_code_path_token(tok: &str) -> bool {
    if let Some((lhs, rhs)) = tok.split_once("::") {
        if !lhs.is_empty()
            && !rhs.is_empty()
            && lhs
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
            && rhs
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
        {
            return true;
        }
    }
    let lower = tok.to_ascii_lowercase();
    for ext in CODE_FILE_EXTENSIONS {
        if lower.ends_with(ext) && lower.len() > ext.len() {
            let stem = &lower[..lower.len() - ext.len()];
            if stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
                && stem.bytes().any(|b| b.is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    for pref in CODE_PATH_PREFIXES {
        if lower.starts_with(pref) && lower.len() > pref.len() {
            let rest = &lower[pref.len()..];
            if rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
                && rest.bytes().any(|b| b.is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    false
}

fn is_snake_case_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_lowercase() || !tok.contains('_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return false;
    }
    let parts: Vec<&str> = tok.split('_').collect();
    parts.len() >= 2 && parts.iter().all(|p| !p.is_empty())
}

fn is_camel_or_pascal_case_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    // At least one internal lower->Upper transition (`camelCase` or `PascalCase`).
    // Ordinary capitalized words (`Praxis`, `Lean`, `Rust`) and acronyms (`PX`, `HTTP`) do NOT match.
    bytes.windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

fn split_morphological_tokens(text: &str) -> Vec<&str> {
    let is_delim = |c: char| -> bool {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | ','
                    | '"'
                    | '\''
                    | ';'
                    | '!'
                    | '?'
                    | '|'
                    | '`'
                    | '='
                    | '，'
                    | '。'
                    | '；'
                    | '：'
                    | '、'
                    | '！'
                    | '？'
                    | '（'
                    | '）'
                    | '【'
                    | '】'
                    | '《'
                    | '》'
                    | '「'
                    | '」'
                    | '『'
                    | '』'
                    | '“'
                    | '”'
                    | '‘'
                    | '’'
                    | '—'
            )
            // Also split around CJK characters so ASCII code tokens embedded inside Chinese text
            // (e.g. `修改obs_hash字段` or `调用HonestTier分类`) are cleanly isolated!
            || (!c.is_ascii())
    };
    let mut out = Vec::new();
    for raw in text.split(is_delim) {
        let trimmed = raw.trim_end_matches(|c: char| matches!(c, '.' | ':' | '-'));
        let trimmed = if trimmed.starts_with("--") {
            trimmed
        } else {
            trimmed.trim_start_matches(|c: char| matches!(c, ':' | '-'))
        };
        if !trimmed.is_empty() {
            out.push(trimmed);
        }
    }
    out
}

/// Scan human-facing text against EN+ZH jargon denylists AND 5-category ASD-STE100
/// morphological code-leak detectors (respecting `allow` exemptions).
pub fn scan_jargon(
    text: &str,
    line: usize,
    entity: &str,
    allowed_lower: &BTreeSet<String>,
    out: &mut Vec<JargonLeak>,
) {
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let lower = text.to_ascii_lowercase();
    for &term in JARGON_DENYLIST_EN {
        if allowed_lower.contains(term) {
            continue;
        }
        if contains_jargon_token_en(&lower, term) && seen_lower.insert(term.to_string()) {
            out.push(JargonLeak {
                line,
                entity: entity.to_string(),
                term: term.to_string(),
                excerpt: text.to_string(),
            });
        }
    }
    // Check ZH terms (longest first in list; avoid reporting a shorter substring already covered by a longer match).
    let mut matched_zh: Vec<&str> = Vec::new();
    for &term in JARGON_DENYLIST_ZH {
        if allowed_lower.contains(term) {
            continue;
        }
        if matched_zh.iter().any(|longer| longer.contains(term)) {
            continue;
        }
        if text.contains(term) && seen_lower.insert(term.to_string()) {
            matched_zh.push(term);
            out.push(JargonLeak {
                line,
                entity: entity.to_string(),
                term: term.to_string(),
                excerpt: text.to_string(),
            });
        }
    }
    // Check 5 ASD-STE100 morphological code-leak categories:
    // (1) --cli-flag, (2) E_* internal error codes, (3) :: namespace / code file paths & extensions,
    // (4) snake_case identifiers, (5) camelCase / PascalCase compound code identifiers.
    for tok in split_morphological_tokens(text) {
        let tok_lower = tok.to_ascii_lowercase();
        if allowed_lower.contains(&tok_lower) {
            continue;
        }
        let is_code_leak = is_cli_flag_token(tok)
            || is_internal_error_code_token(tok)
            || is_namespace_or_code_path_token(tok)
            || is_snake_case_token(tok)
            || is_camel_or_pascal_case_token(tok);
        if is_code_leak && seen_lower.insert(tok_lower) {
            out.push(JargonLeak {
                line,
                entity: entity.to_string(),
                term: tok.to_string(),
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
            calibration: EvidenceCalibration::Manual,
            affected_relations: prog.relations.iter().map(|r| r.id.clone()).collect(),
            breakable_by: "silent edits to pinned relations, commands, or verifier artifacts".to_string(),
            agent_exploitable: true,
        });
    }

    // Record Git base trust-anchor bypass as an explicit TrustedAdmission (forces clean = false).
    if opts.git_anchor_bypass {
        let ta = TrustedAdmission::granted_by_user(
            AdmissionKind::GitAnchorBypass,
            "git-base".to_string(),
            format!(
                "caller bypassed read-only Git trust anchor ({}) via --allow-spec-edit",
                opts.git_base_status
            ),
        );
        trusted_admissions.push(ta);
        numbered_assumptions.push(NumberedAssumption {
            id: ac.next_id(AssumptionGroup::TrustedAdmission),
            group: AssumptionGroup::TrustedAdmission,
            category: "TRUSTED_ADMISSION_GIT_ANCHOR_BYPASS",
            entity: "git-base".to_string(),
            summary: "read-only Git base spec anchor bypassed via --allow-spec-edit".to_string(),
            evidence_basis: "explicit user CLI flag over git-base drift".to_string(),
            calibration: EvidenceCalibration::Manual,
            affected_relations: prog.relations.iter().map(|r| r.id.clone()).collect(),
            breakable_by: "unauthorized edits to pinned spec compared against Git base ref".to_string(),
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

    // 1b. Deterministic AnTT-style step budget (`--step-limit <N>`).
    let steps_needed = canonical_verify_step_cost(prog, hist);
    if !step_budget_satisfied(steps_needed, opts.step_limit) {
        hard_violations.push(HardViolation {
            code: "E_STEP_LIMIT_EXCEEDED",
            line: 1,
            entity: "program".to_string(),
            message: format!(
                "verification requires {} deterministic steps which exceeds --step-limit={}",
                steps_needed,
                opts.step_limit.unwrap_or(0)
            ),
        });
    }

    // 1c. Stage A anti-deception Unicode/BiDi/homoglyph/Tab-comment gate (`E_CONTRACT_DECEPTION_UNICODE`).
    {
        let mut unicode_hits = Vec::new();
        for (path, raw_src) in &opts.raw_px_sources {
            for (idx, raw_line) in raw_src.lines().enumerate() {
                scan_unicode_deception(
                    &format!("file:{}", path),
                    idx + 1,
                    raw_line,
                    &mut unicode_hits,
                );
            }
        }
        if opts.raw_px_sources.is_empty() {
            for t in &prog.tobes {
                scan_unicode_deception(&format!("tobe:{}", t.id), t.line, &t.text, &mut unicode_hits);
            }
            for r in &prog.relations {
                scan_unicode_deception(
                    &format!("relation:{}", r.id),
                    r.line,
                    &r.statement,
                    &mut unicode_hits,
                );
                scan_unicode_deception(
                    &format!("relation:{}:cancel", r.id),
                    r.line,
                    &r.cancel,
                    &mut unicode_hits,
                );
            }
            for s in &prog.subjects {
                if let Some(cmd) = &s.run {
                    scan_unicode_deception(
                        &format!("subject:{}", s.id),
                        s.line,
                        cmd,
                        &mut unicode_hits,
                    );
                }
            }
            for c in &prog.claims {
                if let Some(det) = &c.detail {
                    scan_unicode_deception(
                        &format!("claim:{}", c.id),
                        c.line,
                        det,
                        &mut unicode_hits,
                    );
                }
            }
            for a in &prog.asks {
                scan_unicode_deception(
                    &format!("ask:{}", a.id),
                    a.line,
                    &a.question,
                    &mut unicode_hits,
                );
            }
        }
        for hit in unicode_hits {
            hard_violations.push(HardViolation {
                code: "E_CONTRACT_DECEPTION_UNICODE",
                line: hit.line,
                entity: hit.entity,
                message: hit.message,
            });
        }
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
            calibration: EvidenceCalibration::Manual,
            affected_relations: Vec::new(),
            breakable_by: "human reader unfamiliar with exempted term".to_string(),
            agent_exploitable: false,
        });
    }
    for g in &prog.glossaries {
        let basis = g
            .because
            .as_deref()
            .unwrap_or("human-pinned project glossary");
        let actor = g.by.as_deref().unwrap_or("owner");
        for term in &g.allow {
            allowed_lower.insert(term.to_ascii_lowercase());
            axioms.push(AxiomEntry {
                category: "PINNED_GLOSSARY",
                entity: term.clone(),
                detail: format!("glossary term pinned by {actor}: {basis}"),
            });
            numbered_assumptions.push(NumberedAssumption {
                id: ac.next_id(AssumptionGroup::HumanBoundary),
                group: AssumptionGroup::HumanBoundary,
                category: "PINNED_GLOSSARY",
                entity: term.clone(),
                summary: format!("glossary term '{}' human-pinned", term),
                evidence_basis: basis.to_string(),
                calibration: EvidenceCalibration::Manual,
                affected_relations: Vec::new(),
                breakable_by: "human reader unfamiliar with pinned domain glossary term".to_string(),
                agent_exploitable: false,
            });
        }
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
                calibration: EvidenceCalibration::Manual,
                affected_relations: Vec::new(),
                breakable_by: "mislabelled situation setup or mismatched revision".to_string(),
                agent_exploitable: true,
            });
        }
    }

    // Inspect subjects & pre-loaded artifacts/scopes (zero filesystem I/O!).
    let mut lean_sorry_subjects: BTreeSet<String> = BTreeSet::new();
    let mut missing_artifact_subjects: BTreeMap<String, String> = BTreeMap::new();
    let mut invalid_scope_subjects: BTreeMap<String, String> = BTreeMap::new();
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
                calibration: EvidenceCalibration::Manual,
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
                calibration: EvidenceCalibration::Manual,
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
        if !s.scope.is_empty() {
            for pat in &s.scope {
                let p = pat.trim();
                let escapes = p.is_empty()
                    || p.starts_with('/')
                    || p.starts_with('\\')
                    || p.split(['/', '\\']).any(|seg| seg == "..");
                if escapes {
                    invalid_scope_subjects.insert(
                        s.id.clone(),
                        format!(
                            "scope pattern '{}' is invalid (must be a non-empty workspace-relative path without '..')",
                            pat
                        ),
                    );
                    break;
                }
            }
            if !invalid_scope_subjects.contains_key(&s.id) {
                if let Some(err_msg) = opts.scope_errors.get(&s.id) {
                    invalid_scope_subjects.insert(s.id.clone(), err_msg.clone());
                }
            }
        }
    }

    let mut invalid_anchor_subjects: BTreeMap<String, (&'static str, String)> = BTreeMap::new();
    for s in &prog.subjects {
        if s.anchors.is_empty() {
            continue;
        }
        let mut bad: Option<(&'static str, String)> = None;
        for raw_a in &s.anchors {
            if let Err(err) = parse_anchor_spec(raw_a) {
                bad = Some((err.code, err.to_string()));
                break;
            }
        }
        if bad.is_none() {
            if let Some(files) = opts.scope_snapshots.get(&s.id) {
                let res = compute_anchored_scope_sha256(&s.anchors, files);
                if !anchor_resolution_ok(&res) {
                    if let Err(err) = res {
                        bad = Some((err.code, err.to_string()));
                    }
                }
            }
        }
        if let Some((code, msg)) = bad {
            hard_violations.push(HardViolation {
                code,
                line: s.line,
                entity: s.id.clone(),
                message: format!("subject '{}': {}", s.id, msg),
            });
            invalid_anchor_subjects.insert(s.id.clone(), (code, msg));
        }
    }

    for ch in &prog.changes {
        axioms.push(AxiomEntry {
            category: "CHANGE_WINDOW",
            entity: ch.id.clone(),
            detail: format!(
                "audited multi-PR change window allows=[{}] expires={} by={} — {}",
                ch.allows.join(", "),
                ch.expires,
                ch.by.as_deref().unwrap_or("unspecified"),
                ch.reason
            ),
        });
        numbered_assumptions.push(NumberedAssumption {
            id: ac.next_id(AssumptionGroup::HumanBoundary),
            group: AssumptionGroup::HumanBoundary,
            category: "CHANGE_WINDOW",
            entity: ch.id.clone(),
            summary: format!(
                "temporary change window '{}' permits edits to [{}] until {}",
                ch.id,
                ch.allows.join(", "),
                ch.expires
            ),
            evidence_basis: "pinned `change` window declaration".to_string(),
            calibration: EvidenceCalibration::Manual,
            affected_relations: ch.allows.clone(),
            breakable_by: "stale or unclosed change window left open past expiration".to_string(),
            agent_exploitable: false,
        });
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
                calibration: EvidenceCalibration::Manual,
                affected_relations: vec![c.relation.clone()],
                breakable_by: "untested practical failure in the unverified gap".to_string(),
                agent_exploitable: false,
            });
            valid_claim_ids.insert(c.id.clone());
            continue;
        }

        // Unreadable outcome can NEVER support Holds / Flips / NoEffect.
        if c.outcome == Some(Outcome::Unreadable) && c.verdict.is_supporting() {
            let vacuous_hit = c.obs_hash.as_deref().and_then(|pref| {
                let pnorm = pref.trim().to_ascii_lowercase();
                opts.obs_log.as_ref().and_then(|records| {
                    records
                        .iter()
                        .rev()
                        .find(|r| r.record_hash.starts_with(&pnorm))
                        .filter(|r| record_is_zero_tests(r))
                })
            });
            if let Some(vrec) = vacuous_hit {
                hard_violations.push(HardViolation {
                    code: "E_ZERO_TESTS_EXECUTED",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!(
                        "claim '{}' cites log record #{} which executed 0 tests ({}) and cannot support verdict={}",
                        c.id,
                        vrec.seq,
                        vrec.vacuous_reason,
                        c.verdict.as_str()
                    ),
                });
                taint_sources
                    .entry(c.relation.clone())
                    .or_insert_with(|| "ZERO_TESTS_EXECUTED".to_string());
            } else {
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
            }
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
                } else if let Some(cmd) = subj.run.as_deref() {
                    if has_vacuous_run_bypass(cmd) {
                        hard_violations.push(HardViolation {
                            code: "E_CONTRACT_VACUOUS_RUN",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "vacuous shell-bypass command blocked on subject '{}': `{}`",
                                subj.id,
                                cmd.trim()
                            ),
                        });
                        claim_ok = false;
                    }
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
                if let Some(err_msg) = invalid_scope_subjects.get(&subj.id) {
                    hard_violations.push(HardViolation {
                        code: "E_INVALID_SCOPE",
                        line: c.line,
                        entity: c.id.clone(),
                        message: format!("subject '{}': {}", subj.id, err_msg),
                    });
                    claim_ok = false;
                }
                if invalid_anchor_subjects.contains_key(&subj.id) {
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

            // M2 + P2-1: Cryptographic `claim ↔ .obs.jsonl` binding & live command/artifact/scope freshness verification.
            let cur_cmd_sha = sha256_hex(subj.run.as_deref().unwrap_or("").as_bytes());
            let cur_art_sha = match &subj.artifact {
                Some(art) => opts
                    .artifacts
                    .get(art)
                    .map(|b| sha256_hex(b))
                    .unwrap_or_default(),
                None => String::new(),
            };
            let has_scope_or_anchors = !subj.scope.is_empty() || !subj.anchors.is_empty();
            let cur_scope_sha = if !has_scope_or_anchors {
                String::new()
            } else if let Some(files) = opts.scope_snapshots.get(&subj.id).filter(|m| !m.is_empty())
            {
                if !subj.anchors.is_empty() {
                    compute_anchored_scope_sha256(&subj.anchors, files).unwrap_or_default()
                } else {
                    compute_scope_sha256(files)
                }
            } else {
                String::new()
            };

            if c.verdict.is_supporting() {
                if let Some(claimed_outcome) = c.outcome {
                    let check_scope_drifted = |rec: &ObservationRecord| -> bool {
                        if !has_scope_or_anchors {
                            !rec.scope_sha256.is_empty()
                        } else if !subj.anchors.is_empty() {
                            !anchored_scope_matches(&cur_scope_sha, &rec.scope_sha256)
                        } else {
                            cur_scope_sha.is_empty() || rec.scope_sha256 != cur_scope_sha
                        }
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
                                    let scope_drifted = check_scope_drifted(rec);
                                    if rec.subject_id == subj.id
                                        && sit_ok
                                        && record_is_zero_tests(rec)
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_ZERO_TESTS_EXECUTED",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' obs_hash='{}' points to log record #{} with zero tests executed ({})",
                                                c.id, prefix, rec.seq, rec.vacuous_reason
                                            ),
                                        });
                                        taint_sources
                                            .entry(c.relation.clone())
                                            .or_insert_with(|| "ZERO_TESTS_EXECUTED".to_string());
                                        claim_ok = false;
                                    } else if rec.subject_id != subj.id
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
                                        || scope_drifted
                                    {
                                        let reason = if scope_drifted {
                                            "scoped source files (scope_sha256)"
                                        } else {
                                            "command_sha256 or artifact_sha256"
                                        };
                                        hard_violations.push(HardViolation {
                                            code: "E_STALE_OBSERVATION",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' obs_hash='{}' is stale: current {} drifted from log record #{}",
                                                c.id, prefix, reason, rec.seq
                                            ),
                                        });
                                        taint_sources
                                            .entry(c.relation.clone())
                                            .or_insert_with(|| "STALE_OBSERVATION".to_string());
                                        claim_ok = false;
                                    } else {
                                        let mut rec_hygiene_ok = true;
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if !slot_matches_required(&rec.slot, req_slot) {
                                                hard_violations.push(HardViolation {
                                                    code: "E_SLOT_CONTAMINATION",
                                                    line: c.line,
                                                    entity: c.id.clone(),
                                                    message: format!(
                                                        "claim '{}' obs_hash='{}' matched log record #{} from slot '{}' (required slot '{}')",
                                                        c.id, prefix, rec.seq, rec.slot, req_slot
                                                    ),
                                                });
                                                taint_sources
                                                    .entry(c.relation.clone())
                                                    .or_insert_with(|| "SLOT_CONTAMINATION".to_string());
                                                claim_ok = false;
                                                rec_hygiene_ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !clean_env_satisfied(&rec.env_mode)
                                        {
                                            hard_violations.push(HardViolation {
                                                code: "E_UNCLEAN_ENV_OBSERVATION",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' obs_hash='{}' matched log record #{} without --clean-env hygiene (env_mode='{}')",
                                                    c.id, prefix, rec.seq, rec.env_mode
                                                ),
                                            });
                                            taint_sources
                                                .entry(c.relation.clone())
                                                .or_insert_with(|| "UNCLEAN_ENV_OBSERVATION".to_string());
                                            claim_ok = false;
                                            rec_hygiene_ok = false;
                                        }
                                        if !enforce_hw_numerical_gates(
                                            c,
                                            subj,
                                            rec,
                                            &mut hard_violations,
                                            &mut taint_sources,
                                        ) {
                                            claim_ok = false;
                                            rec_hygiene_ok = false;
                                        }
                                        if rec_hygiene_ok {
                                            log_verified_claim_ids.insert(c.id.clone());
                                        }
                                        if !rec.kernel_build_id.is_empty()
                                            && rec.kernel_build_id != PRAXIS_KERNEL_BUILD_ID
                                        {
                                            numbered_assumptions.push(NumberedAssumption {
                                                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                                                group: AssumptionGroup::ArtifactOrCommand,
                                                category: "KERNEL_BUILD_DRIFT",
                                                entity: c.id.clone(),
                                                summary: format!(
                                                    "claim '{}' log record #{} was produced by kernel build {}.. (current build {}..)",
                                                    c.id,
                                                    rec.seq,
                                                    &rec.kernel_build_id[..rec.kernel_build_id.len().min(12)],
                                                    &PRAXIS_KERNEL_BUILD_ID[..PRAXIS_KERNEL_BUILD_ID.len().min(12)]
                                                ),
                                                evidence_basis: "compile-time PRAXIS_KERNEL_BUILD_ID comparison".to_string(),
                                                calibration: EvidenceCalibration::MachineChecked,
                                                affected_relations: vec![c.relation.clone()],
                                                breakable_by: "semantic drift between older observer binary and current verifier kernel".to_string(),
                                                agent_exploitable: true,
                                            });
                                        }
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
                                let scope_drifted = check_scope_drifted(rec);
                                if record_is_zero_tests(rec) {
                                    hard_violations.push(HardViolation {
                                        code: "E_ZERO_TESTS_EXECUTED",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' matched log record #{} on subject '{}' which executed 0 tests ({})",
                                            c.id, rec.seq, subj.id, rec.vacuous_reason
                                        ),
                                    });
                                    taint_sources
                                        .entry(c.relation.clone())
                                        .or_insert_with(|| "ZERO_TESTS_EXECUTED".to_string());
                                    claim_ok = false;
                                } else if rec.command_sha256 != cur_cmd_sha
                                    || rec.artifact_sha256 != cur_art_sha
                                    || scope_drifted
                                {
                                    let reason = if scope_drifted {
                                        "scope_sha256"
                                    } else {
                                        "command_sha256 or artifact_sha256"
                                    };
                                    hard_violations.push(HardViolation {
                                        code: "E_STALE_OBSERVATION",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' matched log record #{} on subject '{}' but {} drifted (re-run praxis observe)",
                                            c.id, rec.seq, subj.id, reason
                                        ),
                                    });
                                    taint_sources
                                        .entry(c.relation.clone())
                                        .or_insert_with(|| "STALE_OBSERVATION".to_string());
                                    claim_ok = false;
                                } else {
                                    let mut rec_hygiene_ok = true;
                                    if let Some(ref req_slot) = opts.require_slot {
                                        if !slot_matches_required(&rec.slot, req_slot) {
                                            hard_violations.push(HardViolation {
                                                code: "E_SLOT_CONTAMINATION",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' matched log record #{} from slot '{}' (required slot '{}')",
                                                    c.id, rec.seq, rec.slot, req_slot
                                                ),
                                            });
                                            taint_sources
                                                .entry(c.relation.clone())
                                                .or_insert_with(|| "SLOT_CONTAMINATION".to_string());
                                            claim_ok = false;
                                            rec_hygiene_ok = false;
                                        }
                                    }
                                    if opts.require_clean_env
                                        && !clean_env_satisfied(&rec.env_mode)
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_UNCLEAN_ENV_OBSERVATION",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' matched log record #{} without --clean-env hygiene (env_mode='{}')",
                                                c.id, rec.seq, rec.env_mode
                                            ),
                                        });
                                        taint_sources
                                            .entry(c.relation.clone())
                                            .or_insert_with(|| "UNCLEAN_ENV_OBSERVATION".to_string());
                                        claim_ok = false;
                                        rec_hygiene_ok = false;
                                    }
                                    if !enforce_hw_numerical_gates(
                                        c,
                                        subj,
                                        rec,
                                        &mut hard_violations,
                                        &mut taint_sources,
                                    ) {
                                        claim_ok = false;
                                        rec_hygiene_ok = false;
                                    }
                                    if rec_hygiene_ok {
                                        log_verified_claim_ids.insert(c.id.clone());
                                    }
                                    if !rec.kernel_build_id.is_empty()
                                        && rec.kernel_build_id != PRAXIS_KERNEL_BUILD_ID
                                    {
                                        numbered_assumptions.push(NumberedAssumption {
                                            id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                                            group: AssumptionGroup::ArtifactOrCommand,
                                            category: "KERNEL_BUILD_DRIFT",
                                            entity: c.id.clone(),
                                            summary: format!(
                                                "claim '{}' log record #{} was produced by kernel build {}.. (current build {}..)",
                                                c.id,
                                                rec.seq,
                                                &rec.kernel_build_id[..rec.kernel_build_id.len().min(12)],
                                                &PRAXIS_KERNEL_BUILD_ID[..PRAXIS_KERNEL_BUILD_ID.len().min(12)]
                                            ),
                                            evidence_basis: "compile-time PRAXIS_KERNEL_BUILD_ID comparison".to_string(),
                                            calibration: EvidenceCalibration::MachineChecked,
                                            affected_relations: vec![c.relation.clone()],
                                            breakable_by: "semantic drift between older observer binary and current verifier kernel".to_string(),
                                            agent_exploitable: true,
                                        });
                                    }
                                }
                            }
                            None => {
                                let latest_vacuous = records.iter().rev().find(|r| {
                                    let sit_ok = match (&c.situation, r.situation_id.as_str()) {
                                        (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                        _ => true,
                                    };
                                    r.subject_id == subj.id
                                        && r.command_sha256 == cur_cmd_sha
                                        && sit_ok
                                        && record_is_zero_tests(r)
                                });
                                if let Some(vrec) = latest_vacuous {
                                    hard_violations.push(HardViolation {
                                        code: "E_ZERO_TESTS_EXECUTED",
                                        line: c.line,
                                        entity: c.id.clone(),
                                        message: format!(
                                            "claim '{}' on subject '{}' was rejected because observation log record #{} executed 0 tests ({})",
                                            c.id, subj.id, vrec.seq, vrec.vacuous_reason
                                        ),
                                    });
                                    taint_sources
                                        .entry(c.relation.clone())
                                        .or_insert_with(|| "ZERO_TESTS_EXECUTED".to_string());
                                    claim_ok = false;
                                } else {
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
                                            calibration: EvidenceCalibration::Manual,
                                            affected_relations: vec![c.relation.clone()],
                                            breakable_by: "agent hand-writing outcome=green without running the subject".to_string(),
                                            agent_exploitable: true,
                                        });
                                    }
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
                            calibration: EvidenceCalibration::Manual,
                            affected_relations: vec![c.relation.clone()],
                            breakable_by: "agent hand-writing outcome=green without executing praxis observe".to_string(),
                            agent_exploitable: true,
                        });
                    }
                }
            }

            // P2-3 + I17/I18/I23/I24/I27: Symmetric anti-vacuous test gate (`seen_red` + automated clean-compiling `mutation_witness`).
            if c.verdict.is_supporting()
                && c.outcome == Some(Outcome::Green)
                && subj.run.as_deref().map(|r| !is_noop_command(r)).unwrap_or(false)
            {
                if let Some(ref red_prefix) = c.seen_red {
                    let rp = red_prefix.trim().to_ascii_lowercase();
                    if rp.len() < 8 || !rp.bytes().all(|b| b.is_ascii_hexdigit()) {
                        hard_violations.push(HardViolation {
                            code: "E_NO_SEEN_RED",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' has malformed seen_red '{}' (requires >= 8 hex chars)",
                                c.id, red_prefix
                            ),
                        });
                        claim_ok = false;
                    } else if let Some(records) = &opts.obs_log {
                        let matched_red = records
                            .iter()
                            .rev()
                            .find(|r| r.record_hash.starts_with(&rp));
                        match matched_red {
                            None => {
                                hard_violations.push(HardViolation {
                                    code: "E_NO_SEEN_RED",
                                    line: c.line,
                                    entity: c.id.clone(),
                                    message: format!(
                                        "claim '{}' cites seen_red='{}' which does not exist in verified observation log",
                                        c.id, red_prefix
                                    ),
                                });
                                claim_ok = false;
                            }
                            Some(red_rec) => {
                                if let Some(mw) = &red_rec.mutation_witness {
                                    // I17: 6-invariant verification for automated clean-compiling source-mutation witness.
                                    let inv1_subj_red = red_rec.subject_id == subj.id
                                        && red_rec.outcome == Outcome::Red;
                                    let inv2_real_cmd = red_rec.command_sha256 == cur_cmd_sha;
                                    let sum_classified = mw
                                        .killed
                                        .saturating_add(mw.survived)
                                        .saturating_add(mw.compile_errors)
                                        .saturating_add(mw.timeouts);
                                    let inv3_nonempty_clean = mw.killed >= 1
                                        && mw.tested >= mw.killed
                                        && sum_classified <= mw.tested;
                                    let inv4_mut_diff = mw.mutated_scope_sha256.len() == 64
                                        && mw
                                            .mutated_scope_sha256
                                            .bytes()
                                            .all(|b| b.is_ascii_hexdigit())
                                        && mw.mutated_scope_sha256 != cur_scope_sha
                                        && mw.mutated_scope_sha256 != red_rec.scope_sha256;
                                    let inv5_live_scope_fresh = !cur_scope_sha.is_empty()
                                        && red_rec.scope_sha256 == cur_scope_sha
                                        && red_rec.artifact_sha256 == cur_art_sha;
                                    let target_in_scope = opts
                                        .scope_snapshots
                                        .get(&subj.id)
                                        .map(|m| m.contains_key(&mw.target_file))
                                        .unwrap_or(false);
                                    let inv6_meta_valid = !mw.engine.trim().is_empty()
                                        && !mw.operator.trim().is_empty()
                                        && !mw.target_file.trim().is_empty()
                                        && mw.line >= 1
                                        && target_in_scope;

                                    if !(inv1_subj_red
                                        && inv2_real_cmd
                                        && inv3_nonempty_clean
                                        && inv4_mut_diff
                                        && inv5_live_scope_fresh
                                        && inv6_meta_valid)
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_INVALID_MUTATION_WITNESS",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' seen_red='{}' failed automated mutation witness invariants (subj_red={}, real_cmd={}, clean_kill={}, mut_diff={}, scope_fresh={}, meta_in_scope={})",
                                                c.id,
                                                red_prefix,
                                                inv1_subj_red,
                                                inv2_real_cmd,
                                                inv3_nonempty_clean,
                                                inv4_mut_diff,
                                                inv5_live_scope_fresh,
                                                inv6_meta_valid
                                            ),
                                        });
                                        claim_ok = false;
                                    } else {
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if !slot_matches_required(&red_rec.slot, req_slot) {
                                                hard_violations.push(HardViolation {
                                                    code: "E_SLOT_CONTAMINATION",
                                                    line: c.line,
                                                    entity: c.id.clone(),
                                                    message: format!(
                                                        "claim '{}' mutation witness record #{} came from slot '{}' (required slot '{}')",
                                                        c.id, red_rec.seq, red_rec.slot, req_slot
                                                    ),
                                                });
                                                taint_sources
                                                    .entry(c.relation.clone())
                                                    .or_insert_with(|| "SLOT_CONTAMINATION".to_string());
                                                claim_ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !clean_env_satisfied(&red_rec.env_mode)
                                        {
                                            hard_violations.push(HardViolation {
                                                code: "E_UNCLEAN_ENV_OBSERVATION",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' mutation witness record #{} lacked --clean-env hygiene (env_mode='{}')",
                                                    c.id, red_rec.seq, red_rec.env_mode
                                                ),
                                            });
                                            taint_sources
                                                .entry(c.relation.clone())
                                                .or_insert_with(|| "UNCLEAN_ENV_OBSERVATION".to_string());
                                            claim_ok = false;
                                        }
                                        // I24: Configurable mutation adequacy threshold over clean evaluable mutants.
                                        if let Some(min_pct) = opts.min_kill_ratio_pct {
                                            if !kill_ratio_meets_min(mw, min_pct) {
                                                let evaluable = mw.killed.saturating_add(mw.survived);
                                                let ratio_pct = compute_kill_ratio_pct(mw);
                                                hard_violations.push(HardViolation {
                                                    code: "E_INSUFFICIENT_KILL_RATIO",
                                                    line: c.line,
                                                    entity: c.id.clone(),
                                                    message: format!(
                                                        "claim '{}' mutation kill ratio {}/{} ({}%) is below required --min-kill-ratio {}% (compile_err={}, timeout={} excluded)",
                                                        c.id, mw.killed, evaluable, ratio_pct, min_pct, mw.compile_errors, mw.timeouts
                                                    ),
                                                });
                                                taint_sources
                                                    .entry(c.relation.clone())
                                                    .or_insert_with(|| "INSUFFICIENT_KILL_RATIO".to_string());
                                                claim_ok = false;
                                            }
                                        }
                                        if mw.survived > 0 {
                                            let evaluable = mw.killed.saturating_add(mw.survived);
                                            let ratio_pct = compute_kill_ratio_pct(mw);
                                            numbered_assumptions.push(NumberedAssumption {
                                                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                                                group: AssumptionGroup::ArtifactOrCommand,
                                                category: "MUTATION_SURVIVORS",
                                                entity: c.id.clone(),
                                                summary: format!(
                                                    "claim '{}' on subject '{}' had {} surviving clean-compiling mutant(s) ({}/{} = {}% kill ratio)",
                                                    c.id, subj.id, mw.survived, mw.killed, evaluable, ratio_pct
                                                ),
                                                evidence_basis: format!(
                                                    "automated mutation witness {} ({} killed, {} survived)",
                                                    mw.engine, mw.killed, mw.survived
                                                ),
                                                calibration: EvidenceCalibration::Measured,
                                                affected_relations: vec![c.relation.clone()],
                                                breakable_by: "untested branch or boundary condition exposed by surviving mutant(s)".to_string(),
                                                agent_exploitable: true,
                                            });
                                        }
                                        for a in &mut numbered_assumptions {
                                            if a.category == "SHELL_CORRESPONDENCE"
                                                && a.entity == subj.id
                                            {
                                                a.calibration = EvidenceCalibration::Measured;
                                                a.evidence_basis = format!(
                                                    "SHA-256 command fingerprint + exit code + automated mutation witness ({} {} at {}:{}, {}/{} killed)",
                                                    mw.engine,
                                                    mw.operator,
                                                    mw.target_file,
                                                    mw.line,
                                                    mw.killed,
                                                    mw.tested
                                                );
                                            }
                                        }
                                        if !red_rec.kernel_build_id.is_empty()
                                            && red_rec.kernel_build_id != PRAXIS_KERNEL_BUILD_ID
                                        {
                                            numbered_assumptions.push(NumberedAssumption {
                                                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                                                group: AssumptionGroup::ArtifactOrCommand,
                                                category: "KERNEL_BUILD_DRIFT",
                                                entity: c.id.clone(),
                                                summary: format!(
                                                    "claim '{}' mutation witness record #{} was produced by kernel build {}.. (current build {}..)",
                                                    c.id,
                                                    red_rec.seq,
                                                    &red_rec.kernel_build_id[..red_rec.kernel_build_id.len().min(12)],
                                                    &PRAXIS_KERNEL_BUILD_ID[..PRAXIS_KERNEL_BUILD_ID.len().min(12)]
                                                ),
                                                evidence_basis: "compile-time PRAXIS_KERNEL_BUILD_ID comparison".to_string(),
                                                calibration: EvidenceCalibration::MachineChecked,
                                                affected_relations: vec![c.relation.clone()],
                                                breakable_by: "semantic drift between older observer binary and current verifier kernel".to_string(),
                                                agent_exploitable: true,
                                            });
                                        }
                                    }
                                } else {
                                    // Manual probe_fail, ad-hoc witness-fail, or TDD seen_red (no automated mutation witness).
                                    let probe_fail_sha = subj
                                        .probe_fail
                                        .as_deref()
                                        .map(|p| sha256_hex(p.as_bytes()));
                                    let cmd_matches_probe = probe_fail_sha
                                        .as_deref()
                                        .map(|h| red_rec.command_sha256 == h)
                                        .unwrap_or(false);
                                    let cmd_matches_run = red_rec.command_sha256 == cur_cmd_sha;
                                    let is_adhoc_witness = probe_fail_sha.is_none()
                                        && red_rec.note.starts_with("witness-fail:");

                                    let valid_cmd =
                                        cmd_matches_probe || cmd_matches_run || is_adhoc_witness;
                                    // If bound to a declared `probe_fail` or ad-hoc `--witness-fail` on current tree,
                                    // require scope/artifact freshness so edited code requires re-witnessing.
                                    let fresh_for_probe = if cmd_matches_probe || is_adhoc_witness {
                                        let scope_ok = if subj.scope.is_empty() {
                                            red_rec.scope_sha256.is_empty()
                                        } else {
                                            !cur_scope_sha.is_empty()
                                                && red_rec.scope_sha256 == cur_scope_sha
                                        };
                                        scope_ok && red_rec.artifact_sha256 == cur_art_sha
                                    } else {
                                        // TDD red-then-green on `subj.run`: prior broken code had a different scope hash.
                                        red_rec.artifact_sha256 == cur_art_sha
                                            || !subj.scope.is_empty()
                                    };

                                    if red_rec.subject_id != subj.id
                                        || red_rec.outcome != Outcome::Red
                                        || !valid_cmd
                                        || !fresh_for_probe
                                    {
                                        hard_violations.push(HardViolation {
                                            code: "E_NO_SEEN_RED",
                                            line: c.line,
                                            entity: c.id.clone(),
                                            message: format!(
                                                "claim '{}' seen_red='{}' is invalid or stale for subject '{}' (log record #{}: subject={}, outcome={})",
                                                c.id,
                                                red_prefix,
                                                subj.id,
                                                red_rec.seq,
                                                red_rec.subject_id,
                                                red_rec.outcome.as_str()
                                            ),
                                        });
                                        claim_ok = false;
                                    } else {
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if !slot_matches_required(&red_rec.slot, req_slot) {
                                                hard_violations.push(HardViolation {
                                                    code: "E_SLOT_CONTAMINATION",
                                                    line: c.line,
                                                    entity: c.id.clone(),
                                                    message: format!(
                                                        "claim '{}' seen_red record #{} came from slot '{}' (required slot '{}')",
                                                        c.id, red_rec.seq, red_rec.slot, req_slot
                                                    ),
                                                });
                                                taint_sources
                                                    .entry(c.relation.clone())
                                                    .or_insert_with(|| "SLOT_CONTAMINATION".to_string());
                                                claim_ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !clean_env_satisfied(&red_rec.env_mode)
                                        {
                                            hard_violations.push(HardViolation {
                                                code: "E_UNCLEAN_ENV_OBSERVATION",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' seen_red record #{} lacked --clean-env hygiene (env_mode='{}')",
                                                    c.id, red_rec.seq, red_rec.env_mode
                                                ),
                                            });
                                            taint_sources
                                                .entry(c.relation.clone())
                                                .or_insert_with(|| "UNCLEAN_ENV_OBSERVATION".to_string());
                                            claim_ok = false;
                                        }
                                        if let Some(min_pct) = opts.min_kill_ratio_pct {
                                            hard_violations.push(HardViolation {
                                                code: "E_INSUFFICIENT_KILL_RATIO",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' on subject '{}' has no automated mutation witness to satisfy --min-kill-ratio {}%",
                                                    c.id, subj.id, min_pct
                                                ),
                                            });
                                            taint_sources
                                                .entry(c.relation.clone())
                                                .or_insert_with(|| "INSUFFICIENT_KILL_RATIO".to_string());
                                            claim_ok = false;
                                        }
                                        if opts.require_mutation_witness {
                                            // I18 strict lane: manual probe_fail / ad-hoc red cannot satisfy --require-mutation-witness.
                                            hard_violations.push(HardViolation {
                                                code: "E_NO_MUTATION_WITNESS",
                                                line: c.line,
                                                entity: c.id.clone(),
                                                message: format!(
                                                    "claim '{}' on subject '{}' cites manual seen_red='{}' without an automated clean-compiling mutation witness (--require-mutation-witness enforced)",
                                                    c.id, subj.id, red_prefix
                                                ),
                                            });
                                            claim_ok = false;
                                        } else {
                                            for a in &mut numbered_assumptions {
                                                if a.category == "SHELL_CORRESPONDENCE"
                                                    && a.entity == subj.id
                                                {
                                                    a.evidence_basis = "SHA-256 command fingerprint + exit code + verified seen_red dual witness".to_string();
                                                }
                                            }
                                            // Non-strict mode still flags manual seen_red as agent-exploitable (colluding probe_fail).
                                            numbered_assumptions.push(NumberedAssumption {
                                                id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                                                group: AssumptionGroup::ArtifactOrCommand,
                                                category: "COLLUDING_PROBE_UNCHECKED",
                                                entity: c.id.clone(),
                                                summary: format!(
                                                    "claim '{}' on subject '{}' relies on manual seen_red witness without automated source mutation",
                                                    c.id, subj.id
                                                ),
                                                evidence_basis: "manual probe_fail or TDD seen_red record (no mutation_witness)".to_string(),
                                                calibration: EvidenceCalibration::Manual,
                                                affected_relations: vec![c.relation.clone()],
                                                breakable_by: "agent authoring a colluding probe_fail script while keeping subject.run vacuous".to_string(),
                                                agent_exploitable: true,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        hard_violations.push(HardViolation {
                            code: if opts.require_mutation_witness {
                                "E_NO_MUTATION_WITNESS"
                            } else {
                                "E_NO_SEEN_RED"
                            },
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' declares seen_red='{}' but no .obs.jsonl log was provided",
                                c.id, red_prefix
                            ),
                        });
                        if let Some(min_pct) = opts.min_kill_ratio_pct {
                            hard_violations.push(HardViolation {
                                code: "E_INSUFFICIENT_KILL_RATIO",
                                line: c.line,
                                entity: c.id.clone(),
                                message: format!(
                                    "claim '{}' cannot satisfy --min-kill-ratio {}% without a verified observation log",
                                    c.id, min_pct
                                ),
                            });
                            taint_sources
                                .entry(c.relation.clone())
                                .or_insert_with(|| "INSUFFICIENT_KILL_RATIO".to_string());
                        }
                        claim_ok = false;
                    }
                } else {
                    if let Some(min_pct) = opts.min_kill_ratio_pct {
                        hard_violations.push(HardViolation {
                            code: "E_INSUFFICIENT_KILL_RATIO",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "claim '{}' on subject '{}' lacks an automated mutation witness to satisfy --min-kill-ratio {}%",
                                c.id, subj.id, min_pct
                            ),
                        });
                        taint_sources
                            .entry(c.relation.clone())
                            .or_insert_with(|| "INSUFFICIENT_KILL_RATIO".to_string());
                        claim_ok = false;
                    }
                    if opts.require_mutation_witness {
                        hard_violations.push(HardViolation {
                            code: "E_NO_MUTATION_WITNESS",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "anti-collusion gate: green claim '{}' on executable subject '{}' requires an automated clean-compiling mutation witness (--require-mutation-witness enforced)",
                                c.id, subj.id
                            ),
                        });
                        claim_ok = false;
                    } else if opts.require_seen_red {
                        hard_violations.push(HardViolation {
                            code: "E_NO_SEEN_RED",
                            line: c.line,
                            entity: c.id.clone(),
                            message: format!(
                                "anti-vacuous gate: green claim '{}' on executable subject '{}' requires a verified 'seen_red' failure witness (--require-seen-red enforced)",
                                c.id, subj.id
                            ),
                        });
                        claim_ok = false;
                    } else {
                        numbered_assumptions.push(NumberedAssumption {
                            id: ac.next_id(AssumptionGroup::ArtifactOrCommand),
                            group: AssumptionGroup::ArtifactOrCommand,
                            category: "NO_SEEN_RED_WITNESS",
                            entity: c.id.clone(),
                            summary: format!(
                                "green claim '{}' on subject '{}' has no paired seen_red failure witness",
                                c.id, subj.id
                            ),
                            evidence_basis: "green observation only (test sensitivity to faults unproved)".to_string(),
                            calibration: EvidenceCalibration::Manual,
                            affected_relations: vec![c.relation.clone()],
                            breakable_by: "vacuous or tautological test that always exits 0 even when code is broken".to_string(),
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
                calibration: EvidenceCalibration::Manual,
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
                calibration: EvidenceCalibration::Manual,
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

    // 5b. I23: Strict `without-holes` slot forbids any TrustedAdmission or active `sorry`/`hole` claim.
    if opts.require_slot.as_deref() == Some("without-holes") {
        let mut sorry_claims: Vec<&Claim> = Vec::new();
        for c in &active_claims {
            if matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole) {
                sorry_claims.push(*c);
                taint_sources
                    .entry(c.relation.clone())
                    .or_insert_with(|| "SLOT_CONTAMINATION".to_string());
            }
        }
        if without_holes_has_contamination(
            !trusted_admissions.is_empty(),
            !sorry_claims.is_empty(),
        ) {
            if !trusted_admissions.is_empty() {
                hard_violations.push(HardViolation {
                    code: "E_SLOT_CONTAMINATION",
                    line: 1,
                    entity: "slot:without-holes".to_string(),
                    message: format!(
                        "strict slot 'without-holes' forbids TrustedAdmission entries (found {})",
                        trusted_admissions.len()
                    ),
                });
            }
            for c in &sorry_claims {
                hard_violations.push(HardViolation {
                    code: "E_SLOT_CONTAMINATION",
                    line: c.line,
                    entity: c.id.clone(),
                    message: format!(
                        "strict slot 'without-holes' forbids active {} claim '{}' on relation '{}'",
                        c.verdict.as_str(),
                        c.id,
                        c.relation
                    ),
                });
            }
        }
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
                calibration: EvidenceCalibration::Manual,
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
        git_base_status: opts.git_base_status.clone(),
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
///
/// Matches `target_file` against each subject's expanded `scope` file list (`subject_files`),
/// declared `artifact`, literal `scope` entries, or `anchors` file paths, plus matching
/// architectural `forbids` rules, then returns every governed relation, its rejected
/// alternatives, its transitive downstream `depends` blast radius, and exact observation commands.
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
            if let Ok(spec) = crate::anchor::parse_anchor_spec(a) {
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
            .any(|pat| crate::vet::path_matches_rule_pattern(&norm_target, pat))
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
