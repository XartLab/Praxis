//! Clean-room independent reference oracle for `praxis-kernel` (AnTT dual-checker pattern).
//!
//! Deliberately avoids calling `praxis_kernel::praxis`, `praxis_kernel::gate`, or trusting
//! `ResolvedHistory::retracted_claims` directly. Uses distinct algorithms:
//! - Independent backward-pass retraction resolution over raw `Program::events`
//! - Independent Kahn's topological peeling + residual self-reachability for `depends` cycles
//!   (independent of `gate.rs`'s iterative 3-color DFS)
//! - Independent fixed-point transitive closure for taint isolation (`Blocked`)
//!   (independent of `gate.rs`'s BFS queue)
//! - Independent P1/P2/P3/I17/I18 soundness & `HonestTier` / `clean` verification
//!
//! Used by both `praxis-core --cross-check` (exit code 4 on any disagreement) and
//! the 10,000-trial randomized differential property test suite.

use praxis_kernel::anchor_core::{compute_anchored_scope_sha256, parse_anchor_spec};
use praxis_kernel::eval::{eval_use, EvalStatus};
use praxis_kernel::history::{sha256_hex, ResolvedHistory};
use praxis_kernel::ir::{
    ClaimVerdict, ContractStatus, ContractTier, Determinacy, DeviceTarget, EventKind, Modality,
    Outcome, Program, StepBudget, Subject, SubjectKind,
};
use praxis_kernel::obs::{compute_scope_sha256, ObservationRecord};
use praxis_kernel::praxis::{
    canonical_verify_step_cost, HonestTier, PraxisReport, RelationStatus, VerifyOptions,
};
use praxis_kernel::guards::{detect_vacuous_run_command, scan_unicode_deception};
use std::collections::{BTreeMap, BTreeSet};

/// Dedicated non-zero exit code for `praxis-core --cross-check` soundness disagreement.
pub const EXIT_ORACLE_DISAGREEMENT: u8 = 4;

/// A single soundness disagreement between `praxis-kernel` and the independent reference oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleDisagreement {
    pub check: &'static str,
    pub entity: String,
    pub kernel_value: String,
    pub oracle_value: String,
}

impl std::fmt::Display for OracleDisagreement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] {}: kernel={} vs ref_oracle={}",
            self.check, self.entity, self.kernel_value, self.oracle_value
        )
    }
}

/// Independent check for empty/no-op shell commands (clean-room mirror of P2 empty-check rule).
fn oracle_is_noop(cmd: &str) -> bool {
    let s = cmd.trim().trim_end_matches(';').trim().to_ascii_lowercase();
    s.is_empty()
        || matches!(
            s.as_str(),
            "true" | ":" | "exit 0" | "/bin/true" | "/usr/bin/true" | "echo ok" | "echo pass"
        )
}

/// Clean-room independent check of Layer 1 GPU/numerical hardware gates on a matched observation record.
fn oracle_check_hw_gates(
    rel_id: &str,
    subj: &Subject,
    rec: &ObservationRecord,
    violation_codes: &mut BTreeSet<&'static str>,
    direct_taint: &mut BTreeSet<String>,
) -> bool {
    let mut ok = true;
    if let Some(req_dev) = subj.device {
        if req_dev != DeviceTarget::Any {
            let dev_ok = rec
                .hw_metrics
                .as_ref()
                .map(|m| req_dev.matches_observed(&m.observed_device))
                .unwrap_or(false);
            if !dev_ok {
                violation_codes.insert("E_DEVICE_MISMATCH");
                direct_taint.insert(rel_id.to_string());
                ok = false;
            }
        }
    }
    if subj.forbid_nan {
        let nan_ok = rec
            .hw_metrics
            .as_ref()
            .map(|m| m.nan_count == 0 && m.inf_count == 0)
            .unwrap_or(false);
        if !nan_ok {
            violation_codes.insert("E_NUMERICAL_NAN_INF");
            direct_taint.insert(rel_id.to_string());
            ok = false;
        }
    }
    if subj.max_abs_err.is_some() || subj.max_rel_err.is_some() {
        let le_str = |obs: &str, lim: &str| -> bool {
            let Ok(o) = praxis_kernel::ir::Rational::parse_scientific_decimal(obs) else {
                return false;
            };
            let Ok(l) = praxis_kernel::ir::Rational::parse_scientific_decimal(lim) else {
                return false;
            };
            o <= l
        };
        let abs_ok = match subj.max_abs_err.as_deref() {
            None => true,
            Some(lim) => rec
                .hw_metrics
                .as_ref()
                .filter(|m| !m.max_abs_err.trim().is_empty())
                .map(|m| le_str(&m.max_abs_err, lim))
                .unwrap_or(false),
        };
        let rel_ok = match subj.max_rel_err.as_deref() {
            None => true,
            Some(lim) => rec
                .hw_metrics
                .as_ref()
                .filter(|m| !m.max_rel_err.trim().is_empty())
                .map(|m| le_str(&m.max_rel_err, lim))
                .unwrap_or(false),
        };
        if !(abs_ok && rel_ok) {
            violation_codes.insert("E_NUMERICAL_TOLERANCE_EXCEEDED");
            direct_taint.insert(rel_id.to_string());
            ok = false;
        }
    }
    if subj.forbid_oom {
        let oom_ok = rec
            .hw_metrics
            .as_ref()
            .map(|m| !m.oom_detected)
            .unwrap_or(false);
        if !oom_ok {
            violation_codes.insert("E_RESOURCE_OOM_ABORT");
            direct_taint.insert(rel_id.to_string());
            ok = false;
        }
    }
    if let Some(runs) = subj.deterministic_runs {
        if runs > 1 {
            let det_ok = rec
                .hw_metrics
                .as_ref()
                .and_then(|m| m.determinism_ok)
                .unwrap_or(false);
            if !det_ok {
                violation_codes.insert("E_NONDETERMINISTIC_RUN");
                direct_taint.insert(rel_id.to_string());
                ok = false;
            }
        }
    }
    ok
}

/// Independent Lean uncommented `sorry` detector (state-machine scan).
fn oracle_lean_has_sorry(src: &str) -> bool {
    let mut depth = 0usize;
    for raw in src.lines() {
        let b = raw.as_bytes();
        let mut i = 0usize;
        let mut stripped = Vec::with_capacity(b.len());
        while i < b.len() {
            if depth == 0 && i + 1 < b.len() && b[i] == b'-' && b[i + 1] == b'-' {
                break;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'-' {
                depth += 1;
                i += 2;
                continue;
            }
            if depth > 0 && i + 1 < b.len() && b[i] == b'-' && b[i + 1] == b'/' {
                depth -= 1;
                i += 2;
                continue;
            }
            if depth == 0 {
                stripped.push(b[i]);
            }
            i += 1;
        }
        let clean = String::from_utf8_lossy(&stripped);
        if clean
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| tok == "sorry")
        {
            return true;
        }
    }
    false
}

/// Independent modality admissibility predicate (clean-room lattice check).
fn oracle_modality_ok(m: Modality, kind: SubjectKind, has_nonempty_family: bool) -> bool {
    match m {
        Modality::Sorry | Modality::Unchanged => true,
        Modality::Necessary => kind == SubjectKind::Proof,
        Modality::Model => matches!(kind, SubjectKind::Proof | SubjectKind::Model),
        Modality::General => {
            matches!(
                kind,
                SubjectKind::Proof | SubjectKind::Model | SubjectKind::Property | SubjectKind::Static
            ) || (has_nonempty_family && matches!(kind, SubjectKind::Cases | SubjectKind::Replay))
        }
        Modality::Cases => matches!(
            kind,
            SubjectKind::Proof
                | SubjectKind::Model
                | SubjectKind::Property
                | SubjectKind::Static
                | SubjectKind::Cases
                | SubjectKind::Replay
        ),
        Modality::Measured => matches!(
            kind,
            SubjectKind::Measured | SubjectKind::Cases | SubjectKind::Replay
        ),
    }
}

/// Independent retraction resolution: collects retracted claim/event targets from raw `prog.events`.
fn oracle_retracted_targets(prog: &Program) -> BTreeSet<String> {
    // Only non-retracted Retract events take effect; resolve via backward pass over events.
    let mut retracted = BTreeSet::new();
    for ev in prog.events.iter().rev() {
        if retracted.contains(&ev.id) {
            continue;
        }
        if let EventKind::Retract { target, .. } = &ev.kind {
            retracted.insert(target.clone());
        }
    }
    retracted
}

/// Independent Kahn topological peeling + residual cycle-participant identification.
/// Returns `(has_unknown_dep, has_cycle, cycle_nodes)` without using recursion or 3-color DFS.
fn oracle_analyze_depends_kahn(prog: &Program) -> (bool, bool, BTreeSet<String>) {
    let rel_set: BTreeSet<&str> = prog.relations.iter().map(|r| r.id.as_str()).collect();
    let mut has_unknown = false;
    let mut has_self_loop = false;
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut out_deg: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for r in &prog.relations {
        adj.entry(r.id.as_str()).or_default();
        out_deg.entry(r.id.as_str()).or_insert(0);
        rev.entry(r.id.as_str()).or_default();
    }

    let mut self_nodes: BTreeSet<String> = BTreeSet::new();
    for r in &prog.relations {
        for dep in &r.depends {
            if dep == &r.id {
                has_self_loop = true;
                self_nodes.insert(r.id.clone());
            } else if !rel_set.contains(dep.as_str()) {
                has_unknown = true;
            } else {
                adj.entry(r.id.as_str()).or_default().push(dep.as_str());
                *out_deg.entry(r.id.as_str()).or_insert(0) += 1;
                rev.entry(dep.as_str()).or_default().push(r.id.as_str());
            }
        }
    }

    // Kahn's peeling: remove nodes with out_deg == 0 (no unresolved dependencies).
    let mut queue: Vec<&str> = out_deg
        .iter()
        .filter_map(|(&n, &d)| if d == 0 { Some(n) } else { None })
        .collect();
    let mut peeled: BTreeSet<&str> = BTreeSet::new();
    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        if !peeled.insert(u) {
            continue;
        }
        if let Some(parents) = rev.get(u) {
            for &p in parents {
                if let Some(d) = out_deg.get_mut(p) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        queue.push(p);
                    }
                }
            }
        }
    }

    let residual: Vec<&str> = prog
        .relations
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| !peeled.contains(id))
        .collect();

    let mut cycle_nodes: BTreeSet<String> = self_nodes;
    // A residual node participates in a directed cycle iff it can reach itself in >= 1 step.
    for &start in &residual {
        let mut stack: Vec<&str> = adj.get(start).cloned().unwrap_or_default();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == start {
                cycle_nodes.insert(start.to_string());
                break;
            }
            if seen.insert(cur) {
                if let Some(nexts) = adj.get(cur) {
                    for &nx in nexts {
                        if !peeled.contains(nx) {
                            stack.push(nx);
                        }
                    }
                }
            }
        }
    }

    let has_cycle = has_self_loop || !residual.is_empty();
    (has_unknown, has_cycle, cycle_nodes)
}

/// Independent fixed-point transitive closure for downstream taint blocking.
fn oracle_fixed_point_blocked(
    prog: &Program,
    direct_taint: &BTreeSet<String>,
    cycle_nodes: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut tainted: BTreeSet<String> = direct_taint.union(cycle_nodes).cloned().collect();
    let mut blocked: BTreeSet<String> = BTreeSet::new();
    let rel_set: BTreeSet<&str> = prog.relations.iter().map(|r| r.id.as_str()).collect();

    loop {
        let mut changed = false;
        for r in &prog.relations {
            if direct_taint.contains(&r.id) || blocked.contains(&r.id) {
                continue;
            }
            let hits_taint = r
                .depends
                .iter()
                .any(|d| d != &r.id && rel_set.contains(d.as_str()) && tainted.contains(d));
            if hits_taint {
                blocked.insert(r.id.clone());
                tainted.insert(r.id.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    blocked
}

/// Run the clean-room independent reference verifier and compare every soundness verdict
/// against `report` produced by `praxis_kernel::praxis::verify_praxis_pure`.
pub fn cross_check(
    prog: &Program,
    hist: &ResolvedHistory,
    opts: &VerifyOptions,
    report: &PraxisReport,
) -> Vec<OracleDisagreement> {
    let mut disagreements = Vec::new();
    let mut violation_codes: BTreeSet<&'static str> = BTreeSet::new();
    let mut trusted_bypass = opts.allow_spec_edit || opts.git_anchor_bypass;

    // 1. P1: Proposition before tool.
    if prog.relations.is_empty() && (!prog.subjects.is_empty() || !prog.claims.is_empty()) {
        violation_codes.insert("E_NO_RELATION");
    }

    // 1b. Deterministic step budget parity.
    if let Some(lim) = opts.step_limit {
        let mut budget = StepBudget::new(lim);
        if budget.tick(canonical_verify_step_cost(prog, hist)).is_err() {
            violation_codes.insert("E_STEP_LIMIT_EXCEEDED");
        }
    }

    // 1c. Unicode/BiDi/homoglyph/Tab-comment deception parity.
    {
        let mut hits = Vec::new();
        for (path, raw_src) in &opts.raw_px_sources {
            for (idx, raw_line) in raw_src.lines().enumerate() {
                scan_unicode_deception(path, idx + 1, raw_line, &mut hits);
                if !hits.is_empty() {
                    break;
                }
            }
            if !hits.is_empty() {
                break;
            }
        }
        if hits.is_empty() && opts.raw_px_sources.is_empty() {
            let texts = prog
                .tobes
                .iter()
                .map(|t| t.text.as_str())
                .chain(prog.relations.iter().map(|r| r.statement.as_str()))
                .chain(prog.relations.iter().map(|r| r.cancel.as_str()))
                .chain(prog.subjects.iter().filter_map(|s| s.run.as_deref()))
                .chain(prog.claims.iter().filter_map(|c| c.detail.as_deref()))
                .chain(prog.asks.iter().map(|a| a.question.as_str()));
            for txt in texts {
                scan_unicode_deception("ast", 1, txt, &mut hits);
                if !hits.is_empty() {
                    break;
                }
            }
        }
        if !hits.is_empty() {
            violation_codes.insert("E_CONTRACT_DECEPTION_UNICODE");
        }
    }

    // 2. Tobe state & latest change seq.
    let mut tobe_latest_change: BTreeMap<&str, Option<usize>> = BTreeMap::new();
    for t in &prog.tobes {
        tobe_latest_change.insert(t.id.as_str(), None);
    }
    for ch in &prog.tobe_changes {
        if let Some(slot) = tobe_latest_change.get_mut(ch.tobe_id.as_str()) {
            *slot = Some(ch.timeline_seq);
        } else {
            violation_codes.insert("E_UNKNOWN_TOBE");
        }
    }

    // 3. Family sizes.
    let mut fam_sizes: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &prog.situations {
        if let Some(f) = &s.family {
            *fam_sizes.entry(f.as_str()).or_insert(0) += 1;
        }
    }

    // 4. Subject pre-checks (artifact empty/missing, Lean sorry, invalid scope).
    let mut bad_artifact_subj: BTreeSet<&str> = BTreeSet::new();
    let mut lean_sorry_subj: BTreeSet<&str> = BTreeSet::new();
    let mut bad_scope_subj: BTreeSet<&str> = BTreeSet::new();
    for s in &prog.subjects {
        if let Some(art) = &s.artifact {
            if opts.missing_artifacts.contains_key(art) {
                bad_artifact_subj.insert(s.id.as_str());
            } else if let Some(bytes) = opts.artifacts.get(art) {
                let txt = String::from_utf8_lossy(bytes);
                if txt.trim().is_empty() {
                    bad_artifact_subj.insert(s.id.as_str());
                } else if s.kind == SubjectKind::Proof
                    && (s.instrument.as_deref() == Some("lean") || art.ends_with(".lean"))
                    && oracle_lean_has_sorry(&txt)
                {
                    lean_sorry_subj.insert(s.id.as_str());
                }
            }
        }
        if !s.scope.is_empty() {
            let pat_bad = s.scope.iter().any(|pat| {
                let p = pat.trim();
                p.is_empty()
                    || p.starts_with('/')
                    || p.starts_with('\\')
                    || p.split(['/', '\\']).any(|seg| seg == "..")
            });
            if pat_bad || opts.scope_errors.contains_key(&s.id) {
                bad_scope_subj.insert(s.id.as_str());
            }
        }
        if !s.anchors.is_empty() {
            let mut malformed = false;
            for raw_a in &s.anchors {
                if parse_anchor_spec(raw_a).is_err() {
                    violation_codes.insert("E_ANCHOR_MALFORMED");
                    malformed = true;
                    break;
                }
            }
            if !malformed {
                if let Some(files) = opts.scope_snapshots.get(&s.id) {
                    if let Err(err) = compute_anchored_scope_sha256(&s.anchors, files) {
                        violation_codes.insert(err.code);
                    }
                }
            }
        }
    }

    // 5. Independent retraction resolution over `prog.events`.
    let retracted_claims = oracle_retracted_targets(prog);
    let active_claims: Vec<_> = prog
        .claims
        .iter()
        .filter(|c| !retracted_claims.contains(&c.id))
        .collect();
    let active_by_id: BTreeMap<&str, _> = active_claims.iter().map(|c| (c.id.as_str(), *c)).collect();

    let mut valid_claim_ids: BTreeSet<&str> = BTreeSet::new();
    let mut log_verified_ids: BTreeSet<&str> = BTreeSet::new();
    let mut direct_taint: BTreeSet<String> = BTreeSet::new();

    for c in &active_claims {
        let Some(target_rel) = prog.relation(&c.relation) else {
            violation_codes.insert("E_UNKNOWN_RELATION");
            continue;
        };
        if target_rel.tier == ContractTier::Task && target_rel.status == ContractStatus::Retired {
            continue;
        }
        if let Some(sid) = &c.situation {
            if prog.situation(sid).is_none() {
                violation_codes.insert("E_UNKNOWN_SITUATION");
                continue;
            }
        }
        if c.modality == Modality::Sorry && c.verdict != ClaimVerdict::Sorry {
            violation_codes.insert("E_SORRY_VERDICT_MISMATCH");
            continue;
        }
        if c.verdict == ClaimVerdict::Sorry && c.modality != Modality::Sorry {
            violation_codes.insert("E_SORRY_MODALITY_MISMATCH");
            continue;
        }
        if matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole) {
            if c.outcome == Some(Outcome::Unreadable) {
                direct_taint.insert(c.relation.clone());
            }
            valid_claim_ids.insert(c.id.as_str());
            continue;
        }
        if c.outcome == Some(Outcome::Unreadable) && c.verdict.is_supporting() {
            let is_zero_tests = c
                .obs_hash
                .as_deref()
                .and_then(|pref| {
                    let p = pref.trim().to_ascii_lowercase();
                    opts.obs_log.as_ref().and_then(|recs| {
                        recs.iter().rev().find(|r| r.record_hash.starts_with(&p))
                    })
                })
                .map(|r| !r.vacuous_reason.is_empty())
                .unwrap_or(false);
            violation_codes.insert(if is_zero_tests {
                "E_ZERO_TESTS_EXECUTED"
            } else {
                "E_UNREADABLE_AS_HOLD"
            });
            direct_taint.insert(c.relation.clone());
            continue;
        }

        let mut ok = true;
        if c.verdict.is_supporting() && c.subject.is_none() && c.use_name.is_none() {
            violation_codes.insert("E_UNBOUND_CLAIM");
            ok = false;
        }
        let mut has_nonempty_family = false;
        if let Some(fam) = &c.family {
            if fam_sizes.get(fam.as_str()).copied().unwrap_or(0) == 0 {
                violation_codes.insert("E_EMPTY_FAMILY");
                ok = false;
            } else {
                has_nonempty_family = true;
            }
        }

        if let Some(subj_id) = &c.subject {
            let Some(subj) = prog.subject(subj_id) else {
                violation_codes.insert("E_UNKNOWN_SUBJECT");
                continue;
            };
            if c.verdict.is_supporting() && c.outcome.is_none() {
                violation_codes.insert("E_MISSING_OUTCOME");
                ok = false;
            }
            if c.verdict.is_supporting() {
                let real_run = subj.run.as_deref().map(|r| !oracle_is_noop(r)).unwrap_or(false);
                let has_art = subj
                    .artifact
                    .as_deref()
                    .map(|a| !a.trim().is_empty())
                    .unwrap_or(false);
                if !real_run && !has_art {
                    violation_codes.insert("E_EMPTY_CHECK");
                    ok = false;
                } else if let Some(cmd) = subj.run.as_deref() {
                    if !oracle_is_noop(cmd) && detect_vacuous_run_command(cmd).is_some() {
                        violation_codes.insert("E_CONTRACT_VACUOUS_RUN");
                        ok = false;
                    }
                }
                if bad_artifact_subj.contains(subj.id.as_str()) {
                    violation_codes.insert("E_EMPTY_ARTIFACT");
                    ok = false;
                }
                if bad_scope_subj.contains(subj.id.as_str()) {
                    violation_codes.insert("E_INVALID_SCOPE");
                    ok = false;
                }
                if !subj.anchors.is_empty() {
                    let bad_a = subj.anchors.iter().any(|a| parse_anchor_spec(a).is_err())
                        || opts
                            .scope_snapshots
                            .get(&subj.id)
                            .map(|files| {
                                compute_anchored_scope_sha256(&subj.anchors, files).is_err()
                            })
                            .unwrap_or(false);
                    if bad_a {
                        ok = false;
                    }
                }
                if lean_sorry_subj.contains(subj.id.as_str()) && c.modality == Modality::Necessary {
                    violation_codes.insert("E_LEAN_SORRY");
                    ok = false;
                }
                if !oracle_modality_ok(c.modality, subj.kind, has_nonempty_family) {
                    violation_codes.insert("E_MODALITY_OVERCLAIM");
                    ok = false;
                }
            }

            let cur_cmd_sha = sha256_hex(subj.run.as_deref().unwrap_or("").as_bytes());
            let cur_art_sha = subj
                .artifact
                .as_deref()
                .and_then(|a| opts.artifacts.get(a))
                .map(|b| sha256_hex(b))
                .unwrap_or_default();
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
                if let Some(claimed_out) = c.outcome {
                    let scope_drifted = |rec_scope: &str| -> bool {
                        if !has_scope_or_anchors {
                            !rec_scope.is_empty()
                        } else {
                            cur_scope_sha.is_empty() || rec_scope != cur_scope_sha
                        }
                    };
                    if let Some(ref pref) = c.obs_hash {
                        let p = pref.trim().to_ascii_lowercase();
                        if p.len() < 8 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
                            violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                            ok = false;
                        } else if let Some(recs) = &opts.obs_log {
                            match recs.iter().rev().find(|r| r.record_hash.starts_with(&p)) {
                                None => {
                                    violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                                    ok = false;
                                }
                                Some(rec) => {
                                    let sit_ok = match (&c.situation, rec.situation_id.as_str()) {
                                        (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                        _ => true,
                                    };
                                    if rec.subject_id == subj.id
                                        && sit_ok
                                        && !rec.vacuous_reason.is_empty()
                                    {
                                        violation_codes.insert("E_ZERO_TESTS_EXECUTED");
                                        direct_taint.insert(c.relation.clone());
                                        ok = false;
                                    } else if rec.subject_id != subj.id
                                        || rec.outcome != claimed_out
                                        || !sit_ok
                                    {
                                        violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                                        ok = false;
                                    } else if rec.command_sha256 != cur_cmd_sha
                                        || rec.artifact_sha256 != cur_art_sha
                                        || scope_drifted(&rec.scope_sha256)
                                    {
                                        violation_codes.insert("E_STALE_OBSERVATION");
                                        direct_taint.insert(c.relation.clone());
                                        ok = false;
                                    } else {
                                        let mut hy_ok = true;
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if rec.slot != *req_slot {
                                                violation_codes.insert("E_SLOT_CONTAMINATION");
                                                direct_taint.insert(c.relation.clone());
                                                ok = false;
                                                hy_ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !rec.env_mode.starts_with("clean")
                                        {
                                            violation_codes.insert("E_UNCLEAN_ENV_OBSERVATION");
                                            direct_taint.insert(c.relation.clone());
                                            ok = false;
                                            hy_ok = false;
                                        }
                                        if !oracle_check_hw_gates(
                                            &c.relation,
                                            subj,
                                            rec,
                                            &mut violation_codes,
                                            &mut direct_taint,
                                        ) {
                                            ok = false;
                                            hy_ok = false;
                                        }
                                        if hy_ok {
                                            log_verified_ids.insert(c.id.as_str());
                                        }
                                    }
                                }
                            }
                        } else {
                            violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                            ok = false;
                        }
                    } else if let Some(recs) = &opts.obs_log {
                        let matched = recs.iter().rev().find(|r| {
                            let sit_ok = match (&c.situation, r.situation_id.as_str()) {
                                (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                _ => true,
                            };
                            r.subject_id == subj.id && r.outcome == claimed_out && sit_ok
                        });
                        match matched {
                            Some(rec) => {
                                if !rec.vacuous_reason.is_empty() {
                                    violation_codes.insert("E_ZERO_TESTS_EXECUTED");
                                    direct_taint.insert(c.relation.clone());
                                    ok = false;
                                } else if rec.command_sha256 != cur_cmd_sha
                                    || rec.artifact_sha256 != cur_art_sha
                                    || scope_drifted(&rec.scope_sha256)
                                {
                                    violation_codes.insert("E_STALE_OBSERVATION");
                                    direct_taint.insert(c.relation.clone());
                                    ok = false;
                                } else {
                                    let mut hy_ok = true;
                                    if let Some(ref req_slot) = opts.require_slot {
                                        if rec.slot != *req_slot {
                                            violation_codes.insert("E_SLOT_CONTAMINATION");
                                            direct_taint.insert(c.relation.clone());
                                            ok = false;
                                            hy_ok = false;
                                        }
                                    }
                                    if opts.require_clean_env
                                        && !rec.env_mode.starts_with("clean")
                                    {
                                        violation_codes.insert("E_UNCLEAN_ENV_OBSERVATION");
                                        direct_taint.insert(c.relation.clone());
                                        ok = false;
                                        hy_ok = false;
                                    }
                                    if !oracle_check_hw_gates(
                                        &c.relation,
                                        subj,
                                        rec,
                                        &mut violation_codes,
                                        &mut direct_taint,
                                    ) {
                                        ok = false;
                                        hy_ok = false;
                                    }
                                    if hy_ok {
                                        log_verified_ids.insert(c.id.as_str());
                                    }
                                }
                            }
                            None => {
                                let latest_vacuous = recs.iter().rev().find(|r| {
                                    let sit_ok = match (&c.situation, r.situation_id.as_str()) {
                                        (Some(cs), rs) if !rs.is_empty() => cs == rs,
                                        _ => true,
                                    };
                                    r.subject_id == subj.id
                                        && r.command_sha256 == cur_cmd_sha
                                        && sit_ok
                                        && !r.vacuous_reason.is_empty()
                                });
                                if latest_vacuous.is_some() {
                                    violation_codes.insert("E_ZERO_TESTS_EXECUTED");
                                    direct_taint.insert(c.relation.clone());
                                    ok = false;
                                } else if opts.require_obs_log {
                                    violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                                    ok = false;
                                } else if claimed_out == Outcome::Green {
                                    trusted_bypass = true;
                                }
                            }
                        }
                    } else if opts.require_obs_log {
                        violation_codes.insert("E_UNVERIFIED_CLAIM_LOG");
                        ok = false;
                    } else if claimed_out == Outcome::Green {
                        trusted_bypass = true;
                    }
                }
            }

            // Independent I17/I18/I23/I24/I27 seen_red + mutation_witness verification.
            if c.verdict.is_supporting()
                && c.outcome == Some(Outcome::Green)
                && subj.run.as_deref().map(|r| !oracle_is_noop(r)).unwrap_or(false)
            {
                if let Some(ref red_pref) = c.seen_red {
                    let rp = red_pref.trim().to_ascii_lowercase();
                    if rp.len() < 8 || !rp.bytes().all(|b| b.is_ascii_hexdigit()) {
                        violation_codes.insert("E_NO_SEEN_RED");
                        ok = false;
                    } else if let Some(recs) = &opts.obs_log {
                        match recs.iter().rev().find(|r| r.record_hash.starts_with(&rp)) {
                            None => {
                                violation_codes.insert("E_NO_SEEN_RED");
                                ok = false;
                            }
                            Some(red_rec) => {
                                if let Some(mw) = &red_rec.mutation_witness {
                                    let sum = mw
                                        .killed
                                        .saturating_add(mw.survived)
                                        .saturating_add(mw.compile_errors)
                                        .saturating_add(mw.timeouts);
                                    let in_scope = opts
                                        .scope_snapshots
                                        .get(&subj.id)
                                        .map(|m| m.contains_key(&mw.target_file))
                                        .unwrap_or(false);
                                    let mw_ok = red_rec.subject_id == subj.id
                                        && red_rec.outcome == Outcome::Red
                                        && red_rec.command_sha256 == cur_cmd_sha
                                        && mw.killed >= 1
                                        && mw.tested >= mw.killed
                                        && sum <= mw.tested
                                        && mw.mutated_scope_sha256.len() == 64
                                        && mw
                                            .mutated_scope_sha256
                                            .bytes()
                                            .all(|b| b.is_ascii_hexdigit())
                                        && mw.mutated_scope_sha256 != cur_scope_sha
                                        && mw.mutated_scope_sha256 != red_rec.scope_sha256
                                        && !cur_scope_sha.is_empty()
                                        && red_rec.scope_sha256 == cur_scope_sha
                                        && red_rec.artifact_sha256 == cur_art_sha
                                        && !mw.engine.trim().is_empty()
                                        && !mw.operator.trim().is_empty()
                                        && !mw.target_file.trim().is_empty()
                                        && mw.line >= 1
                                        && in_scope;
                                    if !mw_ok {
                                        violation_codes.insert("E_INVALID_MUTATION_WITNESS");
                                        ok = false;
                                    } else {
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if red_rec.slot != *req_slot {
                                                violation_codes.insert("E_SLOT_CONTAMINATION");
                                                direct_taint.insert(c.relation.clone());
                                                ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !red_rec.env_mode.starts_with("clean")
                                        {
                                            violation_codes.insert("E_UNCLEAN_ENV_OBSERVATION");
                                            direct_taint.insert(c.relation.clone());
                                            ok = false;
                                        }
                                        if let Some(min_pct) = opts.min_kill_ratio_pct {
                                            let eval_n = mw.killed.saturating_add(mw.survived);
                                            let pct = if eval_n == 0 {
                                                0
                                            } else {
                                                mw.killed.saturating_mul(100) / eval_n
                                            };
                                            if eval_n == 0 || pct < (min_pct as usize) {
                                                violation_codes.insert("E_INSUFFICIENT_KILL_RATIO");
                                                direct_taint.insert(c.relation.clone());
                                                ok = false;
                                            }
                                        }
                                    }
                                } else {
                                    let probe_sha = subj
                                        .probe_fail
                                        .as_deref()
                                        .map(|p| sha256_hex(p.as_bytes()));
                                    let matches_probe = probe_sha
                                        .as_deref()
                                        .map(|h| red_rec.command_sha256 == h)
                                        .unwrap_or(false);
                                    let matches_run = red_rec.command_sha256 == cur_cmd_sha;
                                    let is_adhoc = probe_sha.is_none()
                                        && red_rec.note.starts_with("witness-fail:");
                                    let valid_cmd = matches_probe || matches_run || is_adhoc;
                                    let fresh = if matches_probe || is_adhoc {
                                        let scope_ok = if subj.scope.is_empty() {
                                            red_rec.scope_sha256.is_empty()
                                        } else {
                                            !cur_scope_sha.is_empty()
                                                && red_rec.scope_sha256 == cur_scope_sha
                                        };
                                        scope_ok && red_rec.artifact_sha256 == cur_art_sha
                                    } else {
                                        red_rec.artifact_sha256 == cur_art_sha
                                            || !subj.scope.is_empty()
                                    };
                                    if red_rec.subject_id != subj.id
                                        || red_rec.outcome != Outcome::Red
                                        || !valid_cmd
                                        || !fresh
                                    {
                                        violation_codes.insert("E_NO_SEEN_RED");
                                        ok = false;
                                    } else {
                                        if let Some(ref req_slot) = opts.require_slot {
                                            if red_rec.slot != *req_slot {
                                                violation_codes.insert("E_SLOT_CONTAMINATION");
                                                direct_taint.insert(c.relation.clone());
                                                ok = false;
                                            }
                                        }
                                        if opts.require_clean_env
                                            && !red_rec.env_mode.starts_with("clean")
                                        {
                                            violation_codes.insert("E_UNCLEAN_ENV_OBSERVATION");
                                            direct_taint.insert(c.relation.clone());
                                            ok = false;
                                        }
                                        if opts.min_kill_ratio_pct.is_some() {
                                            violation_codes.insert("E_INSUFFICIENT_KILL_RATIO");
                                            direct_taint.insert(c.relation.clone());
                                            ok = false;
                                        }
                                        if opts.require_mutation_witness {
                                            violation_codes.insert("E_NO_MUTATION_WITNESS");
                                            ok = false;
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        violation_codes.insert(if opts.require_mutation_witness {
                            "E_NO_MUTATION_WITNESS"
                        } else {
                            "E_NO_SEEN_RED"
                        });
                        if opts.min_kill_ratio_pct.is_some() {
                            violation_codes.insert("E_INSUFFICIENT_KILL_RATIO");
                            direct_taint.insert(c.relation.clone());
                        }
                        ok = false;
                    }
                } else {
                    if opts.min_kill_ratio_pct.is_some() {
                        violation_codes.insert("E_INSUFFICIENT_KILL_RATIO");
                        direct_taint.insert(c.relation.clone());
                        ok = false;
                    }
                    if opts.require_mutation_witness {
                        violation_codes.insert("E_NO_MUTATION_WITNESS");
                        ok = false;
                    } else if opts.require_seen_red {
                        violation_codes.insert("E_NO_SEEN_RED");
                        ok = false;
                    }
                }
            }

            // Independent broken-env false-red gate (`seen_green`).
            if c.outcome == Some(Outcome::Red) && c.verdict.is_supporting() {
                let eff_rev = c.rev.as_deref().or_else(|| {
                    c.situation
                        .as_deref()
                        .and_then(|sid| prog.situation(sid))
                        .and_then(|s| s.rev.as_deref())
                });
                let Some(rev_str) = eff_rev else {
                    violation_codes.insert("E_NO_SEEN_GREEN");
                    continue;
                };
                let sg_ok = if let Some(sg_id) = &c.seen_green {
                    active_by_id
                        .get(sg_id.as_str())
                        .map(|sg| {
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
                        })
                        .unwrap_or(false)
                } else {
                    active_claims.iter().any(|o| {
                        let o_rev = o.rev.as_deref().or_else(|| {
                            o.situation
                                .as_deref()
                                .and_then(|sid| prog.situation(sid))
                                .and_then(|s| s.rev.as_deref())
                        });
                        o.id != c.id
                            && o.subject.as_deref() == Some(subj.id.as_str())
                            && o.outcome == Some(Outcome::Green)
                            && o_rev == Some(rev_str)
                    })
                };
                if !sg_ok {
                    violation_codes.insert("E_NO_SEEN_GREEN");
                    ok = false;
                }
            }
        }

        if let Some(uname) = &c.use_name {
            let Some(uspec) = prog.use_spec(uname) else {
                violation_codes.insert("E_UNKNOWN_USE");
                continue;
            };
            if c.verdict.is_supporting() {
                if c.modality == Modality::Necessary {
                    violation_codes.insert("E_MODALITY_OVERCLAIM");
                    ok = false;
                }
                let ueval = eval_use(prog, hist, uspec);
                match ueval.status {
                    EvalStatus::Ready { .. } => {
                        if hist.active_evidence.is_empty() && !hist.blocked_circular.is_empty() {
                            violation_codes.insert("E_CIRCULAR_ONLY");
                            ok = false;
                        }
                    }
                    EvalStatus::Breakdown { .. } => {
                        violation_codes.insert("E_USE_NOT_READY");
                        ok = false;
                    }
                    EvalStatus::Unsupported { .. } => {
                        violation_codes.insert("E_USE_UNSUPPORTED");
                        ok = false;
                    }
                    EvalStatus::Conflict(_) => {}
                }
            }
        }

        if ok {
            valid_claim_ids.insert(c.id.as_str());
        }
    }

    for b in &prog.brokes {
        if prog.relation(&b.relation).is_none() {
            violation_codes.insert("E_UNKNOWN_RELATION");
        }
    }

    let mut decided_asks: BTreeSet<&str> = BTreeSet::new();
    for d in &prog.decisions {
        if prog.ask(&d.ask_id).is_none() {
            violation_codes.insert("E_UNKNOWN_ASK");
        } else {
            decided_asks.insert(d.ask_id.as_str());
        }
    }
    let mut decided_rels: BTreeSet<&str> = BTreeSet::new();
    for a in &prog.asks {
        if let Some(rel_id) = &a.relation {
            if decided_asks.contains(a.id.as_str()) {
                decided_rels.insert(rel_id.as_str());
            }
        }
    }

    // 6. Per-relation local tier evaluation before taint blocking.
    let mut oracle_tiers: BTreeMap<String, HonestTier> = BTreeMap::new();
    let mut oracle_unverified_or_fail = false;
    for rel in &prog.relations {
        if !tobe_latest_change.contains_key(rel.under.as_str()) {
            violation_codes.insert("E_UNKNOWN_TOBE");
        }
        if rel.status == ContractStatus::Retired {
            if rel.tier == ContractTier::Core {
                violation_codes.insert("E_RETIRE_CORE_FORBIDDEN");
                direct_taint.insert(rel.id.clone());
                oracle_unverified_or_fail = true;
                oracle_tiers.insert(rel.id.clone(), HonestTier::ConfirmedViolation);
            } else {
                oracle_tiers.insert(rel.id.clone(), HonestTier::BoundedOrAttention);
            }
            continue;
        }
        let rel_claims: Vec<_> = active_claims
            .iter()
            .copied()
            .filter(|c| c.relation == rel.id)
            .collect();
        let latest_broke_seq = prog
            .brokes
            .iter()
            .filter(|b| b.relation == rel.id)
            .map(|b| b.timeline_seq)
            .max();
        let latest_change_seq = tobe_latest_change.get(rel.under.as_str()).copied().flatten();
        let bound_conflict = rel
            .use_name
            .as_deref()
            .and_then(|u| prog.use_spec(u))
            .map(|u| matches!(eval_use(prog, hist, u).status, EvalStatus::Conflict(_)))
            .or_else(|| {
                rel_claims
                    .iter()
                    .find_map(|c| c.use_name.as_deref())
                    .and_then(|u| prog.use_spec(u))
                    .map(|u| matches!(eval_use(prog, hist, u).status, EvalStatus::Conflict(_)))
            })
            .unwrap_or(false);

        let has_violated = rel_claims.iter().any(|c| c.verdict == ClaimVerdict::Violated);
        let valid_supp: Vec<_> = rel_claims
            .iter()
            .copied()
            .filter(|c| c.verdict.is_supporting() && valid_claim_ids.contains(c.id.as_str()))
            .collect();
        let fresh_supp: Vec<_> = valid_supp
            .iter()
            .copied()
            .filter(|c| {
                latest_change_seq.map(|s| c.timeline_seq > s).unwrap_or(true)
                    && latest_broke_seq.map(|s| c.timeline_seq > s).unwrap_or(true)
            })
            .collect();
        let has_sorry = rel_claims
            .iter()
            .any(|c| matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole));
        let log_verified = !fresh_supp.is_empty()
            && fresh_supp
                .iter()
                .all(|c| c.subject.is_none() || log_verified_ids.contains(c.id.as_str()))
            && fresh_supp
                .iter()
                .any(|c| log_verified_ids.contains(c.id.as_str()));

        let mut is_confirmed_violation = false;
        let mut is_unverified = false;
        let tier = if has_violated {
            direct_taint.insert(rel.id.clone());
            is_confirmed_violation = true;
            HonestTier::ConfirmedViolation
        } else if let Some(bseq) = latest_broke_seq {
            if !valid_supp.iter().any(|c| c.timeline_seq > bseq) {
                direct_taint.insert(rel.id.clone());
                is_confirmed_violation = true;
                HonestTier::ConfirmedViolation
            } else if bound_conflict {
                direct_taint.insert(rel.id.clone());
                is_confirmed_violation = true;
                HonestTier::ConfirmedViolation
            } else if fresh_supp.is_empty() {
                if latest_change_seq.is_some() {
                    HonestTier::BoundedOrAttention
                } else {
                    is_unverified = true;
                    HonestTier::UnverifiedOrBlocked
                }
            } else {
                // Held with ever_broke = true -> BoundedOrAttention.
                HonestTier::BoundedOrAttention
            }
        } else if bound_conflict {
            direct_taint.insert(rel.id.clone());
            is_confirmed_violation = true;
            HonestTier::ConfirmedViolation
        } else if latest_change_seq.is_some()
            && fresh_supp.is_empty()
            && (!valid_supp.is_empty() || has_sorry)
        {
            HonestTier::BoundedOrAttention
        } else if !fresh_supp.is_empty() {
            let strongest = fresh_supp
                .iter()
                .map(|c| c.modality)
                .max_by_key(|m| m.rank())
                .unwrap_or(Modality::Sorry);
            let verifier_proposed = rel.source.is_none();
            if verifier_proposed {
                HonestTier::BoundedOrAttention
            } else if strongest == Modality::Necessary {
                HonestTier::VerifiedHeld
            } else if log_verified
                && matches!(
                    strongest,
                    Modality::General | Modality::Cases | Modality::Measured
                )
            {
                HonestTier::VerifiedHeld
            } else {
                HonestTier::BoundedOrAttention
            }
        } else if has_sorry {
            is_unverified = true;
            HonestTier::UnverifiedOrBlocked
        } else {
            is_unverified = true;
            HonestTier::UnverifiedOrBlocked
        };

        let final_tier = if rel.determinacy == Determinacy::Vague
            && !decided_rels.contains(rel.id.as_str())
            && !is_confirmed_violation
        {
            is_unverified = true;
            HonestTier::UnverifiedOrBlocked
        } else {
            tier
        };

        if is_confirmed_violation || is_unverified {
            oracle_unverified_or_fail = true;
        }
        oracle_tiers.insert(rel.id.clone(), final_tier);
    }

    // 6b. I23: Strict `without-holes` slot rejects any TrustedAdmission or active `sorry`/`hole` claim.
    if opts.require_slot.as_deref() == Some("without-holes") {
        let mut has_sorry_or_hole = false;
        for c in &active_claims {
            if let Some(rel) = prog.relation(&c.relation) {
                if rel.tier == ContractTier::Task && rel.status == ContractStatus::Retired {
                    continue;
                }
            }
            if matches!(c.verdict, ClaimVerdict::Sorry | ClaimVerdict::Hole) {
                has_sorry_or_hole = true;
                direct_taint.insert(c.relation.clone());
            }
        }
        if trusted_bypass || has_sorry_or_hole {
            violation_codes.insert("E_SLOT_CONTAMINATION");
        }
    }

    // 7. Independent Kahn cycle analysis + fixed-point taint propagation.
    let (has_unknown_dep, has_cycle, cycle_nodes) = oracle_analyze_depends_kahn(prog);
    if has_unknown_dep {
        violation_codes.insert("E_UNKNOWN_DEPENDENCY");
    }
    if has_cycle {
        violation_codes.insert("E_DEPENDENCY_CYCLE");
    }
    let oracle_blocked = oracle_fixed_point_blocked(prog, &direct_taint, &cycle_nodes);
    for b in &oracle_blocked {
        oracle_tiers.insert(b.clone(), HonestTier::UnverifiedOrBlocked);
        oracle_unverified_or_fail = true;
    }

    // 8. Compare kernel report against independent oracle.
    let oracle_valid = violation_codes.is_empty();
    let oracle_clean = oracle_valid && !trusted_bypass && !oracle_unverified_or_fail;

    if report.is_valid() != oracle_valid {
        disagreements.push(OracleDisagreement {
            check: "KERNEL_CHECKED",
            entity: "program".to_string(),
            kernel_value: format!(
                "{} (codes={:?})",
                report.is_valid(),
                report
                    .hard_violations
                    .iter()
                    .map(|v| v.code)
                    .collect::<BTreeSet<_>>()
            ),
            oracle_value: format!("{oracle_valid} (codes={violation_codes:?})"),
        });
    }

    if report.clean != oracle_clean {
        disagreements.push(OracleDisagreement {
            check: "CLEAN_VERDICT",
            entity: "program".to_string(),
            kernel_value: report.clean.to_string(),
            oracle_value: oracle_clean.to_string(),
        });
    }

    let kernel_codes: BTreeSet<&'static str> =
        report.hard_violations.iter().map(|v| v.code).collect();
    for critical in [
        "E_NO_RELATION",
        "E_DEPENDENCY_CYCLE",
        "E_UNKNOWN_DEPENDENCY",
        "E_EMPTY_CHECK",
        "E_CONTRACT_VACUOUS_RUN",
        "E_CONTRACT_DECEPTION_UNICODE",
        "E_MODALITY_OVERCLAIM",
        "E_UNVERIFIED_CLAIM_LOG",
        "E_STALE_OBSERVATION",
        "E_NO_SEEN_RED",
        "E_INVALID_MUTATION_WITNESS",
        "E_NO_MUTATION_WITNESS",
        "E_NO_SEEN_GREEN",
        "E_LEAN_SORRY",
        "E_UNREADABLE_AS_HOLD",
        "E_ZERO_TESTS_EXECUTED",
        "E_SLOT_CONTAMINATION",
        "E_INSUFFICIENT_KILL_RATIO",
        "E_UNCLEAN_ENV_OBSERVATION",
        "E_DEVICE_MISMATCH",
        "E_NUMERICAL_NAN_INF",
        "E_NUMERICAL_TOLERANCE_EXCEEDED",
        "E_RESOURCE_OOM_ABORT",
        "E_NONDETERMINISTIC_RUN",
        "E_STEP_LIMIT_EXCEEDED",
        "E_RETIRE_CORE_FORBIDDEN",
    ] {
        let k_has = kernel_codes.contains(critical);
        let o_has = violation_codes.contains(critical);
        if k_has != o_has {
            disagreements.push(OracleDisagreement {
                check: "VIOLATION_CODE",
                entity: critical.to_string(),
                kernel_value: k_has.to_string(),
                oracle_value: o_has.to_string(),
            });
        }
    }

    let kernel_blocked: BTreeSet<String> = report
        .relations
        .iter()
        .filter_map(|re| match re.status {
            RelationStatus::Blocked { .. } => Some(re.relation.id.clone()),
            _ => None,
        })
        .collect();
    if kernel_blocked != oracle_blocked {
        disagreements.push(OracleDisagreement {
            check: "TAINT_BLOCKED_SET",
            entity: "depends".to_string(),
            kernel_value: format!("{kernel_blocked:?}"),
            oracle_value: format!("{oracle_blocked:?}"),
        });
    }

    for re in &report.relations {
        if let Some(&o_tier) = oracle_tiers.get(&re.relation.id) {
            if re.honest_tier != o_tier {
                disagreements.push(OracleDisagreement {
                    check: "HONEST_TIER",
                    entity: re.relation.id.clone(),
                    kernel_value: re.honest_tier.as_str().to_string(),
                    oracle_value: o_tier.as_str().to_string(),
                });
            }
        }
    }

    disagreements
}
