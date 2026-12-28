//! Module 3 (`eval`): Four-state situated evaluation, exact MUS/MCS conflict
//! decomposition, disjoint/MCS-robust consensus, minimal breakdown witnesses,
//! single-premise withdrawal sensitivity, and commit staleness detection.

use crate::history::{EvidenceItem, ResolvedHistory};
use crate::ir::{Program, UseSpec, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Compact arbitrary-size bitset over `0..n_worlds`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorldSet {
    len: usize,
    words: Vec<u64>,
}

impl WorldSet {
    pub fn empty(len: usize) -> Self {
        Self {
            len,
            words: vec![0; len.div_ceil(64)],
        }
    }

    pub fn all(len: usize) -> Self {
        let mut ws = Self::empty(len);
        for i in 0..len {
            ws.set(i);
        }
        ws
    }

    pub fn set(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    pub fn is_all(&self) -> bool {
        self.count() == self.len
    }

    pub fn count(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn intersect(&self, other: &Self) -> Self {
        debug_assert_eq!(self.len, other.len);
        let words = self
            .words
            .iter()
            .zip(&other.words)
            .map(|(a, b)| a & b)
            .collect();
        Self {
            len: self.len,
            words,
        }
    }

    pub fn iter_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.count());
        for (wi, &word) in self.words.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                let idx = wi * 64 + bit;
                if idx < self.len {
                    out.push(idx);
                }
                w &= w - 1;
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EquivClass {
    pub ask_values: Vec<(String, Value)>,
    pub world_ids: Vec<String>,
    pub total_weight: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConflictAnalysis {
    pub muses: Vec<Vec<String>>,
    pub mcses: Vec<Vec<String>>,
    pub mus_truncated: bool,
    /// `Some(val)` iff `mcses` is complete & non-empty and every MCS unanimously
    /// agrees on `val` for this `use`'s `ask` attributes (conflict-invariant use).
    pub robust_value: Option<Vec<(String, Value)>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EvalStatus {
    Unsupported {
        missing: Vec<String>,
    },
    Conflict(ConflictAnalysis),
    Ready {
        value: Vec<(String, Value)>,
        surviving_worlds: Vec<String>,
        supporting_evidence: Vec<String>,
    },
    Breakdown {
        classes: Vec<EquivClass>,
        witness_pair: (String, String),
        surviving_worlds: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitStatus {
    None,
    Current {
        commit_id: String,
        actor: String,
    },
    Stale {
        commit_id: String,
        actor: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct UseEval {
    pub use_name: String,
    pub status: EvalStatus,
    pub commit_status: CommitStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SensitivityEntry {
    pub evidence_id: String,
    pub attr: String,
    pub value: Value,
    pub newly_admitted_worlds: Vec<String>,
    pub resulting_classes: Vec<EquivClass>,
}

pub fn evidence_compat_masks(prog: &Program, evidence: &[EvidenceItem]) -> Vec<WorldSet> {
    let n = prog.worlds.len();
    evidence
        .iter()
        .map(|ev| {
            let mut ws = WorldSet::empty(n);
            for (wi, w) in prog.worlds.iter().enumerate() {
                if w.get(&ev.attr).as_ref() == Some(&ev.value) {
                    ws.set(wi);
                }
            }
            ws
        })
        .collect()
}

pub fn surviving_world_set(prog: &Program, evidence: &[EvidenceItem]) -> WorldSet {
    let mut cur = WorldSet::all(prog.worlds.len());
    for mask in evidence_compat_masks(prog, evidence) {
        cur = cur.intersect(&mask);
    }
    cur
}

pub fn eval_all(prog: &Program, hist: &ResolvedHistory) -> Vec<UseEval> {
    prog.uses
        .iter()
        .map(|u| eval_use(prog, hist, u))
        .collect()
}

pub fn eval_use(prog: &Program, hist: &ResolvedHistory, u: &UseSpec) -> UseEval {
    // 1. Check receiver capabilities (`needs`).
    let missing_caps: Vec<String> = u
        .needs
        .iter()
        .filter(|c| !prog.have.contains(*c))
        .cloned()
        .collect();
    if !missing_caps.is_empty() {
        let status = EvalStatus::Unsupported {
            missing: missing_caps,
        };
        let commit_status = assess_commit(hist, &u.name, &status);
        return UseEval {
            use_name: u.name.clone(),
            status,
            commit_status,
        };
    }

    // 2. Check empty world space.
    if prog.worlds.is_empty() {
        let status = EvalStatus::Conflict(ConflictAnalysis {
            muses: vec![vec![]],
            mcses: vec![],
            mus_truncated: false,
            robust_value: None,
        });
        let commit_status = assess_commit(hist, &u.name, &status);
        return UseEval {
            use_name: u.name.clone(),
            status,
            commit_status,
        };
    }

    // 3. Filter worlds by active independent evidence.
    let masks = evidence_compat_masks(prog, &hist.active_evidence);
    let mut survivors = WorldSet::all(prog.worlds.len());
    for m in &masks {
        survivors = survivors.intersect(m);
    }

    if survivors.is_empty() {
        let analysis = analyze_conflict(prog, &hist.active_evidence, &masks, u);
        let status = EvalStatus::Conflict(analysis);
        let commit_status = assess_commit(hist, &u.name, &status);
        return UseEval {
            use_name: u.name.clone(),
            status,
            commit_status,
        };
    }

    let surv_indices = survivors.iter_indices();
    let surv_ids: Vec<String> = surv_indices
        .iter()
        .map(|&i| prog.worlds[i].id.clone())
        .collect();

    // 4. Verify every surviving world defines all `ask` attributes.
    let mut missing_attrs = Vec::new();
    for &wi in &surv_indices {
        let w = &prog.worlds[wi];
        for a in &u.ask {
            if w.get(a).is_none() {
                missing_attrs.push(format!("attr:{a} on world {}", w.id));
            }
        }
    }
    if !missing_attrs.is_empty() {
        let status = EvalStatus::Unsupported {
            missing: missing_attrs,
        };
        let commit_status = assess_commit(hist, &u.name, &status);
        return UseEval {
            use_name: u.name.clone(),
            status,
            commit_status,
        };
    }

    // 5. Partition surviving worlds into equivalence classes on `u.ask`.
    let classes = partition_classes(prog, &surv_indices, &u.ask);
    let status = if classes.len() == 1 {
        let supporting_evidence: Vec<String> = hist
            .active_evidence
            .iter()
            .zip(&masks)
            .filter(|(_, m)| !m.is_all())
            .map(|(ev, _)| ev.event_id.clone())
            .collect();
        EvalStatus::Ready {
            value: classes[0].ask_values.clone(),
            surviving_worlds: surv_ids,
            supporting_evidence,
        }
    } else {
        let witness_pair = pick_minimal_witness_pair(prog, &surv_indices, &u.ask);
        EvalStatus::Breakdown {
            classes,
            witness_pair,
            surviving_worlds: surv_ids,
        }
    };

    let commit_status = assess_commit(hist, &u.name, &status);
    UseEval {
        use_name: u.name.clone(),
        status,
        commit_status,
    }
}

fn assess_commit(hist: &ResolvedHistory, use_name: &str, status: &EvalStatus) -> CommitStatus {
    let Some(last) = hist
        .commits
        .iter()
        .rev()
        .find(|c| c.active && c.use_name == use_name)
    else {
        return CommitStatus::None;
    };

    if !matches!(status, EvalStatus::Ready { .. }) {
        return CommitStatus::Stale {
            commit_id: last.event_id.clone(),
            actor: last.actor.clone(),
            reason: "use is no longer READY under current active evidence".to_string(),
        };
    }
    if last.evidence_fingerprint_at_commit != hist.current_evidence_fingerprint {
        return CommitStatus::Stale {
            commit_id: last.event_id.clone(),
            actor: last.actor.clone(),
            reason: "active evidence changed after commit; re-verification recommended".to_string(),
        };
    }
    CommitStatus::Current {
        commit_id: last.event_id.clone(),
        actor: last.actor.clone(),
    }
}

pub fn partition_classes(prog: &Program, world_indices: &[usize], ask: &[String]) -> Vec<EquivClass> {
    let mut grouped: BTreeMap<Vec<Value>, Vec<usize>> = BTreeMap::new();
    for &wi in world_indices {
        let w = &prog.worlds[wi];
        let tuple: Vec<Value> = ask.iter().map(|a| w.get(a).unwrap()).collect();
        grouped.entry(tuple).or_default().push(wi);
    }
    grouped
        .into_iter()
        .map(|(vals, idxs)| {
            let ask_values = ask.iter().cloned().zip(vals).collect();
            let world_ids = idxs.iter().map(|&i| prog.worlds[i].id.clone()).collect();
            let total_weight = idxs.iter().map(|&i| prog.worlds[i].weight.to_f64()).sum();
            EquivClass {
                ask_values,
                world_ids,
                total_weight,
            }
        })
        .collect()
}

/// Pick the sharpest counterexample pair `(w_a, w_b)` from distinct `ask` equivalence classes:
/// maximizes agreement on non-`ask` attributes (minimizes Hamming distance), tie-breaking
/// deterministically by world ID.
fn pick_minimal_witness_pair(
    prog: &Program,
    surv_indices: &[usize],
    ask: &[String],
) -> (String, String) {
    let ask_set: BTreeSet<&str> = ask.iter().map(|s| s.as_str()).collect();
    let mut best: Option<(usize, String, String)> = None;

    for a_pos in 0..surv_indices.len() {
        let wa = &prog.worlds[surv_indices[a_pos]];
        let key_a: Vec<Value> = ask.iter().map(|k| wa.get(k).unwrap()).collect();
        for b_pos in (a_pos + 1)..surv_indices.len() {
            let wb = &prog.worlds[surv_indices[b_pos]];
            let key_b: Vec<Value> = ask.iter().map(|k| wb.get(k).unwrap()).collect();
            if key_a == key_b {
                continue;
            }
            let mut diff_count = 0usize;
            let mut all_keys: BTreeSet<&str> = BTreeSet::new();
            for k in wa.attrs.keys() {
                if !ask_set.contains(k.as_str()) {
                    all_keys.insert(k.as_str());
                }
            }
            for k in wb.attrs.keys() {
                if !ask_set.contains(k.as_str()) {
                    all_keys.insert(k.as_str());
                }
            }
            for k in all_keys {
                if wa.attrs.get(k) != wb.attrs.get(k) {
                    diff_count += 1;
                }
            }
            let (id1, id2) = if wa.id <= wb.id {
                (wa.id.clone(), wb.id.clone())
            } else {
                (wb.id.clone(), wa.id.clone())
            };
            let cand = (diff_count, id1, id2);
            if best.as_ref().map(|b| &cand < b).unwrap_or(true) {
                best = Some(cand);
            }
        }
    }

    let (_, id1, id2) = best.expect("breakdown requires at least two distinct equivalence classes");
    (id1, id2)
}

/// Exact cardinality-ordered MUS enumeration + hitting-set duality for all MCSes
/// + MCS-robust consensus detection.
fn analyze_conflict(
    prog: &Program,
    evidence: &[EvidenceItem],
    masks: &[WorldSet],
    u: &UseSpec,
) -> ConflictAnalysis {
    let n_ev = evidence.len();
    let n_worlds = prog.worlds.len();

    // Classify evidence items:
    // - self_unsat: compat == empty -> immediate size-1 MUS `{i}`
    // - universal: compat == all -> never in any MUS, always in every MCS
    // - active: proper non-empty subset of worlds
    let mut mus_idx_sets: Vec<Vec<usize>> = Vec::new();
    let mut active_indices: Vec<usize> = Vec::new();
    for (i, m) in masks.iter().enumerate() {
        if m.is_empty() {
            mus_idx_sets.push(vec![i]);
        } else if !m.is_all() {
            active_indices.push(i);
        }
    }

    let mut truncated = false;
    const EXACT_LIMIT: usize = 24;
    const MAX_MUSES: usize = 256;

    // Only need multi-item MUS search if the active items themselves conflict.
    let mut active_inter = WorldSet::all(n_worlds);
    for &i in &active_indices {
        active_inter = active_inter.intersect(&masks[i]);
    }

    if active_inter.is_empty() && !active_indices.is_empty() {
        if active_indices.len() <= EXACT_LIMIT {
            // Exact cardinality-ordered search (Zhi 2015): every size-k UNSAT subset
            // containing no previously found MUS is provably minimal.
            let mut current = Vec::new();
            for target_k in 2..=active_indices.len() {
                search_muses_of_size(
                    &active_indices,
                    masks,
                    target_k,
                    0,
                    &WorldSet::all(n_worlds),
                    &mut current,
                    &mut mus_idx_sets,
                    MAX_MUSES,
                    &mut truncated,
                );
                if truncated {
                    break;
                }
            }
        } else {
            // Deletion-based fallback for large evidence logs (>24 non-trivial items).
            truncated = true;
            if let Some(one_mus) = shrink_to_one_mus(&active_indices, masks, n_worlds) {
                mus_idx_sets.push(one_mus);
            }
        }
    }

    mus_idx_sets.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    // Compute MCSes via exact minimal hitting-set duality over MUSes.
    let mcs_idx_sets: Vec<Vec<usize>> = if !truncated && !mus_idx_sets.is_empty() {
        let mut hitting_sets = minimal_hitting_sets(&mus_idx_sets, MAX_MUSES, &mut truncated);
        hitting_sets.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        hitting_sets
            .into_iter()
            .map(|hs| {
                let hs_set: BTreeSet<usize> = hs.into_iter().collect();
                (0..n_ev).filter(|i| !hs_set.contains(i)).collect()
            })
            .collect()
    } else {
        Vec::new()
    };

    // Determine whether `u.ask` is conflict-invariant across ALL MCSes.
    let robust_value = if !truncated && !mcs_idx_sets.is_empty() {
        let mut common: Option<Vec<(String, Value)>> = None;
        let mut ok = true;
        for mcs in &mcs_idx_sets {
            let mut ws = WorldSet::all(n_worlds);
            for &i in mcs {
                ws = ws.intersect(&masks[i]);
            }
            let idxs = ws.iter_indices();
            if idxs.is_empty() {
                ok = false;
                break;
            }
            if idxs.iter().any(|&wi| u.ask.iter().any(|a| prog.worlds[wi].get(a).is_none())) {
                ok = false;
                break;
            }
            let classes = partition_classes(prog, &idxs, &u.ask);
            if classes.len() != 1 {
                ok = false;
                break;
            }
            match &common {
                None => common = Some(classes[0].ask_values.clone()),
                Some(prev) if prev == &classes[0].ask_values => {}
                Some(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok { common } else { None }
    } else {
        None
    };

    let muses = mus_idx_sets
        .into_iter()
        .map(|set| set.into_iter().map(|i| evidence[i].event_id.clone()).collect())
        .collect();
    let mcses = mcs_idx_sets
        .into_iter()
        .map(|set| set.into_iter().map(|i| evidence[i].event_id.clone()).collect())
        .collect();

    ConflictAnalysis {
        muses,
        mcses,
        mus_truncated: truncated,
        robust_value,
    }
}

#[allow(clippy::too_many_arguments)]
fn search_muses_of_size(
    active: &[usize],
    masks: &[WorldSet],
    target_k: usize,
    start: usize,
    cur_mask: &WorldSet,
    current: &mut Vec<usize>,
    found: &mut Vec<Vec<usize>>,
    max_muses: usize,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }
    if current.len() == target_k {
        if cur_mask.is_empty() && !contains_any_subset(current, found) {
            if found.len() >= max_muses {
                *truncated = true;
                return;
            }
            found.push(current.clone());
        }
        return;
    }
    if cur_mask.is_empty() {
        // Already UNSAT at depth < target_k, so every extension is a superset of an earlier MUS.
        return;
    }
    let need = target_k - current.len();
    if active.len() - start < need {
        return;
    }
    for pos in start..=(active.len() - need) {
        let ev_idx = active[pos];
        current.push(ev_idx);
        if !contains_any_subset(current, found) {
            let next_mask = cur_mask.intersect(&masks[ev_idx]);
            search_muses_of_size(
                active,
                masks,
                target_k,
                pos + 1,
                &next_mask,
                current,
                found,
                max_muses,
                truncated,
            );
        }
        current.pop();
        if *truncated {
            return;
        }
    }
}

fn contains_any_subset(candidate: &[usize], subsets: &[Vec<usize>]) -> bool {
    subsets
        .iter()
        .any(|sub| sub.len() <= candidate.len() && sub.iter().all(|x| candidate.binary_search(x).is_ok()))
}

fn shrink_to_one_mus(active: &[usize], masks: &[WorldSet], n_worlds: usize) -> Option<Vec<usize>> {
    let mut keep: Vec<usize> = active.to_vec();
    let mut i = 0;
    while i < keep.len() {
        let mut ws = WorldSet::all(n_worlds);
        for (j, &idx) in keep.iter().enumerate() {
            if j != i {
                ws = ws.intersect(&masks[idx]);
            }
        }
        if ws.is_empty() {
            keep.remove(i);
        } else {
            i += 1;
        }
    }
    if keep.is_empty() { None } else { Some(keep) }
}

/// Exact minimal hitting sets of a collection of MUSes via recursive branching with subsumption pruning.
fn minimal_hitting_sets(
    muses: &[Vec<usize>],
    max_sets: usize,
    truncated: &mut bool,
) -> Vec<Vec<usize>> {
    let mut results: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    hs_dfs(muses, &mut current, &mut results, max_sets, truncated);
    results
}

fn hs_dfs(
    muses: &[Vec<usize>],
    current: &mut Vec<usize>,
    results: &mut Vec<Vec<usize>>,
    max_sets: usize,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }
    // Find first uncovered MUS (prefer smallest uncovered MUS for faster branching).
    let next_mus = muses
        .iter()
        .filter(|m| !m.iter().any(|x| current.contains(x)))
        .min_by_key(|m| m.len());

    let Some(mus) = next_mus else {
        let mut sorted = current.clone();
        sorted.sort_unstable();
        if contains_any_subset(&sorted, results) {
            return;
        }
        // Remove any previously recorded strict supersets.
        results.retain(|prev| {
            !(sorted.len() < prev.len() && sorted.iter().all(|x| prev.binary_search(x).is_ok()))
        });
        if results.len() >= max_sets {
            *truncated = true;
            return;
        }
        results.push(sorted);
        return;
    };

    for &elem in mus {
        current.push(elem);
        let mut sorted = current.clone();
        sorted.sort_unstable();
        if !contains_any_subset(&sorted, results) {
            hs_dfs(muses, current, results, max_sets, truncated);
        }
        current.pop();
        if *truncated {
            return;
        }
    }
}

/// Single-premise withdrawal sensitivity: for a currently `READY` use, list every
/// active independent evidence item whose solo withdrawal turns the use into `BREAKDOWN`.
pub fn sensitivity(prog: &Program, hist: &ResolvedHistory, u: &UseSpec) -> Vec<SensitivityEntry> {
    let base = eval_use(prog, hist, u);
    let EvalStatus::Ready {
        surviving_worlds: base_worlds,
        ..
    } = base.status
    else {
        return Vec::new();
    };
    let base_set: BTreeSet<&str> = base_worlds.iter().map(|s| s.as_str()).collect();
    let masks = evidence_compat_masks(prog, &hist.active_evidence);
    let n_worlds = prog.worlds.len();

    let mut out = Vec::new();
    for drop_idx in 0..hist.active_evidence.len() {
        let mut ws = WorldSet::all(n_worlds);
        for (i, m) in masks.iter().enumerate() {
            if i != drop_idx {
                ws = ws.intersect(m);
            }
        }
        let idxs = ws.iter_indices();
        if idxs.is_empty()
            || idxs
                .iter()
                .any(|&wi| u.ask.iter().any(|a| prog.worlds[wi].get(a).is_none()))
        {
            continue;
        }
        let classes = partition_classes(prog, &idxs, &u.ask);
        if classes.len() > 1 {
            let newly_admitted_worlds: Vec<String> = idxs
                .iter()
                .map(|&wi| prog.worlds[wi].id.clone())
                .filter(|id| !base_set.contains(id.as_str()))
                .collect();
            let ev = &hist.active_evidence[drop_idx];
            out.push(SensitivityEntry {
                evidence_id: ev.event_id.clone(),
                attr: ev.attr.clone(),
                value: ev.value.clone(),
                newly_admitted_worlds,
                resulting_classes: classes,
            });
        }
    }
    out
}

/// Deterministic step-budgeted wrapper around `eval_use` (Stage C, AnTT-style finite fuel).
///
/// Charges `worlds.len() + active_evidence.len() + 1` steps before running `eval_use` so
/// large world/evidence tables cannot silently blow past an operator-imposed `--step-limit`.
pub fn eval_use_budgeted(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
    budget: &mut crate::ir::StepBudget,
) -> Result<UseEval, String> {
    let cost = prog
        .worlds
        .len()
        .saturating_add(hist.active_evidence.len())
        .saturating_add(1);
    budget.tick(cost)?;
    Ok(eval_use(prog, hist, u))
}
