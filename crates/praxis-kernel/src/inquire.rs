//! Module 4 (`inquire`): Unified Equivalence Class Determination (ECD).
//!
//! Replaces fragmented `handoff.rs`, `challenge.rs`, and `collect.rs` with one
//! mathematically unified planner over `use ... ask ... probes ...`:
//! - Adaptive Exact Minimax Tree (for `|W_surv| <= 64`, memoized on `u64` mask)
//! - Adaptive Submodular EC2 (Golovin-Krause-Ray edge-cutting, scales to large spaces)
//! - Legal `Indistinguishable` terminal leaves (never crashes when probes cannot separate)
//! - Batch minimal separating probe cover + lookup table (exact hitting set for `|P| <= 24`)

use crate::eval::{partition_classes, surviving_world_set, EquivClass};
use crate::history::ResolvedHistory;
use crate::ir::{Program, UseSpec, Value};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Auto,
    Exact,
    Ec2,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PlanNode {
    Resolved {
        value: Vec<(String, Value)>,
        worlds: Vec<String>,
    },
    Indistinguishable {
        worlds: Vec<String>,
        classes: Vec<EquivClass>,
    },
    Ask {
        probe: String,
        cost: f64,
        worst_cost: f64,
        expected_cost: f64,
        branches: BTreeMap<Value, PlanNode>,
    },
}

impl PlanNode {
    pub fn has_indistinguishable(&self) -> bool {
        match self {
            PlanNode::Resolved { .. } => false,
            PlanNode::Indistinguishable { .. } => true,
            PlanNode::Ask { branches, .. } => branches.values().any(|b| b.has_indistinguishable()),
        }
    }

    pub fn worst_cost(&self) -> f64 {
        match self {
            PlanNode::Resolved { .. } | PlanNode::Indistinguishable { .. } => 0.0,
            PlanNode::Ask { worst_cost, .. } => *worst_cost,
        }
    }

    pub fn expected_cost(&self) -> f64 {
        match self {
            PlanNode::Resolved { .. } | PlanNode::Indistinguishable { .. } => 0.0,
            PlanNode::Ask { expected_cost, .. } => *expected_cost,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdaptivePlan {
    pub use_name: String,
    pub strategy_used: String,
    pub worst_cost: f64,
    pub expected_cost: f64,
    pub has_indistinguishable_leaf: bool,
    pub root: PlanNode,
}

#[derive(Debug, Clone, PartialEq)]
pub enum BatchOutcome {
    Ready {
        value: Vec<(String, Value)>,
        worlds: Vec<String>,
    },
    Indistinguishable {
        classes: Vec<EquivClass>,
        worlds: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchLookupRow {
    pub probe_values: Vec<(String, Value)>,
    pub outcome: BatchOutcome,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchPlan {
    pub use_name: String,
    pub optimal: bool,
    pub probes: Vec<String>,
    pub total_cost: f64,
    pub indistinguishable_pairs: Vec<(String, String)>,
    pub table: Vec<BatchLookupRow>,
}

struct InquireCtx<'a> {
    prog: &'a Program,
    u: &'a UseSpec,
    surv_worlds: Vec<usize>,
    class_of: Vec<usize>, // indexed by local 0..surv_worlds.len()
    weights: Vec<f64>,
    probes: Vec<String>,
    probe_costs: Vec<f64>,
}

impl<'a> InquireCtx<'a> {
    fn build(prog: &'a Program, hist: &ResolvedHistory, u: &'a UseSpec) -> Result<Self, String> {
        let missing_caps: Vec<&str> = u
            .needs
            .iter()
            .filter(|c| !prog.have.contains(*c))
            .map(|s| s.as_str())
            .collect();
        if !missing_caps.is_empty() {
            return Err(format!(
                "use '{}' is UNSUPPORTED (missing capabilities: {})",
                u.name,
                missing_caps.join(", ")
            ));
        }

        let surv = surviving_world_set(prog, &hist.active_evidence).iter_indices();
        if surv.is_empty() {
            return Err(format!(
                "use '{}' cannot be inquired under CONFLICT (0 surviving worlds); resolve MUS first",
                u.name
            ));
        }
        for &wi in &surv {
            for a in &u.ask {
                if prog.worlds[wi].get(a).is_none() {
                    return Err(format!(
                        "use '{}' ask attribute '{}' missing on surviving world '{}'",
                        u.name, a, prog.worlds[wi].id
                    ));
                }
            }
        }

        // Map each surviving world to its equivalence class ID.
        let mut class_map: BTreeMap<Vec<Value>, usize> = BTreeMap::new();
        let mut class_of = Vec::with_capacity(surv.len());
        let mut weights = Vec::with_capacity(surv.len());
        for &wi in &surv {
            let w = &prog.worlds[wi];
            let tuple: Vec<Value> = u.ask.iter().map(|a| w.get(a).unwrap()).collect();
            let next_id = class_map.len();
            let cid = *class_map.entry(tuple).or_insert(next_id);
            class_of.push(cid);
            weights.push(w.weight.to_f64());
        }

        // Eligible probes: defined on every surviving world.
        let probes: Vec<String> = prog
            .probes_for(u)
            .into_iter()
            .filter(|p| surv.iter().all(|&wi| prog.worlds[wi].get(p).is_some()))
            .collect();
        let probe_costs: Vec<f64> = probes.iter().map(|p| prog.probe_cost(p)).collect();

        Ok(Self {
            prog,
            u,
            surv_worlds: surv,
            class_of,
            weights,
            probes,
            probe_costs,
        })
    }

    fn world_ids(&self, local: &[usize]) -> Vec<String> {
        local
            .iter()
            .map(|&li| self.prog.worlds[self.surv_worlds[li]].id.clone())
            .collect()
    }

    fn global_indices(&self, local: &[usize]) -> Vec<usize> {
        local.iter().map(|&li| self.surv_worlds[li]).collect()
    }

    fn is_resolved(&self, local: &[usize]) -> bool {
        let Some(&first) = local.first() else {
            return true;
        };
        let c0 = self.class_of[first];
        local.iter().all(|&li| self.class_of[li] == c0)
    }

    fn probe_separates_cross_class(&self, local: &[usize], p_idx: usize) -> bool {
        let p = &self.probes[p_idx];
        for i in 0..local.len() {
            let li = local[i];
            let vi = self.prog.worlds[self.surv_worlds[li]].get(p).unwrap();
            for &lj in &local[(i + 1)..] {
                if self.class_of[li] != self.class_of[lj] {
                    let vj = self.prog.worlds[self.surv_worlds[lj]].get(p).unwrap();
                    if vi != vj {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn split_by_probe(&self, local: &[usize], p_idx: usize) -> BTreeMap<Value, Vec<usize>> {
        let p = &self.probes[p_idx];
        let mut buckets: BTreeMap<Value, Vec<usize>> = BTreeMap::new();
        for &li in local {
            let v = self.prog.worlds[self.surv_worlds[li]].get(p).unwrap();
            buckets.entry(v).or_default().push(li);
        }
        buckets
    }

    fn make_resolved(&self, local: &[usize]) -> PlanNode {
        let w = &self.prog.worlds[self.surv_worlds[local[0]]];
        let value: Vec<(String, Value)> = self
            .u
            .ask
            .iter()
            .map(|a| (a.clone(), w.get(a).unwrap()))
            .collect();
        PlanNode::Resolved {
            value,
            worlds: self.world_ids(local),
        }
    }

    fn make_indistinguishable(&self, local: &[usize]) -> PlanNode {
        let g = self.global_indices(local);
        PlanNode::Indistinguishable {
            worlds: self.world_ids(local),
            classes: partition_classes(self.prog, &g, &self.u.ask),
        }
    }

    fn total_weight(&self, local: &[usize]) -> f64 {
        local.iter().map(|&li| self.weights[li]).sum()
    }

    /// Total weight of cross-class edges `{li, lj}` in `local`.
    fn ec2_edge_weight(&self, local: &[usize]) -> f64 {
        let mut by_class: BTreeMap<usize, f64> = BTreeMap::new();
        let mut total = 0.0;
        for &li in local {
            let w = self.weights[li];
            total += w;
            *by_class.entry(self.class_of[li]).or_insert(0.0) += w;
        }
        let same_class_sq: f64 = by_class.values().map(|w| w * w).sum();
        0.5 * (total * total - same_class_sq)
    }
}

pub fn inquire_adaptive(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
    strategy: Strategy,
) -> Result<AdaptivePlan, String> {
    let ctx = InquireCtx::build(prog, hist, u)?;
    let all_local: Vec<usize> = (0..ctx.surv_worlds.len()).collect();

    let use_exact = match strategy {
        Strategy::Exact => {
            if ctx.surv_worlds.len() > 64 {
                return Err(format!(
                    "exact strategy supports up to 64 surviving worlds (got {}); use --strategy ec2 or auto",
                    ctx.surv_worlds.len()
                ));
            }
            true
        }
        Strategy::Ec2 => false,
        Strategy::Auto => ctx.surv_worlds.len() <= 64,
    };

    let (strategy_used, root) = if use_exact {
        let mut memo: HashMap<u64, PlanNode> = HashMap::new();
        let mask: u64 = if ctx.surv_worlds.len() == 64 {
            u64::MAX
        } else {
            (1u64 << ctx.surv_worlds.len()) - 1
        };
        let tree = solve_exact(&ctx, mask, &mut memo);
        ("exact_minimax".to_string(), tree)
    } else {
        let tree = solve_ec2(&ctx, &all_local);
        ("ec2".to_string(), tree)
    };

    Ok(AdaptivePlan {
        use_name: u.name.clone(),
        strategy_used,
        worst_cost: root.worst_cost(),
        expected_cost: root.expected_cost(),
        has_indistinguishable_leaf: root.has_indistinguishable(),
        root,
    })
}

fn mask_to_local(mask: u64) -> Vec<usize> {
    let mut out = Vec::with_capacity(mask.count_ones() as usize);
    let mut m = mask;
    while m != 0 {
        let bit = m.trailing_zeros() as usize;
        out.push(bit);
        m &= m - 1;
    }
    out
}

fn local_to_mask(local: &[usize]) -> u64 {
    let mut m = 0u64;
    for &li in local {
        m |= 1u64 << li;
    }
    m
}

const EPS: f64 = 1e-9;

fn solve_exact(ctx: &InquireCtx<'_>, mask: u64, memo: &mut HashMap<u64, PlanNode>) -> PlanNode {
    if let Some(cached) = memo.get(&mask) {
        return cached.clone();
    }
    let local = mask_to_local(mask);
    if ctx.is_resolved(&local) {
        let node = ctx.make_resolved(&local);
        memo.insert(mask, node.clone());
        return node;
    }

    let total_w = ctx.total_weight(&local);
    let mut best: Option<(f64, f64, usize, PlanNode)> = None;

    for p_idx in 0..ctx.probes.len() {
        if !ctx.probe_separates_cross_class(&local, p_idx) {
            continue;
        }
        let buckets = ctx.split_by_probe(&local, p_idx);
        if buckets.len() < 2 {
            continue;
        }

        let p_cost = ctx.probe_costs[p_idx];
        let mut child_worst = 0.0_f64;
        let mut child_exp = 0.0_f64;
        let mut branches = BTreeMap::new();

        for (val, sub) in buckets {
            let sub_mask = local_to_mask(&sub);
            let sub_w = ctx.total_weight(&sub);
            let child = solve_exact(ctx, sub_mask, memo);
            child_worst = child_worst.max(child.worst_cost());
            child_exp += (sub_w / total_w) * child.expected_cost();
            branches.insert(val, child);
        }

        let worst_cost = p_cost + child_worst;
        let expected_cost = p_cost + child_exp;
        let better = match &best {
            None => true,
            Some((bw, be, bp, _)) => {
                if (worst_cost - bw).abs() > EPS {
                    worst_cost < *bw
                } else if (expected_cost - be).abs() > EPS {
                    expected_cost < *be
                } else {
                    ctx.probes[p_idx] < ctx.probes[*bp]
                }
            }
        };
        if better {
            best = Some((
                worst_cost,
                expected_cost,
                p_idx,
                PlanNode::Ask {
                    probe: ctx.probes[p_idx].clone(),
                    cost: p_cost,
                    worst_cost,
                    expected_cost,
                    branches,
                },
            ));
        }
    }

    let node = match best {
        Some((_, _, _, n)) => n,
        None => ctx.make_indistinguishable(&local),
    };
    memo.insert(mask, node.clone());
    node
}

fn solve_ec2(ctx: &InquireCtx<'_>, local: &[usize]) -> PlanNode {
    if ctx.is_resolved(local) {
        return ctx.make_resolved(local);
    }

    let total_w = ctx.total_weight(local);
    let base_edges = ctx.ec2_edge_weight(local);
    let mut best_probe: Option<(f64, usize, BTreeMap<Value, Vec<usize>>)> = None;

    for p_idx in 0..ctx.probes.len() {
        if !ctx.probe_separates_cross_class(local, p_idx) {
            continue;
        }
        let buckets = ctx.split_by_probe(local, p_idx);
        if buckets.len() < 2 {
            continue;
        }
        let mut expected_rem_edges = 0.0_f64;
        for sub in buckets.values() {
            let prob = ctx.total_weight(sub) / total_w;
            expected_rem_edges += prob * ctx.ec2_edge_weight(sub);
        }
        let delta = (base_edges - expected_rem_edges).max(0.0);
        let score = delta / ctx.probe_costs[p_idx];
        let better = match &best_probe {
            None => true,
            Some((bs, bp, _)) => {
                if (score - bs).abs() > EPS {
                    score > *bs
                } else {
                    ctx.probes[p_idx] < ctx.probes[*bp]
                }
            }
        };
        if better {
            best_probe = Some((score, p_idx, buckets));
        }
    }

    let Some((_, p_idx, buckets)) = best_probe else {
        return ctx.make_indistinguishable(local);
    };

    let p_cost = ctx.probe_costs[p_idx];
    let mut child_worst = 0.0_f64;
    let mut child_exp = 0.0_f64;
    let mut branches = BTreeMap::new();
    for (val, sub) in buckets {
        let sub_w = ctx.total_weight(&sub);
        let child = solve_ec2(ctx, &sub);
        child_worst = child_worst.max(child.worst_cost());
        child_exp += (sub_w / total_w) * child.expected_cost();
        branches.insert(val, child);
    }

    PlanNode::Ask {
        probe: ctx.probes[p_idx].clone(),
        cost: p_cost,
        worst_cost: p_cost + child_worst,
        expected_cost: p_cost + child_exp,
        branches,
    }
}

/// Batch minimal separating probe cover + complete lookup table.
pub fn inquire_batch(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
) -> Result<BatchPlan, String> {
    let ctx = InquireCtx::build(prog, hist, u)?;
    let n = ctx.surv_worlds.len();

    let mut dist_pairs: Vec<(usize, usize)> = Vec::new();
    let mut indist_pairs: Vec<(String, String)> = Vec::new();

    for i in 0..n {
        for j in (i + 1)..n {
            if ctx.class_of[i] == ctx.class_of[j] {
                continue;
            }
            let separated = (0..ctx.probes.len()).any(|p_idx| {
                let p = &ctx.probes[p_idx];
                ctx.prog.worlds[ctx.surv_worlds[i]].get(p)
                    != ctx.prog.worlds[ctx.surv_worlds[j]].get(p)
            });
            if separated {
                dist_pairs.push((i, j));
            } else {
                let a = ctx.prog.worlds[ctx.surv_worlds[i]].id.clone();
                let b = ctx.prog.worlds[ctx.surv_worlds[j]].id.clone();
                if a <= b {
                    indist_pairs.push((a, b));
                } else {
                    indist_pairs.push((b, a));
                }
            }
        }
    }
    indist_pairs.sort();

    // Build bitset of separated pairs per probe.
    let n_pairs = dist_pairs.len();
    let words_len = n_pairs.div_ceil(64);
    let mut probe_cov: Vec<Vec<u64>> = Vec::with_capacity(ctx.probes.len());
    for p in &ctx.probes {
        let mut cov = vec![0u64; words_len];
        for (pi, &(li, lj)) in dist_pairs.iter().enumerate() {
            let vi = ctx.prog.worlds[ctx.surv_worlds[li]].get(p);
            let vj = ctx.prog.worlds[ctx.surv_worlds[lj]].get(p);
            if vi != vj {
                cov[pi / 64] |= 1u64 << (pi % 64);
            }
        }
        probe_cov.push(cov);
    }

    // Filter out empty or dominated probes before solving.
    let mut candidates: Vec<usize> = (0..ctx.probes.len())
        .filter(|&p| probe_cov[p].iter().any(|&w| w != 0))
        .collect();
    let mut undominated = Vec::new();
    for &p in &candidates {
        let dominated = candidates.iter().any(|&q| {
            q != p
                && is_cov_subset(&probe_cov[p], &probe_cov[q])
                && (ctx.probe_costs[q] < ctx.probe_costs[p] - EPS
                    || ((ctx.probe_costs[q] - ctx.probe_costs[p]).abs() <= EPS
                        && (probe_cov[p] != probe_cov[q] || ctx.probes[q] < ctx.probes[p])))
        });
        if !dominated {
            undominated.push(p);
        }
    }
    candidates = undominated;

    let (optimal, chosen_indices) = if n_pairs == 0 {
        (true, Vec::new())
    } else if candidates.len() <= 24 {
        // Exact branch-and-bound minimum-cost, minimum-cardinality hitting set.
        let mut best_cost = f64::INFINITY;
        let mut best_set: Vec<usize> = Vec::new();
        let mut current = Vec::new();
        let covered = vec![0u64; words_len];
        batch_bnb(
            &ctx,
            &candidates,
            &probe_cov,
            n_pairs,
            &covered,
            0,
            0.0,
            &mut current,
            &mut best_cost,
            &mut best_set,
        );
        (true, best_set)
    } else {
        // Greedy weighted set cover fallback for >24 undominated probes.
        let mut covered = vec![0u64; words_len];
        let mut chosen = Vec::new();
        let mut used = vec![false; candidates.len()];
        while popcount(&covered) < n_pairs {
            let mut best_pick: Option<(f64, usize)> = None;
            for (ci, &p_idx) in candidates.iter().enumerate() {
                if used[ci] {
                    continue;
                }
                let gain = newly_covered(&covered, &probe_cov[p_idx]);
                if gain == 0 {
                    continue;
                }
                let score = (gain as f64) / ctx.probe_costs[p_idx];
                let better = match best_pick {
                    None => true,
                    Some((bs, bci)) => {
                        if (score - bs).abs() > EPS {
                            score > bs
                        } else {
                            ctx.probes[p_idx] < ctx.probes[candidates[bci]]
                        }
                    }
                };
                if better {
                    best_pick = Some((score, ci));
                }
            }
            let Some((_, ci)) = best_pick else { break };
            used[ci] = true;
            let p_idx = candidates[ci];
            or_into(&mut covered, &probe_cov[p_idx]);
            chosen.push(p_idx);
        }
        (false, chosen)
    };

    let mut chosen_probes: Vec<String> = chosen_indices
        .iter()
        .map(|&i| ctx.probes[i].clone())
        .collect();
    chosen_probes.sort();
    let total_cost: f64 = chosen_probes.iter().map(|p| prog.probe_cost(p)).sum();

    // Build complete lookup table over `chosen_probes`.
    let mut grouped: BTreeMap<Vec<Value>, Vec<usize>> = BTreeMap::new();
    for li in 0..n {
        let w = &ctx.prog.worlds[ctx.surv_worlds[li]];
        let key: Vec<Value> = chosen_probes.iter().map(|p| w.get(p).unwrap()).collect();
        grouped.entry(key).or_default().push(li);
    }

    let table: Vec<BatchLookupRow> = grouped
        .into_iter()
        .map(|(vals, local)| {
            let probe_values: Vec<(String, Value)> =
                chosen_probes.iter().cloned().zip(vals).collect();
            let worlds = ctx.world_ids(&local);
            let outcome = if ctx.is_resolved(&local) {
                let w = &ctx.prog.worlds[ctx.surv_worlds[local[0]]];
                let value = u.ask.iter().map(|a| (a.clone(), w.get(a).unwrap())).collect();
                BatchOutcome::Ready { value, worlds }
            } else {
                let g = ctx.global_indices(&local);
                BatchOutcome::Indistinguishable {
                    classes: partition_classes(prog, &g, &u.ask),
                    worlds,
                }
            };
            BatchLookupRow {
                probe_values,
                outcome,
            }
        })
        .collect();

    Ok(BatchPlan {
        use_name: u.name.clone(),
        optimal,
        probes: chosen_probes,
        total_cost,
        indistinguishable_pairs: indist_pairs,
        table,
    })
}

fn is_cov_subset(a: &[u64], b: &[u64]) -> bool {
    a.iter().zip(b).all(|(x, y)| (x & !y) == 0)
}

fn popcount(a: &[u64]) -> usize {
    a.iter().map(|w| w.count_ones() as usize).sum()
}

fn newly_covered(cur: &[u64], add: &[u64]) -> usize {
    cur.iter()
        .zip(add)
        .map(|(c, a)| (a & !c).count_ones() as usize)
        .sum()
}

fn or_into(dst: &mut [u64], src: &[u64]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d |= *s;
    }
}

#[allow(clippy::too_many_arguments)]
fn batch_bnb(
    ctx: &InquireCtx<'_>,
    candidates: &[usize],
    probe_cov: &[Vec<u64>],
    n_pairs: usize,
    covered: &[u64],
    pos: usize,
    cur_cost: f64,
    current: &mut Vec<usize>,
    best_cost: &mut f64,
    best_set: &mut Vec<usize>,
) {
    let cov_cnt = popcount(covered);
    if cov_cnt == n_pairs {
        let better = if (cur_cost - *best_cost).abs() > EPS {
            cur_cost < *best_cost
        } else if current.len() != best_set.len() {
            current.len() < best_set.len()
        } else {
            let cur_names: Vec<&str> = current.iter().map(|&i| ctx.probes[i].as_str()).collect();
            let best_names: Vec<&str> = best_set.iter().map(|&i| ctx.probes[i].as_str()).collect();
            cur_names < best_names
        };
        if better {
            *best_cost = cur_cost;
            *best_set = current.clone();
        }
        return;
    }
    if pos >= candidates.len() || cur_cost > *best_cost + EPS {
        return;
    }
    // Feasibility check: union of remaining candidates must cover all pairs.
    let mut max_reach = covered.to_vec();
    for &p in &candidates[pos..] {
        or_into(&mut max_reach, &probe_cov[p]);
    }
    if popcount(&max_reach) < n_pairs {
        return;
    }

    let p = candidates[pos];
    // Branch 1: take `p` if it covers at least one uncovered pair.
    if newly_covered(covered, &probe_cov[p]) > 0 {
        let next_cost = cur_cost + ctx.probe_costs[p];
        if next_cost <= *best_cost + EPS {
            let mut next_cov = covered.to_vec();
            or_into(&mut next_cov, &probe_cov[p]);
            current.push(p);
            batch_bnb(
                ctx,
                candidates,
                probe_cov,
                n_pairs,
                &next_cov,
                pos + 1,
                next_cost,
                current,
                best_cost,
                best_set,
            );
            current.pop();
        }
    }
    // Branch 2: skip `p`.
    batch_bnb(
        ctx,
        candidates,
        probe_cov,
        n_pairs,
        covered,
        pos + 1,
        cur_cost,
        current,
        best_cost,
        best_set,
    );
}

/// Deterministic step-budgeted wrapper around `inquire_adaptive` (Stage C, AnTT-style finite fuel).
///
/// Charges `worlds.len().max(1) * probes.len().max(1)` steps against `budget` before planning
/// adaptive inquiry trees, failing closed with `E_STEP_LIMIT_EXCEEDED` when exhausted.
pub fn inquire_adaptive_budgeted(
    prog: &Program,
    hist: &ResolvedHistory,
    u: &UseSpec,
    strategy: Strategy,
    budget: &mut crate::ir::StepBudget,
) -> Result<AdaptivePlan, String> {
    let cost = prog
        .worlds
        .len()
        .max(1)
        .saturating_mul(prog.probe_costs.len().max(1));
    budget.tick(cost)?;
    inquire_adaptive(prog, hist, u, strategy)
}
