//! Nominal admission gate (`AdmittedProgram`) + dependency-graph BFS taint isolation.
//!
//! Directly inspired by SSoT's `cli/src/explore/gate.ts`:
//! 1. `AdmittedProgram<'a>` is a nominal wrapper whose private field guarantees downstream
//!    evaluation can only proceed through `admit_program`.
//! 2. Dependency edges (`relation.depends = [upstream_a, upstream_b]`) are validated for
//!    existence and acyclicity (`E_UNKNOWN_DEPENDENCY`, `E_DEPENDENCY_CYCLE`).
//! 3. When an upstream relation fails (`Broken`, `Violated`, `Conflict`, `Unreadable`,
//!    `E_STALE_OBSERVATION`, or cycle), BFS propagates taint ONLY to its transitive
//!    dependents, recording the exact `root_cause_chain` so unrelated healthy branches
//!    continue independent verification without cascading panic or silent skipping.

use crate::ir::Program;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Nominal wrapper proving a `Program` has passed structural admission & taint-graph analysis.
#[derive(Debug, Clone)]
pub struct AdmittedProgram<'a> {
    program: &'a Program,
    report: GateReport,
    _sealed: (),
}

impl<'a> AdmittedProgram<'a> {
    pub fn program(&self) -> &'a Program {
        self.program
    }

    pub fn gate_report(&self) -> &GateReport {
        &self.report
    }
}

/// Structural dependency error detected by the nominal gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateError {
    pub code: &'static str,
    pub line: usize,
    pub entity: String,
    pub message: String,
}

/// Summary of admitted vs. taint-blocked relations after BFS dependency propagation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GateReport {
    /// Relations unaffected by upstream taint (free to hold or fail on their own merit).
    pub admitted_relations: BTreeSet<String>,
    /// Downstream relations blocked by an upstream failure, mapped to their full root-cause chain
    /// `[root_source_id_with_reason, ..., blocked_relation_id]`.
    pub blocked_relations: BTreeMap<String, Vec<String>>,
    /// Cycles discovered in `depends` edges.
    pub dependency_cycles: Vec<Vec<String>>,
    /// Structural dependency violations (`E_UNKNOWN_DEPENDENCY`, `E_DEPENDENCY_CYCLE`).
    pub errors: Vec<GateError>,
}

/// Run nominal admission and BFS taint isolation given the set of upstream failure sources
/// (`source_relation_id -> concise failure label`, e.g. `"BROKEN"` / `"VIOLATED"` / `"STALE_OBS"`).
pub fn admit_program<'a>(
    prog: &'a Program,
    failure_sources: &BTreeMap<String, String>,
) -> AdmittedProgram<'a> {
    let mut report = GateReport::default();
    let rel_ids: BTreeSet<&str> = prog.relations.iter().map(|r| r.id.as_str()).collect();
    let mut reverse_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut forward_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cycle_nodes: BTreeSet<String> = BTreeSet::new();

    for r in &prog.relations {
        forward_edges.entry(r.id.clone()).or_default();
        reverse_edges.entry(r.id.clone()).or_default();
        for dep in &r.depends {
            if dep == &r.id {
                let cycle = vec![r.id.clone(), r.id.clone()];
                cycle_nodes.insert(r.id.clone());
                report.dependency_cycles.push(cycle);
                report.errors.push(GateError {
                    code: "E_DEPENDENCY_CYCLE",
                    line: r.line,
                    entity: r.id.clone(),
                    message: format!("relation '{}' cannot depend on itself", r.id),
                });
            } else if !rel_ids.contains(dep.as_str()) {
                report.errors.push(GateError {
                    code: "E_UNKNOWN_DEPENDENCY",
                    line: r.line,
                    entity: r.id.clone(),
                    message: format!(
                        "relation '{}' depends on unknown relation '{}'",
                        r.id, dep
                    ),
                });
            } else {
                forward_edges
                    .entry(r.id.clone())
                    .or_default()
                    .push(dep.clone());
                reverse_edges
                    .entry(dep.clone())
                    .or_default()
                    .push(r.id.clone());
            }
        }
    }

    // Detect multi-node cycles in `depends` using deterministic ITERATIVE DFS coloring
    // (explicit heap stack: O(1) call-stack depth, safe on 5,000+ node chains).
    // 0 = unvisited, 1 = visiting (on stack), 2 = done.
    let mut color: BTreeMap<String, u8> = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();
    let mut frames: Vec<(String, usize)> = Vec::new();

    for r in &prog.relations {
        if color.get(&r.id).copied().unwrap_or(0) != 0 {
            continue;
        }
        color.insert(r.id.clone(), 1);
        path.push(r.id.clone());
        frames.push((r.id.clone(), 0));

        while let Some((u, idx)) = frames.last_mut() {
            let next_dep = forward_edges
                .get(u.as_str())
                .and_then(|deps| deps.get(*idx))
                .cloned();
            if let Some(dep) = next_dep {
                *idx += 1;
                match color.get(&dep).copied().unwrap_or(0) {
                    0 => {
                        color.insert(dep.clone(), 1);
                        path.push(dep.clone());
                        frames.push((dep, 0));
                    }
                    1 => {
                        if let Some(pos) = path.iter().position(|x| x == &dep) {
                            let mut cyc = path[pos..].to_vec();
                            cyc.push(dep.clone());
                            for n in &cyc {
                                cycle_nodes.insert(n.clone());
                            }
                            report.dependency_cycles.push(cyc);
                        }
                    }
                    _ => {}
                }
            } else {
                let done_node = frames.pop().map(|(n, _)| n).unwrap_or_default();
                path.pop();
                color.insert(done_node, 2);
            }
        }
    }
    for cyc in &report.dependency_cycles {
        // Avoid duplicating single-node self-loop error already pushed above.
        if cyc.len() > 2 {
            let head = &cyc[0];
            let line = prog.relation(head).map(|r| r.line).unwrap_or(1);
            report.errors.push(GateError {
                code: "E_DEPENDENCY_CYCLE",
                line,
                entity: head.clone(),
                message: format!("dependency cycle detected: {}", cyc.join(" -> ")),
            });
        }
    }

    // BFS taint propagation from every upstream failure source (and cycle participants)
    // along `reverse_edges` (upstream -> downstream dependent).
    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    let mut seeded: BTreeSet<String> = BTreeSet::new();

    for (src_id, reason) in failure_sources {
        let label = format!("{src_id} ({reason})");
        seeded.insert(src_id.clone());
        queue.push_back((src_id.clone(), vec![label]));
    }
    for cn in &cycle_nodes {
        if seeded.insert(cn.clone()) {
            queue.push_back((cn.clone(), vec![format!("{cn} (DEPENDENCY_CYCLE)")]));
        }
    }

    let mut visited_downstream: BTreeSet<String> = BTreeSet::new();
    while let Some((curr, chain)) = queue.pop_front() {
        if let Some(dependents) = reverse_edges.get(&curr) {
            for dep_rel in dependents {
                // Only block downstream dependents that are not themselves a direct root failure source.
                if failure_sources.contains_key(dep_rel) {
                    continue;
                }
                if visited_downstream.insert(dep_rel.clone()) {
                    let mut next_chain = chain.clone();
                    next_chain.push(dep_rel.clone());
                    report
                        .blocked_relations
                        .insert(dep_rel.clone(), next_chain.clone());
                    queue.push_back((dep_rel.clone(), next_chain));
                }
            }
        }
    }

    for r in &prog.relations {
        if !report.blocked_relations.contains_key(&r.id) {
            report.admitted_relations.insert(r.id.clone());
        }
    }

    AdmittedProgram {
        program: prog,
        report,
        _sealed: (),
    }
}

/// Compute all transitive downstream relations depending on any relation in `roots`
/// (used by `praxis diff` for `affected()` analysis).
pub fn downstream_dependents(prog: &Program, root_relation: &str) -> Vec<String> {
    let mut reverse_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for r in &prog.relations {
        for dep in &r.depends {
            reverse_edges
                .entry(dep.as_str())
                .or_default()
                .push(r.id.as_str());
        }
    }
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    q.push_back(root_relation);
    while let Some(curr) = q.pop_front() {
        if let Some(deps) = reverse_edges.get(curr) {
            for &d in deps {
                if d != root_relation && visited.insert(d.to_string()) {
                    q.push_back(d);
                }
            }
        }
    }
    visited.into_iter().collect()
}
