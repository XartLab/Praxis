//! Pure zero-I/O, zero-recursion deterministic Architectural Simplification & Adjustment Advisor (`praxis advise`).
//!
//! Operates strictly outside the trusted kernel (`crates/praxis-tools`), taking only already-computed
//! in-memory repository metrics (import graph, file line counts, Git churn & co-change history,
//! `.px` `Program`, `PraxisReport`, and `VetReport`) and emitting prioritized, evidence-backed
//! simplification & restructuring actions:
//! - `A1_BREAK_IMPORT_CYCLE`: iterative Tarjan SCC cycle detection (file & subject level) + minimum-cut edge hint
//! - `A2_SPLIT_GOD_MODULE`: size-normalized coupling & oversized module decomposition
//! - `A3_REBOUND_LOW_COHESION_MODULE`: low-cohesion subject/directory boundary realignment
//! - `A4_ELIMINATE_BOUNDARY_LEAK`: concrete decoupling guidance for pinned `forbids` violations
//! - `A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE`: duplicate, overlapping, or overly coarse `subject.scope` simplification
//! - `A6_RETIRE_OR_TIER_CONTRACTS`: contract ceremony hygiene (dormant core, orphan subjects, retireable stage tasks)
//! - `A7_CONSOLIDATE_HIGH_COCHANGE`: cross-boundary evolutionary co-change coupling consolidation

use crate::vet::{ImportEdge, VetReport};
use praxis_kernel::ir::{escape_str, ContractStatus, ContractTier, Program};
use praxis_kernel::praxis::{PraxisReport, RelationStatus};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdviseSeverity {
    High,
    Medium,
    Low,
}

impl AdviseSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdviseSeverity::High => "HIGH",
            AdviseSeverity::Medium => "MEDIUM",
            AdviseSeverity::Low => "LOW",
        }
    }

    fn sort_rank(&self) -> u8 {
        match self {
            AdviseSeverity::High => 0,
            AdviseSeverity::Medium => 1,
            AdviseSeverity::Low => 2,
        }
    }
}

/// One deterministic, evidence-backed architectural simplification or adjustment recommendation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchSuggestion {
    pub id: String,
    pub rule: &'static str,
    pub severity: AdviseSeverity,
    pub priority_score: usize,
    pub target: String,
    pub title: String,
    pub evidence: Vec<String>,
    pub action: String,
    pub verification_cmd: String,
}

/// Pure summary of architectural health and ranked simplification proposals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdviseReport {
    pub total_files: usize,
    pub total_import_edges: usize,
    pub file_cycle_count: usize,
    pub subject_cycle_count: usize,
    pub global_cohesion_pct: usize,
    pub scope_coverage_pct: usize,
    pub active_core_relations: usize,
    pub active_task_relations: usize,
    pub retired_task_relations: usize,
    pub suggestions: Vec<ArchSuggestion>,
}

/// Strictly iterative Tarjan Strongly Connected Components (zero recursion for Gate 5).
/// Returns all SCCs with `len >= 2` in deterministic sorted order.
pub fn find_sccs_iterative(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for (u, outs) in adj {
        nodes.insert(u.clone());
        for v in outs {
            nodes.insert(v.clone());
        }
    }
    let node_list: Vec<String> = nodes.into_iter().collect();
    let n = node_list.len();
    let mut id_of: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, name) in node_list.iter().enumerate() {
        id_of.insert(name.as_str(), idx);
    }

    let mut graph: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, outs) in adj {
        if let Some(&ui) = id_of.get(u.as_str()) {
            for v in outs {
                if let Some(&vi) = id_of.get(v.as_str()) {
                    if ui != vi {
                        graph[ui].push(vi);
                    }
                }
            }
        }
    }

    let mut index_counter: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<String>> = Vec::new();

    // Explicit call-stack frame: `(node_idx, next_neighbor_pos)`
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(index_counter);
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_pos)) = call_stack.last_mut() {
            let v_idx = *v;
            if *next_pos < graph[v_idx].len() {
                let w = graph[v_idx][*next_pos];
                *next_pos += 1;
                if indices[w].is_none() {
                    indices[w] = Some(index_counter);
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    if let Some(w_idx) = indices[w] {
                        if w_idx < lowlink[v_idx] {
                            lowlink[v_idx] = w_idx;
                        }
                    }
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    if lowlink[v_idx] < lowlink[parent] {
                        lowlink[parent] = lowlink[v_idx];
                    }
                }
                if indices[v_idx] == Some(lowlink[v_idx]) {
                    let mut comp: Vec<String> = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(node_list[w].clone());
                        if w == v_idx {
                            break;
                        }
                    }
                    if comp.len() >= 2 {
                        comp.sort();
                        sccs.push(comp);
                    }
                }
            }
        }
    }

    sccs.sort();
    sccs
}

fn module_dir_of(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => ".".to_string(),
    }
}

/// Pure deterministic architectural simplification & adjustment engine (`praxis advise`).
#[allow(clippy::too_many_arguments)]
pub fn advise_architecture_pure(
    prog: &Program,
    praxis_report: &PraxisReport,
    vet_report: &VetReport,
    file_line_counts: &BTreeMap<String, usize>,
    import_graph: &BTreeMap<String, Vec<ImportEdge>>,
    scope_files_by_subject: &BTreeMap<String, Vec<String>>,
    churn: &BTreeMap<String, usize>,
    cochange_history: &[BTreeSet<String>],
    spec_path_label: &str,
) -> AdviseReport {
    let mut suggestions: Vec<ArchSuggestion> = Vec::new();

    // Build clean directed adjacency & fan-in / fan-out metrics.
    let mut file_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fan_in: BTreeMap<String, usize> = BTreeMap::new();
    let mut fan_out: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_import_edges: usize = 0;

    for (src, edges) in import_graph {
        let out_set = file_adj.entry(src.clone()).or_default();
        for e in edges {
            if e.target != *src && out_set.insert(e.target.clone()) {
                total_import_edges += 1;
                *fan_out.entry(src.clone()).or_insert(0) += 1;
                *fan_in.entry(e.target.clone()).or_insert(0) += 1;
            }
        }
    }

    // Map each file to its covering subjects (sorted).
    let mut subjects_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (sid, files) in scope_files_by_subject {
        for f in files {
            subjects_by_file
                .entry(f.clone())
                .or_default()
                .insert(sid.clone());
        }
    }

    // Build subject-level dependency graph (cross-subject edges where endpoints have distinct primary owners).
    let mut subj_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut subj_edge_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (src, outs) in &file_adj {
        let Some(src_subjs) = subjects_by_file.get(src) else {
            continue;
        };
        for dst in outs {
            let Some(dst_subjs) = subjects_by_file.get(dst) else {
                continue;
            };
            // Only treat as a cross-subject dependency if src and dst do not share a common subject.
            if src_subjs.is_disjoint(dst_subjs) {
                for s1 in src_subjs {
                    for s2 in dst_subjs {
                        if s1 != s2 {
                            subj_adj.entry(s1.clone()).or_default().insert(s2.clone());
                            *subj_edge_counts
                                .entry((s1.clone(), s2.clone()))
                                .or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    // --- Rule A1: Break Import Cycles (file-level & subject-level via iterative Tarjan SCC) ---
    let file_sccs = find_sccs_iterative(&file_adj);
    for comp in &file_sccs {
        let comp_set: BTreeSet<&str> = comp.iter().map(|s| s.as_str()).collect();
        let mut internal_edges: Vec<(String, String, usize)> = Vec::new();
        for u in comp {
            if let Some(outs) = file_adj.get(u) {
                for v in outs {
                    if comp_set.contains(v.as_str()) {
                        let weight = fan_in.get(v).copied().unwrap_or(1);
                        internal_edges.push((u.clone(), v.clone(), weight));
                    }
                }
            }
        }
        internal_edges.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)).then_with(|| a.1.cmp(&b.1)));
        let cycle_churn: usize = comp.iter().map(|f| churn.get(f).copied().unwrap_or(0)).sum();
        let cut_hint = internal_edges
            .first()
            .map(|(u, v, _)| format!("break edge `{u} -> {v}` by extracting shared types/traits into a leaf interface module"))
            .unwrap_or_else(|| "extract shared types/traits into a leaf module to break the cycle".to_string());

        let sev = if comp.len() >= 3 || cycle_churn >= 10 {
            AdviseSeverity::High
        } else {
            AdviseSeverity::Medium
        };
        let score = 80 + (comp.len() * 6).min(30) + cycle_churn.min(25);
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A1_BREAK_IMPORT_CYCLE",
            severity: sev,
            priority_score: score,
            target: comp.join(" <-> "),
            title: format!("Break {}-file cyclic import component", comp.len()),
            evidence: vec![
                format!("cycle_files={}", comp.join(", ")),
                format!("internal_cycle_edges={}", internal_edges.len()),
                format!("combined_git_churn={cycle_churn}"),
            ],
            action: format!("Decouple cycle: {cut_hint}."),
            verification_cmd: format!("praxis advise {spec_path_label} && praxis vet {spec_path_label}"),
        });
    }

    let subject_sccs = find_sccs_iterative(&subj_adj);
    for comp in &subject_sccs {
        let comp_set: BTreeSet<&str> = comp.iter().map(|s| s.as_str()).collect();
        let mut weakest_edge: Option<(&String, &String, usize)> = None;
        for ((s1, s2), cnt) in &subj_edge_counts {
            if comp_set.contains(s1.as_str()) && comp_set.contains(s2.as_str()) {
                let replace = match weakest_edge {
                    None => true,
                    Some((_, _, best_c)) => *cnt < best_c,
                };
                if replace {
                    weakest_edge = Some((s1, s2, *cnt));
                }
            }
        }
        let cut_hint = weakest_edge
            .map(|(s1, s2, cnt)| {
                format!(
                    "cut weakest cross-boundary edge `{s1} -> {s2}` ({cnt} import edge(s)) and pin a `forbids` rule to keep the DAG acyclic"
                )
            })
            .unwrap_or_else(|| "extract a shared kernel contract and pin a `forbids` boundary".to_string());
        let score = 88 + (comp.len() * 5).min(20);
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A1_BREAK_IMPORT_CYCLE",
            severity: AdviseSeverity::High,
            priority_score: score,
            target: comp.join(" <-> "),
            title: format!("Break {}-subject architectural dependency cycle", comp.len()),
            evidence: vec![
                format!("cyclic_subjects={}", comp.join(", ")),
                format!(
                    "weakest_cross_edge={}",
                    weakest_edge
                        .map(|(a, b, c)| format!("{a}->{b} ({c} edges)"))
                        .unwrap_or_else(|| "n/a".to_string())
                ),
            ],
            action: format!("Make module architecture acyclic: {cut_hint}."),
            verification_cmd: format!("praxis advise {spec_path_label} && praxis vet {spec_path_label}"),
        });
    }

    // --- Rule A4: Eliminate Pinned Boundary Leaks (`forbids` violations) ---
    for fv in &vet_report.forbid_violations {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A4_ELIMINATE_BOUNDARY_LEAK",
            severity: AdviseSeverity::High,
            priority_score: 100,
            target: format!("{} -> {}", fv.from_file, fv.to_file),
            title: format!("Eliminate forbidden boundary import (rule `{}`)", fv.rule_id),
            evidence: vec![
                format!("forbid_rule={}", fv.rule_id),
                format!("edge={} -> {}", fv.from_file, fv.to_file),
                format!("reason={}", fv.reason),
            ],
            action: format!(
                "Remove direct import of `{}` from `{}`; invert via a shared trait/DTO or move shared pure logic into an allowed lower layer.",
                fv.to_file, fv.from_file
            ),
            verification_cmd: format!("praxis vet {spec_path_label} --fail-on-violations"),
        });
    }

    // --- Rule A2: Split Oversized / High-Coupling God Modules ---
    for (path, &loc) in file_line_counts {
        if crate::onboard::is_test_or_fixture_path(path) {
            continue;
        }
        let fin = fan_in.get(path).copied().unwrap_or(0);
        let fout = fan_out.get(path).copied().unwrap_or(0);
        let deg = fin + fout;
        let file_churn = churn.get(path).copied().unwrap_or(0);
        let is_huge_file = loc >= 1500;
        let is_coupled_hub = loc >= 600 && deg >= 8;
        if is_huge_file || is_coupled_hub {
            let is_isolated_non_prod =
                deg == 0 && (path.starts_with("docs/") || path.starts_with("examples/"));
            let sev = if is_isolated_non_prod {
                AdviseSeverity::Low
            } else if loc >= 2500 || (loc >= 1200 && deg >= 10) {
                AdviseSeverity::High
            } else {
                AdviseSeverity::Medium
            };
            let score = if is_isolated_non_prod {
                35 + (loc / 400).min(10)
            } else {
                60 + (loc / 150).min(30) + (deg * 2).min(20) + file_churn.min(15)
            };
            let mut dep_dirs: BTreeMap<String, usize> = BTreeMap::new();
            if let Some(outs) = file_adj.get(path) {
                for d in outs {
                    *dep_dirs.entry(module_dir_of(d)).or_insert(0) += 1;
                }
            }
            let dir_summary = if dep_dirs.is_empty() {
                "single-file monolith".to_string()
            } else {
                dep_dirs
                    .iter()
                    .take(4)
                    .map(|(d, c)| format!("{d}({c})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            suggestions.push(ArchSuggestion {
                id: String::new(),
                rule: "A2_SPLIT_GOD_MODULE",
                severity: sev,
                priority_score: score,
                target: path.clone(),
                title: format!("Split oversized/high-coupling module `{path}` ({loc} LOC)"),
                evidence: vec![
                    format!("lines={loc}"),
                    format!("fan_in={fin}, fan_out={fout} (degree={deg})"),
                    format!("git_churn={file_churn}"),
                    format!("outgoing_target_dirs={dir_summary}"),
                ],
                action: format!(
                    "Decompose `{path}` into cohesive sub-modules along responsibility boundaries (e.g. separate pure domain/state logic from CLI/IO orchestration or per-feature handlers) to shrink change blast radius."
                ),
                verification_cmd: format!("praxis contract {spec_path_label} --file {path}"),
            });
        }
    }

    // --- Rule A3: Re-bound Low-Cohesion Modules / Subjects ---
    for (sid, files) in scope_files_by_subject {
        let scope_set: BTreeSet<&str> = files.iter().map(|f| f.as_str()).collect();
        let mut intra: usize = 0;
        let mut cross: usize = 0;
        let mut external_targets: BTreeMap<String, usize> = BTreeMap::new();
        for f in files {
            if let Some(outs) = file_adj.get(f) {
                for dst in outs {
                    if scope_set.contains(dst.as_str()) {
                        intra += 1;
                    } else {
                        cross += 1;
                        let target_owner = subjects_by_file
                            .get(dst)
                            .and_then(|s| s.iter().next())
                            .cloned()
                            .unwrap_or_else(|| format!("unscoped:{}", module_dir_of(dst)));
                        *external_targets.entry(target_owner).or_insert(0) += 1;
                    }
                }
            }
        }
        let total = intra + cross;
        if total >= 3 {
            let coh_pct = (intra * 100) / total;
            if coh_pct < 40 {
                let mut ext_ranked: Vec<(String, usize)> = external_targets.into_iter().collect();
                ext_ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let top_ext = ext_ranked
                    .iter()
                    .take(3)
                    .map(|(k, v)| format!("{k}({v})"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let score = 55 + (40 - coh_pct) + cross.min(15);
                suggestions.push(ArchSuggestion {
                    id: String::new(),
                    rule: "A3_REBOUND_LOW_COHESION_MODULE",
                    severity: if coh_pct < 20 && cross >= 5 {
                        AdviseSeverity::High
                    } else {
                        AdviseSeverity::Medium
                    },
                    priority_score: score,
                    target: format!("subject:{sid}"),
                    title: format!("Re-bound low-cohesion subject `{sid}` ({coh_pct}% intra-scope)"),
                    evidence: vec![
                        format!("scoped_files={}", files.len()),
                        format!("intra_edges={intra}, cross_edges={cross}, cohesion_pct={coh_pct}%"),
                        format!("dominant_external_targets={top_ext}"),
                    ],
                    action: format!(
                        "Align `{sid}` scope boundaries with its import community (either merge tightly coupled targets [{top_ext}] or introduce an explicit façade/adapter boundary)."
                    ),
                    verification_cmd: format!("praxis vet {spec_path_label}"),
                });
            }
        }
    }

    // --- Rule A5: Simplify Overlapping, Duplicate, Broken/Empty, or Overly Broad Scopes ---
    if !vet_report.empty_scope_subjects.is_empty() {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE",
            severity: AdviseSeverity::High,
            priority_score: 92 + vet_report.empty_scope_subjects.len().min(10),
            target: vet_report.empty_scope_subjects.join(", "),
            title: format!(
                "Fix {} broken/empty subject scope(s)",
                vet_report.empty_scope_subjects.len()
            ),
            evidence: vec![
                format!(
                    "empty_scope_subjects={}",
                    vet_report.empty_scope_subjects.join(", ")
                ),
                "subjects with empty or stale scope paths cannot detect code drift after refactors"
                    .to_string(),
            ],
            action: "Update moved/deleted scope paths to current module locations (or retire obsolete `tier = task` contracts) and re-run batch observation.".to_string(),
            verification_cmd: format!("praxis vet {spec_path_label} && praxis observe {spec_path_label} --stale --sharded --sync-claims"),
        });
    }

    for dup in &vet_report.duplicate_subjects {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE",
            severity: AdviseSeverity::Medium,
            priority_score: 68,
            target: dup.subject_ids.join(", "),
            title: format!("Consolidate {} duplicate subjects", dup.subject_ids.len()),
            evidence: vec![
                format!("subjects={}", dup.subject_ids.join(", ")),
                format!("shared_run={}", dup.run),
                format!("shared_scope_files={}", dup.scope_files.len()),
            ],
            action: format!(
                "Keep a single canonical subject (e.g. `{}`) and remove duplicate subject definitions to cut redundant observations.",
                dup.subject_ids.first().map(|s| s.as_str()).unwrap_or("subject")
            ),
            verification_cmd: format!("praxis vet {spec_path_label}"),
        });
    }

    let subj_entries: Vec<(&String, BTreeSet<&str>)> = scope_files_by_subject
        .iter()
        .filter(|(_, fs)| !fs.is_empty())
        .map(|(k, fs)| (k, fs.iter().map(|s| s.as_str()).collect()))
        .collect();
    let mut dup_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for dup in &vet_report.duplicate_subjects {
        for a in &dup.subject_ids {
            for b in &dup.subject_ids {
                if a < b {
                    dup_pairs.insert((a.clone(), b.clone()));
                }
            }
        }
    }
    for i in 0..subj_entries.len() {
        for j in (i + 1)..subj_entries.len() {
            let (s1, set1) = &subj_entries[i];
            let (s2, set2) = &subj_entries[j];
            if dup_pairs.contains(&((*s1).clone(), (*s2).clone())) {
                continue;
            }
            let inter = set1.intersection(set2).count();
            if inter == 0 {
                continue;
            }
            let union = set1.union(set2).count();
            let jaccard_pct = (inter * 100) / union.max(1);
            if jaccard_pct >= 50 {
                suggestions.push(ArchSuggestion {
                    id: String::new(),
                    rule: "A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE",
                    severity: AdviseSeverity::Low,
                    priority_score: 45 + (jaccard_pct / 5),
                    target: format!("{s1} ~ {s2}"),
                    title: format!("Simplify overlapping subject scopes `{s1}` & `{s2}` ({jaccard_pct}% Jaccard)"),
                    evidence: vec![
                        format!("{s1}_files={}, {s2}_files={}", set1.len(), set2.len()),
                        format!("shared_files={inter}, jaccard={jaccard_pct}%"),
                    ],
                    action: format!(
                        "Split disjoint responsibilities between `{s1}` and `{s2}` or use finer `@px-label` anchors so edits only invalidate the truly affected contract."
                    ),
                    verification_cmd: format!("praxis vet {spec_path_label}"),
                });
            }
        }
    }

    if vet_report.total_source_files >= 10 && scope_files_by_subject.len() >= 2 {
        for (sid, files) in scope_files_by_subject {
            let cov_pct = (files.len() * 100) / vet_report.total_source_files.max(1);
            let has_anchors = prog
                .subject(sid)
                .map(|s| !s.anchors.is_empty())
                .unwrap_or(false);
            if cov_pct >= 65 && !has_anchors {
                suggestions.push(ArchSuggestion {
                    id: String::new(),
                    rule: "A5_SIMPLIFY_OVERLAPPING_OR_BROAD_SCOPE",
                    severity: AdviseSeverity::Medium,
                    priority_score: 52 + (cov_pct / 5),
                    target: format!("subject:{sid}"),
                    title: format!("Narrow overly broad scope on `{sid}` ({cov_pct}% of repo)"),
                    evidence: vec![
                        format!("scoped_files={}/{}", files.len(), vet_report.total_source_files),
                        "anchors=0 (coarse file-glob invalidation)".to_string(),
                    ],
                    action: format!(
                        "Replace broad glob scope on `{sid}` with per-subsystem scopes or symbol/label `anchors` to avoid full-suite invalidation on unrelated edits."
                    ),
                    verification_cmd: format!("praxis observe {spec_path_label} --stale --sharded"),
                });
            }
        }
    }

    // --- Rule A6: Retire or Re-Tier Contracts & Prune Ceremony Bloat ---
    let mut active_core_relations = 0usize;
    let mut active_task_relations = 0usize;
    let mut retired_task_relations = 0usize;
    let mut dormant_core_ids: Vec<String> = Vec::new();
    let mut sorry_core_ids: Vec<String> = Vec::new();
    let dormant_set: BTreeSet<&str> = vet_report
        .dormant_relations
        .iter()
        .map(|s| s.as_str())
        .collect();

    for re in &praxis_report.relations {
        match (re.relation.tier, re.relation.status) {
            (ContractTier::Core, ContractStatus::Active) => {
                active_core_relations += 1;
                if dormant_set.contains(re.relation.id.as_str()) {
                    dormant_core_ids.push(re.relation.id.clone());
                }
                if matches!(re.status, RelationStatus::SorryOrHole { .. }) {
                    sorry_core_ids.push(re.relation.id.clone());
                }
            }
            (ContractTier::Task, ContractStatus::Active) => {
                active_task_relations += 1;
            }
            (ContractTier::Task, ContractStatus::Retired) => {
                retired_task_relations += 1;
            }
            (ContractTier::Core, ContractStatus::Retired) => {
                // Already flagged as hard kernel violation `E_RETIRE_CORE_FORBIDDEN`.
            }
        }
    }

    if !dormant_core_ids.is_empty() {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A6_RETIRE_OR_TIER_CONTRACTS",
            severity: AdviseSeverity::Medium,
            priority_score: 62 + dormant_core_ids.len().min(15),
            target: dormant_core_ids.join(", "),
            title: format!("Resolve {} dormant `tier=core` relation(s)", dormant_core_ids.len()),
            evidence: vec![
                format!("dormant_core_relations={}", dormant_core_ids.join(", ")),
                "tier=core relations cannot be retired without re-tiering; dormant core invariants add governance drag".to_string(),
            ],
            action: "Either back each dormant core relation with an observed claim (`praxis observe --stale --sync-claims`) or, if it is a stage/milestone check rather than a domain invariant, re-classify it as `tier = task` so it can be cleanly retired upon completion.".to_string(),
            verification_cmd: format!("praxis observe {spec_path_label} --stale --sync-claims"),
        });
    }

    if !vet_report.orphan_subjects.is_empty() {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A6_RETIRE_OR_TIER_CONTRACTS",
            severity: AdviseSeverity::Low,
            priority_score: 40 + vet_report.orphan_subjects.len().min(10),
            target: vet_report.orphan_subjects.join(", "),
            title: format!("Prune or wire {} orphan subject(s)", vet_report.orphan_subjects.len()),
            evidence: vec![format!("orphan_subjects={}", vet_report.orphan_subjects.join(", "))],
            action: "Remove unreferenced subjects from the spec or bind them to an active relation so the contract stays minimal.".to_string(),
            verification_cmd: format!("praxis vet {spec_path_label}"),
        });
    }

    if !sorry_core_ids.is_empty() {
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A6_RETIRE_OR_TIER_CONTRACTS",
            severity: AdviseSeverity::Medium,
            priority_score: 58 + sorry_core_ids.len().min(10),
            target: sorry_core_ids.join(", "),
            title: format!("Discharge or re-tier {} `sorry/hole` core relation(s)", sorry_core_ids.len()),
            evidence: vec![format!("sorry_core_relations={}", sorry_core_ids.join(", "))],
            action: "If a `sorry` relation represents a deferred experiment/milestone rather than a permanent invariant, mark it `tier = task` so the core domain model stays crisp and `without-holes` remains achievable.".to_string(),
            verification_cmd: format!("praxis check {spec_path_label}"),
        });
    }

    // --- Rule A7: Consolidate Cross-Boundary High Co-Change Coupling ---
    let mut file_commit_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut pair_cochanges: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for commit in cochange_history {
        // Ignore bulk-refactor/initial commits touching > 25 files to avoid false co-change noise.
        if commit.len() < 2 || commit.len() > 25 {
            continue;
        }
        let present: Vec<&str> = commit
            .iter()
            .map(|s| s.as_str())
            .filter(|p| file_line_counts.contains_key(*p))
            .collect();
        for &f in &present {
            *file_commit_counts.entry(f).or_insert(0) += 1;
        }
        for i in 0..present.len() {
            for j in (i + 1)..present.len() {
                let (a, b) = if present[i] < present[j] {
                    (present[i], present[j])
                } else {
                    (present[j], present[i])
                };
                *pair_cochanges.entry((a, b)).or_insert(0) += 1;
            }
        }
    }

    // Exclude catch-all umbrella subjects (>=50% of repo files) when checking cross-boundary
    // ownership so a repo-wide test subject does not mask real module-to-module co-change coupling.
    let mut narrow_subjects_by_file: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let repo_file_count = file_line_counts.len();
    for (sid, files) in scope_files_by_subject {
        if repo_file_count >= 4 && files.len() * 2 >= repo_file_count {
            continue;
        }
        for f in files {
            narrow_subjects_by_file
                .entry(f.as_str())
                .or_default()
                .insert(sid.as_str());
        }
    }

    let mut cochange_candidates: Vec<(usize, usize, String, String, String, String)> = Vec::new();
    for ((a, b), count) in pair_cochanges {
        if count < 3 {
            continue;
        }
        if crate::onboard::is_test_or_fixture_path(a) || crate::onboard::is_test_or_fixture_path(b)
        {
            continue;
        }
        let subjs_a = narrow_subjects_by_file.get(a);
        let subjs_b = narrow_subjects_by_file.get(b);
        let disjoint_subjects = match (subjs_a, subjs_b) {
            (Some(sa), Some(sb)) => sa.is_disjoint(sb),
            (Some(_), None) | (None, Some(_)) => true,
            (None, None) => module_dir_of(a) != module_dir_of(b),
        };
        if !disjoint_subjects {
            continue;
        }
        let ca = file_commit_counts.get(a).copied().unwrap_or(count);
        let cb = file_commit_counts.get(b).copied().unwrap_or(count);
        let union = ca.saturating_add(cb).saturating_sub(count).max(1);
        let jaccard_pct = (count * 100) / union;
        if jaccard_pct >= 40 || count >= 5 {
            let owner_a = subjs_a
                .and_then(|s| s.iter().next())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| format!("dir:{}", module_dir_of(a)));
            let owner_b = subjs_b
                .and_then(|s| s.iter().next())
                .map(|s| (*s).to_string())
                .unwrap_or_else(|| format!("dir:{}", module_dir_of(b)));
            cochange_candidates.push((
                count,
                jaccard_pct,
                a.to_string(),
                b.to_string(),
                owner_a,
                owner_b,
            ));
        }
    }
    cochange_candidates.sort_by(|x, y| {
        y.0.cmp(&x.0)
            .then_with(|| y.1.cmp(&x.1))
            .then_with(|| x.2.cmp(&y.2))
            .then_with(|| x.3.cmp(&y.3))
    });
    for (count, jaccard_pct, a, b, owner_a, owner_b) in cochange_candidates.into_iter().take(5) {
        let score = 50 + (count * 4).min(25) + (jaccard_pct / 5);
        suggestions.push(ArchSuggestion {
            id: String::new(),
            rule: "A7_CONSOLIDATE_HIGH_COCHANGE",
            severity: if count >= 5 && jaccard_pct >= 50 {
                AdviseSeverity::High
            } else {
                AdviseSeverity::Medium
            },
            priority_score: score,
            target: format!("{a} + {b}"),
            title: format!("Consolidate high co-change pair across `{owner_a}` / `{owner_b}`"),
            evidence: vec![
                format!("cochange_commits={count}, jaccard={jaccard_pct}%"),
                format!("file_a={a} ({owner_a})"),
                format!("file_b={b} ({owner_b})"),
            ],
            action: format!(
                "Co-locate `{a}` and `{b}` under a shared module/contract surface, or extract their shared schema/protocol into one narrow SSOT file so changes stop rippling across `{owner_a}` and `{owner_b}`."
            ),
            verification_cmd: format!("praxis vet {spec_path_label}"),
        });
    }

    // Deterministic ranking: severity -> priority_score desc -> rule -> target.
    suggestions.sort_by(|a, b| {
        a.severity
            .sort_rank()
            .cmp(&b.severity.sort_rank())
            .then_with(|| b.priority_score.cmp(&a.priority_score))
            .then_with(|| a.rule.cmp(b.rule))
            .then_with(|| a.target.cmp(&b.target))
    });
    for (idx, s) in suggestions.iter_mut().enumerate() {
        s.id = format!("ADV-{:02}", idx + 1);
    }

    AdviseReport {
        total_files: file_line_counts.len(),
        total_import_edges,
        file_cycle_count: file_sccs.len(),
        subject_cycle_count: subject_sccs.len(),
        global_cohesion_pct: vet_report.cohesion_pct,
        scope_coverage_pct: vet_report.scope_coverage_pct,
        active_core_relations,
        active_task_relations,
        retired_task_relations,
        suggestions,
    }
}

pub fn advise_to_text(rep: &AdviseReport, top_n: usize) -> String {
    let mut lines = vec![format!(
        "PRAXIS ADVISE: files={} import_edges={} file_cycles={} subject_cycles={} cohesion={}% coverage={}% contracts(core={}, task_active={}, task_retired={}) suggestions={}",
        rep.total_files,
        rep.total_import_edges,
        rep.file_cycle_count,
        rep.subject_cycle_count,
        rep.global_cohesion_pct,
        rep.scope_coverage_pct,
        rep.active_core_relations,
        rep.active_task_relations,
        rep.retired_task_relations,
        rep.suggestions.len()
    )];
    if rep.suggestions.is_empty() {
        lines.push("  (no architectural simplification or contract adjustments needed)".to_string());
        return lines.join("\n");
    }
    let limit = if top_n == 0 {
        rep.suggestions.len()
    } else {
        top_n.min(rep.suggestions.len())
    };
    for s in &rep.suggestions[..limit] {
        lines.push(format!(
            "\n  [{}] {} ({}, score={}) — {}",
            s.id,
            s.rule,
            s.severity.as_str(),
            s.priority_score,
            s.title
        ));
        lines.push(format!("    target:   {}", s.target));
        for ev in &s.evidence {
            lines.push(format!("    evidence: {ev}"));
        }
        lines.push(format!("    action:   {}", s.action));
        lines.push(format!("    verify:   {}", s.verification_cmd));
    }
    if limit < rep.suggestions.len() {
        lines.push(format!(
            "\n  ... {} additional suggestion(s) omitted (pass --top {} or --top 0 to show all)",
            rep.suggestions.len() - limit,
            rep.suggestions.len()
        ));
    }
    lines.join("\n")
}

pub fn advise_to_json(rep: &AdviseReport, top_n: usize) -> String {
    let limit = if top_n == 0 {
        rep.suggestions.len()
    } else {
        top_n.min(rep.suggestions.len())
    };
    let items: Vec<String> = rep.suggestions[..limit]
        .iter()
        .map(|s| {
            let ev_j: Vec<String> = s
                .evidence
                .iter()
                .map(|e| format!("\"{}\"", escape_str(e)))
                .collect();
            format!(
                "{{\"id\":\"{}\",\"rule\":\"{}\",\"severity\":\"{}\",\"priority_score\":{},\"target\":\"{}\",\"title\":\"{}\",\"evidence\":[{}],\"action\":\"{}\",\"verification_cmd\":\"{}\"}}",
                escape_str(&s.id),
                s.rule,
                s.severity.as_str(),
                s.priority_score,
                escape_str(&s.target),
                escape_str(&s.title),
                ev_j.join(","),
                escape_str(&s.action),
                escape_str(&s.verification_cmd)
            )
        })
        .collect();
    format!(
        "{{\"total_files\":{},\"total_import_edges\":{},\"file_cycle_count\":{},\"subject_cycle_count\":{},\"global_cohesion_pct\":{},\"scope_coverage_pct\":{},\"active_core_relations\":{},\"active_task_relations\":{},\"retired_task_relations\":{},\"total_suggestions\":{},\"suggestions\":[{}]}}",
        rep.total_files,
        rep.total_import_edges,
        rep.file_cycle_count,
        rep.subject_cycle_count,
        rep.global_cohesion_pct,
        rep.scope_coverage_pct,
        rep.active_core_relations,
        rep.active_task_relations,
        rep.retired_task_relations,
        rep.suggestions.len(),
        items.join(",")
    )
}
